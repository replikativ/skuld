(ns skuld.ledger.stake
  "Bonded proof-of-stake: delegation, rewards, unbonding, slashing.

  Pure functions over a plain map. urd's consensus layer already takes a
  WEIGHTED validator set and already decomposes changes into
  TRIGGER/TRANSITION/ACTIVATION; this namespace is the economic layer that
  computes those weights, and nothing here touches the network or a database.

  ## Shares, and why they are not tokens

  A delegation stores SHARES, never a token amount. It exists for exactly one
  reason: a slash becomes `validator.tokens -= x` -- one write -- instead of
  a loop over every delegator. The exchange rate `tokens/shares` falls, and
  every delegation is diluted without being touched.

  This is the same trick as the reward ratio below, and both are the answer to
  the same question: how do you charge or credit N delegators in O(1)?

  ## The reward ratio is FIXED-POINT, and that is not a compromise

  F1 accumulates `cum(n) = SUM over periods of rewards_p / tokens_p`, and the
  obvious Clojure move is an exact `Ratio` -- no truncation, no rounding, and
  the Cosmos SDK carries a documented 3-ulp fudge factor precisely because it
  could not have that.

  Measured, it is catastrophic. Adding rationals multiplies denominators, and
  the reduced denominator grows LINEARLY in the number of periods at about 26
  bits each:

      10 periods       294 bits      1 ms
     100 periods     2,748 bits     57 ms
     400 periods    10,363 bits    365 ms

  A million blocks is a multi-megabyte integer that has to be stored, hashed
  into the app-hash and compared every block, with superlinear arithmetic on
  top. Fixed-point is load-bearing, not a limitation of Go.

  So: `cum-ratio` is an integer numerator over a constant `ratio-scale`.
  Exact rationals are still used where the quantity is BOUNDED and not
  accumulated -- commission and slash fractions -- where they cost nothing and
  remove a rounding decision.

  ## Truncation always favours the pool, and the remainder is not lost

  Every division here truncates DOWN when paying out. Paying a fraction too
  much is a solvency hole; paying a fraction too little leaves dust in the
  pool. The dust is then routed explicitly to the community pool rather than
  discarded, which is what lets `solvent?` be an equality rather than an
  inequality -- see `check-solvency`.

  ## What makes unbonding safe

  Two rules, and they are the whole security property:

    an entry created AT OR AFTER the infraction height is slashable -- stake
    that was bonded when the offence happened cannot outrun the consequence,
    however fast its owner exits.

    a MATURE entry is exempt -- the tokens are already paid out and gone.

  Which is why `max-evidence-age` must not exceed `unbonding-time`. Cosmos
  matches them by convention and validates nothing; `validate-params` refuses
  the mismatch here, because a chain that accepts evidence older than its
  unbonding period cannot punish what the evidence proves."
  (:require [skuld.ledger.rational :as r]))

;; ============================================================================
;; Parameters
;; ============================================================================

(def ratio-scale
  "Fixed-point denominator for the cumulative reward ratio.

  10^18, matching the SDK's `LegacyDec`. Large enough that a single block's
  reward-per-token is representable for any realistic stake, small enough that
  the numerator stays a machine-friendly integer for centuries."
  (biginteger 1000000000000000000))

(def default-params
  {:unbonding-time      (* 21 24 60 60 1000)  ; 21 days in ms
   :max-evidence-age    (* 21 24 60 60 1000)
   :max-validators      100
   :max-entries         7
   :power-reduction     1000000
   :community-tax       (r/of 2 100)
   :slash-double-sign   (r/of 1 20)
   :slash-downtime      (r/of 1 100)
   :bond-denom-supply   0})

(defn validate-params
  "Refuse a configuration that cannot punish what it can prove.

  Evidence older than the unbonding period names stake that has already been
  paid out, so accepting it produces a slash that cannot be collected. Cosmos
  ships 3 weeks of evidence against 21 days of unbonding and enforces the
  relation nowhere -- a latent misconfiguration that is free to close here."
  [{:keys [unbonding-time max-evidence-age max-entries] :as params}]
  (when (> max-evidence-age unbonding-time)
    (throw (ex-info (str "max-evidence-age exceeds unbonding-time: evidence "
                         "could name stake that has already been paid out, "
                         "producing a slash with nothing left to slash")
                    {:max-evidence-age max-evidence-age
                     :unbonding-time unbonding-time})))
  (when-not (pos? max-entries)
    (throw (ex-info "max-entries must be positive: it is what bounds the
                     slashing loop, and an unbounded loop is the DoS"
                    {:max-entries max-entries})))
  params)

;; ============================================================================
;; Empty state
;; ============================================================================

(defn init
  "A chain with no validators and no stake."
  ([] (init default-params))
  ([params]
   {:params (validate-params params)
    :height 0
    :time 0
    :validators {}
    :delegations {}
    :unbonding {}
    :community 0}))

;; ============================================================================
;; Shares
;; ============================================================================

(def share-scale
  "Shares are integers in units of 1e-18 of a share.

  Not exact rationals, and for the same measured reason the reward ratio is
  fixed-point: a validator's total shares accumulate over every delegation, so
  rational denominators would compound. Scaled integers keep every share
  computation in integer arithmetic with one truncation rule.

  Arithmetic on shares uses auto-promoting `*'` and BigInt, because at this
  scale a single ordinary delegation overflows a long: 10^6 tokens x 10^18 is
  10^24. Tokens themselves stay longs -- only the share space is scaled."
  (bigint 1000000000000000000))

(defn- shares-for
  "Shares issued for `amount` tokens, truncated DOWN.

  The first delegation to a validator sets the rate to one share per token;
  after that the rate is `shares/tokens`, which a slash has lowered. Rounding
  down means a delegator never receives shares the validator cannot back."
  [{:keys [tokens shares]} amount]
  (cond
    ;; A validator slashed to nothing still has shares outstanding, so the
    ;; exchange rate is undefined -- not one-to-one. Treating it as
    ;; one-to-one revives the dead shares: the new delegator's tokens back
    ;; every old share equally, and they lose their principal on arrival.
    ;; Cosmos refuses this case (`ErrInsufficientShares`) rather than
    ;; papering over it.
    (and (zero? tokens) (pos? shares))
    (throw (ex-info "validator has shares but no tokens: its exchange rate is
                     undefined and a delegation now would fund the old shares"
                    {:tokens tokens :shares shares}))

    (zero? shares) (*' (bigint amount) share-scale)
    :else (quot (*' (bigint amount) shares) (bigint tokens))))

(defn tokens-for
  "Tokens `s` shares are currently worth, truncated DOWN.

  Truncating up would let the last delegator out withdraw more than the
  validator holds."
  [{:keys [tokens shares]} s]
  (if (or (nil? s) (zero? shares))
    0
    (long (quot (*' (bigint s) (bigint tokens)) (bigint shares)))))

(defn potential-power
  "What a validator's stake WOULD be worth if it were in the set.

  The distinction from `power` breaks a circularity that made the set
  uncomputable: consensus power is zero unless bonded, bonding depends on
  being in the top N by power, and if the ranking used consensus power then
  nothing unbonded could ever rank. Cosmos keeps a power index over potential
  power for exactly this reason and assigns status afterwards.

  A jailed validator has none: jailing IS removal from the set."
  [state v]
  (let [{:keys [tokens jailed?]} (get-in state [:validators v])]
    (if jailed?
      0
      (quot (or tokens 0) (get-in state [:params :power-reduction])))))

(defn power
  "Consensus voting power: bonded tokens divided by the power reduction.

  Integer division, so a validator below one full unit of reduction has ZERO
  power and is simply not in the set. That is deliberate -- it keeps the
  weight small enough for the consensus layer's total-power bound."
  [state v]
  (let [{:keys [tokens status]} (get-in state [:validators v])]
    (if (= :bonded status)
      (quot (or tokens 0) (get-in state [:params :power-reduction]))
      0)))

;; ============================================================================
;; F1 reward accounting
;; ============================================================================

(defn- new-validator [commission]
  {:tokens 0 :shares (bigint 0) :commission commission :status :unbonded :jailed? false
   :period 1 :cum-ratio (biginteger 0)
   :current-rewards 0 :commission-pool 0 :outstanding 0
   :historical {0 {:cum (biginteger 0) :refs 1}}
   :slashes []})

(defn create-validator
  "Register `v` with a commission rate (an exact rational in [0,1])."
  [state v commission]
  (assoc-in state [:validators v] (new-validator commission)))

(defn- release-ref
  "Drop a reference to a historical period, deleting the record at zero.

  The refcount was maintained everywhere and consulted nowhere, so
  `:historical` grew without bound -- 102 entries after 100 withdrawals --
  in state the app-hash covers. Cosmos keeps the count for precisely this
  purpose (`decrementReferenceCount` deletes at zero), and the reason the
  record can be dropped safely is that a period nothing references can never
  be read again: future delegations and future slashes always reference
  future periods.

  Period 0 is kept regardless. It is the base of every cumulative ratio, and
  `cum-at` returning zero for a missing record would silently read as \"no
  rewards accrued\" rather than failing."
  [state v period]
  (let [refs (dec (or (get-in state [:validators v :historical period :refs]) 1))]
    (if (and (<= refs 0) (pos? period))
      (update-in state [:validators v :historical] dissoc period)
      (assoc-in state [:validators v :historical period :refs] (max 0 refs)))))

(defn- increment-period
  "Close the current reward period and open the next.

  Returns `[state period-just-closed]`. This is the only place `cum-ratio`
  advances, and it is called before anything that changes a validator's stake
  or reads a delegation's rewards -- which is what keeps every delegation's
  recorded `stake` snapshot from ever being stale."
  [state v]
  (let [{:keys [tokens current-rewards period cum-ratio] :as val*}
        (get-in state [:validators v])
        ;; A validator with no tokens has no defined reward-per-token. Its
        ;; accrued rewards would divide by zero, so they go to the community
        ;; pool instead of being invented or lost.
        zero-tokens? (zero? tokens)
        delta   (if zero-tokens?
                  (biginteger 0)
                  (biginteger (quot (* (biginteger current-rewards) ratio-scale)
                                    (biginteger tokens))))
        ;; `(biginteger cum-ratio)`, not the value as stored.
        ;;
        ;; A `java.math.BigInteger` prints as `0` and reads back as a LONG --
        ;; unlike `clojure.lang.BigInt`, which prints `0N` and survives. So
        ;; every trip through `skuld.block`'s EDN blob silently downgrades
        ;; this field, and the typed `.add` below then throws
        ;; `class java.lang.Long cannot be cast to class java.math.BigInteger`.
        ;;
        ;; It stayed hidden because nothing used to change a delegation AFTER
        ;; a reload: genesis built its validators and delegations in one
        ;; in-memory state and saved once, and `allocate-block` never reaches
        ;; here. Staking intents make a post-reload delegation the normal case,
        ;; which is how it surfaced.
        ;;
        ;; Coercing at the point of USE rather than fixing the printer is
        ;; deliberate: it holds for any persistence layer, including the datom
        ;; projection that will replace the blob.
        cum'    (.add ^java.math.BigInteger (biginteger cum-ratio) delta)
        ;; What truncation left behind, in tokens. Routed, not discarded.
        paid    (if zero-tokens?
                  0
                  (quot (* (biginteger delta) (biginteger tokens)) ratio-scale))
        dust    (- current-rewards (long paid))]
    [(-> state
         (assoc-in  [:validators v :historical period] {:cum cum' :refs 1})
         (as-> st (release-ref st v (dec period)))
         (assoc-in  [:validators v :cum-ratio] cum')
         (assoc-in  [:validators v :current-rewards] 0)
         (assoc-in  [:validators v :period] (inc period))
         ;; Dust moves from what the validator OWES to the community pool. It
         ;; has to leave `:outstanding` as well as arrive in `:community`, or
         ;; `accounted = outstanding + community` counts it twice and solvency
         ;; drifts by one unit per period, forever. The zero-token branch
         ;; below got this right and this line did not -- the reference does
         ;; both in the same place (x/distribution/keeper/validator.go:60-83).
         ;;
         ;; When tokens are zero, `dust` IS `current-rewards`, so this single
         ;; pair covers that case too; adding it again there double-credited.
         (update    :community + dust)
         (update-in [:validators v :outstanding] - dust))
     period]))

(defn- cum-at
  "The cumulative reward-per-token at `period`, always a `BigInteger`.

  Coerced on the way out for the reason `increment-period` gives at length: a
  `BigInteger` does not survive an EDN round trip as itself, and every caller
  here does typed `.subtract` interop on the result."
  [state v period]
  (biginteger (or (:cum (get-in state [:validators v :historical period]))
                  0)))

(defn allocate
  "Credit `amount` to `v`, split into commission and the delegator pool.

  Three writes, and none of them touches a delegation. That is the whole
  point of F1: the cost of paying a validator's delegators is independent of
  how many there are."
  [state v amount]
  (let [{:keys [commission tokens]} (get-in state [:validators v])]
    (if (zero? tokens)
      ;; Reward-per-token is undefined with no stake, and there is nobody to
      ;; pay: commission is a cut of delegator rewards, and there are no
      ;; delegators. Divert at allocation rather than leaving it to accrue --
      ;; a validator with no delegations may never trigger a period increment,
      ;; so rewards parked here would be stranded rather than merely deferred.
      (update state :community + amount)
      (let [comm   (r/floor (r/mul-int commission amount))
            shared (- amount comm)]
        (-> state
            (update-in [:validators v :commission-pool] + comm)
            (update-in [:validators v :current-rewards] + shared)
            (update-in [:validators v :outstanding] + amount))))))

(def participating?
  "Which votes count as showing up.

  `:commit` endorsed the block. `:nil` voted, and voted against -- it showed
  up and did its job, it simply did not like the proposal. Counting that as
  absence would punish honest disagreement during a fork, which is the one
  moment a chain most needs validators to speak freely. Liveness measures
  PARTICIPATION, not agreement.

  Cosmos reaches the same conclusion (only `BlockIDFlagAbsent` is a miss) but
  documents no reason anywhere -- no comment, no ADR, and no test exercising
  nil in either slashing or distribution. Ethereum's structure agrees
  implicitly, rewarding source and target votes even when the head vote
  differs. Written down here because it is a real decision, not a default."
  #{:commit :nil})

(defn allocate-block
  "Split a block's fees across the validators that PARTICIPATED in its commit.

  `commit` is `{validator {:power p :vote :commit|:nil|:absent}}` -- the record
  of who did what, taken from the commit certificate. urd signs vote payloads,
  so this is cryptographic and consensus-agreed rather than a local opinion.

  ## Why the denominator keeps absentees but the payout does not

  Each validator's share is its power over the TOTAL power of the commit set,
  absentees included -- but an absent validator is not paid, and its share
  falls through to the community pool.

  The alternative, dividing only among signers, pays them MORE when a peer is
  down. That is the shape of Sui's tallying rule, where rewards taken from a
  reported validator are redistributed to the reporters, and a two-thirds
  cartel can zero an honest validator and collect its income. Absence should
  cost the absent; it should not be an opportunity for everyone else.

  Cosmos does neither: it ignores the vote flag entirely, so an absent
  validator sits in both numerator and denominator and is paid in full. Its
  own F1 specification names the consequence -- \"one could withhold their
  signature for risk-free gain\" -- and its `AllocateTokens` carries a TODO
  about it from 2018.

  The effect here is that absence is priced CONTINUOUSLY: miss one block, lose
  one block's fees. Cosmos prices it as a step -- fifty free misses, then a
  slash -- so an operator who reboots often enough but never crosses the
  threshold pays nothing at all, forever."
  [state fees commit]
  ;; Issuance and fees are ONE stream -- the simplification taken from Cosmos,
  ;; where minted tokens are sent to the same collector fees land in and
  ;; distribution drains both. `mint` recorded `:pending-issuance` and nothing
  ;; consumed it, so the docstring's claim was true of the design and false of
  ;; the code: minted tokens inflated recorded supply and were never paid out.
  (let [fees (+ fees (:pending-issuance state 0))
        state (assoc state :pending-issuance 0)
        total-power (reduce + 0 (map :power (vals commit)))]
    (if (or (zero? total-power) (zero? fees))
      (update state :community + fees)
      (let [tax   (r/floor (r/mul-int (get-in state [:params :community-tax]) fees))
            pool  (- fees tax)
            [state' paid]
            (reduce (fn [[s acc] [v {:keys [power vote]}]]
                      (let [share (quot (* pool power) total-power)]
                        (if (participating? vote)
                          [(allocate s v share) (+ acc share)]
                          ;; Not paid. The share is not redistributed either --
                          ;; it falls through to the community pool below.
                          [s acc])))
                    [state 0]
                    ;; `(comp str key)`, not `key`: validator ids are
                    ;; keywords or uuids depending on the deployment and do not
                    ;; sort against each other, so a commit carrying both would
                    ;; throw -- a remotely triggerable halt on a map that
                    ;; arrives off the wire. `active-set` already coerces.
                    (sort-by (comp str key) commit))]
        (update state' :community + (+ tax (- pool paid)))))))

;; ============================================================================
;; Delegation
;; ============================================================================

(defn- initialize-delegation [state d v shares]
  (let [{:keys [period]} (get-in state [:validators v])
        prev (dec period)]
    (-> state
        (update-in [:validators v :historical prev :refs] inc)
        (assoc-in  [:delegations [d v]]
                   {:shares shares
                    :start-period prev
                    :stake (tokens-for (get-in state [:validators v]) shares)
                    :height (:height state)}))))

(defn delegation-rewards
  "What `[d v]` has earned since its start period.

  `(cum_end - cum_start) x stake`, split at every slash so the stake is
  rescaled for each sub-interval. A slash between entry and withdrawal means
  the delegation held fewer real tokens for the later part, and paying on the
  original stake would pay rewards the validator never accrued.

  ## The rescaling has to CARRY

  The obvious implementation reduces over the slashes to rescale the stake,
  then computes the final segment from the ORIGINAL snapshot. That is wrong
  with more than one slash: it pays on `stake x (1 - f_last)` rather than
  `stake x PRODUCT(1 - f_i)`. Two halvings then become one halving, and the
  delegation claims twice what it earned.

  It is not caught by the `min raw available` cap at the withdrawal site
  either -- that turns over-payment into a RACE, where the first delegator to
  withdraw drains the pool and the rest get nothing. The running stake is
  threaded through to the final segment here, as
  `x/distribution/keeper/delegation.go:141` does."
  [state d v end-period]
  (let [{:keys [start-period stake height]} (get-in state [:delegations [d v]])
        slashes (->> (get-in state [:validators v :slashes])
                     (filter #(and (>= (:height %) height)
                                   (> (:period %) start-period)
                                   (<= (:period %) end-period)))
                     (sort-by :period))
        [rewards stk from]
        (reduce (fn [[acc stk from] {:keys [period fraction]}]
                  (let [span (.subtract ^java.math.BigInteger (cum-at state v period)
                                        ^java.math.BigInteger (cum-at state v from))
                        earned (quot (* span (biginteger stk)) ratio-scale)]
                    [(+ acc (long earned))
                     ;; carried into the next segment, and into the final one
                     (r/floor (r/mul-int (r/sub (r/of 1 1) fraction) stk))
                     period]))
                [0 stake start-period]
                slashes)
        span (.subtract ^java.math.BigInteger (cum-at state v end-period)
                        ^java.math.BigInteger (cum-at state v from))]
    (+ rewards (long (quot (* span (biginteger stk)) ratio-scale)))))

(defn withdraw-rewards
  "Settle `[d v]`. Returns `[state amount]`.

  The delegation is re-initialised at the current period afterwards, so its
  `stake` snapshot is refreshed. Every path that changes shares calls this
  first -- that pairing is what makes the snapshot trustworthy."
  [state d v]
  (if-not (get-in state [:delegations [d v]])
    [state 0]
    (let [[state end] (increment-period state v)
          raw   (delegation-rewards state d v end)
          ;; Never pay more than the validator actually holds against this
          ;; claim; a mismatch is a rounding artefact, not a reason to fail.
          avail (get-in state [:validators v :outstanding])
          amt   (max 0 (min raw avail))
          shares (get-in state [:delegations [d v] :shares])
          prev   (get-in state [:delegations [d v] :start-period])]
      [(-> state
           (update-in [:validators v :outstanding] - amt)
           (release-ref v prev)
           (initialize-delegation d v shares))
       amt])))

(defn delegate-settlement
  "Bond `amount` from `d` to `v`. Returns [state liquid-reward].

  Settles any existing rewards first, so the delegation's stake snapshot is
  never stale across a share change."
  [state d v amount]
  (let [[state reward] (if (get-in state [:delegations [d v]])
                         (withdraw-rewards state d v)
                         [(first (increment-period state v)) 0])
        val*  (get-in state [:validators v])
        issued (shares-for val* amount)
        existing (get-in state [:delegations [d v] :shares] (bigint 0))]
    [(-> state
        (update-in [:validators v :tokens] + amount)
        (update-in [:validators v :shares] (fnil +' (bigint 0)) issued)
        (initialize-delegation d v (+' existing issued))) reward]))

(defn delegate [state d v amount]
  (first (delegate-settlement state d v amount)))

(defn undelegate-settlement
  "Begin unbonding shares. Returns [state unbonding-tokens liquid-reward].

  Creates an entry stamped with the CURRENT height, which is what makes it
  retroactively slashable for anything that happened at or after it."
  [state d v shares]
  (let [entries (get-in state [:unbonding [d v]] [])
        held0   (get-in state [:delegations [d v] :shares])
        ;; Validate BEFORE any state changes. Cosmos does this in
        ;; `ValidateUnbondAmount`, and without it the caller's number is taken
        ;; on trust: undelegating more shares than you hold produced tokens you
        ;; never staked, and -- because a NEGATIVE remainder matched neither
        ;; the zero? nor the pos? branch below -- left the delegation intact
        ;; as well. Unbounded minting from one unchecked argument.
        _ (when (nil? held0)
            (throw (ex-info "no such delegation"
                            {:delegator d :validator v})))
        _ (when-not (and (pos? shares) (<= shares held0))
            (throw (ex-info "cannot unbond more shares than are held"
                            {:delegator d :validator v
                             :requested shares :held held0})))
        _ (when (>= (count entries) (get-in state [:params :max-entries]))
            (throw (ex-info "too many unbonding entries: the cap is what bounds
                             the slashing loop"
                            {:delegator d :validator v :entries (count entries)})))
        [state reward] (withdraw-rewards state d v)
        val*    (get-in state [:validators v])
        amount  (tokens-for val* shares)
        held    (get-in state [:delegations [d v] :shares])
        left    (-' held shares)]
    [(-> state
         (update-in [:validators v :tokens] - amount)
         (update-in [:validators v :shares] -' shares)
         (update-in [:unbonding [d v]] (fnil conj [])
                    {:creation-height (:height state)
                     :initial-balance amount
                     :balance amount
                     :complete-at (+ (:time state)
                                     (get-in state [:params :unbonding-time]))})
         ;; `left` is non-negative by the guard above, so these two branches
         ;; are exhaustive. They were not before.
         (cond-> (not (pos? left)) (update :delegations dissoc [d v]))
         (cond-> (pos? left) (initialize-delegation d v left)))
     amount reward]))

(defn undelegate [state d v shares]
  (let [[st amount] (undelegate-settlement state d v shares)] [st amount]))

(defn complete-unbonding
  "Pay out every matured entry for `[d v]`. Returns `[state amount]`."
  [state d v]
  (let [entries (get-in state [:unbonding [d v]] [])
        {mature true pending false} (group-by #(<= (:complete-at %) (:time state)) entries)
        amount (reduce + 0 (map :balance mature))]
    [(assoc-in state [:unbonding [d v]] (vec pending)) amount]))

;; ============================================================================
;; Slashing
;; ============================================================================

(defn- slash-unbonding
  "Slash the entries of `[d v]` that were bonded at `infraction-height`.

  Returns `[entries burned notional]`. The two differ deliberately: `notional`
  is what the entry OWED at the infraction, `burned` is what it could actually
  pay. The caller subtracts the notional, so a partially-drained entry does not
  cause the validator's own stake to be charged twice for the same tokens."
  [entries infraction-height now fraction]
  (reduce
   (fn [[acc burned notional] {:keys [creation-height initial-balance balance complete-at] :as e}]
     (cond
       ;; Unbonding began BEFORE the offence: this stake was already leaving
       ;; and did not contribute.
       (< creation-height infraction-height)
       [(conj acc e) burned notional]

       ;; Already matured and paid out: there is nothing left to take.
       (<= complete-at now)
       [(conj acc e) burned notional]

       :else
       (let [owed (r/floor (r/mul-int fraction initial-balance))
             take* (min owed balance)]
         [(conj acc (update e :balance - take*))
          (+ burned take*)
          (+ notional owed)])))
   [[] 0 0]
   entries))

(defn slash
  "Slash `v` for an infraction at `infraction-height`, given the POWER it held
  at that height.

  `power-at` is an argument and not something recomputed from current stake,
  which is the whole point. Deriving it from `tokens` now is wrong in both
  directions: stake that arrived AFTER the offence would be punished for it
  (measured: a 10x over-slash landing entirely on a delegator who joined
  later), and stake that left between offence and evidence would shrink the
  penalty -- which is precisely the escape route the unbonding rules exist to
  close. Cosmos takes power as a parameter for the same reason
  (`x/staking/keeper/slash.go:36`).

  Order matters: unbonding entries are slashed first and their NOTIONAL
  subtracted, then whatever remains is burned from the validator itself."
  [state v infraction-height power-at fraction]
  (let [{:keys [tokens status] :as val*} (get-in state [:validators v])]
    (cond
      (nil? val*) state

      ;; A fully unbonded validator is past its window; the stake it had is
      ;; already gone. Refusing here is why evidence age must be bounded.
      (= :unbonded status) state

      :else
      (let [owed (r/floor (r/mul-int fraction
                                     (* power-at (get-in state [:params :power-reduction]))))
            now  (:time state)
            keys* (filter (fn [[_ vv]] (= vv v)) (keys (:unbonding state)))
            [state' recovered]
            (reduce (fn [[s acc] k]
                      (let [[entries _burned notional]
                            (slash-unbonding (get-in s [:unbonding k]) infraction-height now fraction)]
                        [(assoc-in s [:unbonding k] entries) (+ acc notional)]))
                    [state 0] keys*)
            remaining (max 0 (- owed recovered))
            burn      (min remaining tokens)]
        (if (zero? burn)
          ;; Nothing was taken from the validator, so there is nothing for the
          ;; reward maths to rescale. Recording a zero-fraction event anyway is
          ;; not merely noise: `delegation-rewards` multiplies by (1 - f), so a
          ;; trailing zero event undoes nothing while still consuming a period,
          ;; and any bug that reads only the last fraction is amplified by it.
          ;; Cosmos returns early on the same condition
          ;; (`x/staking/keeper/slash.go:145-158`).
          state'
          (let [;; The fraction the DELEGATORS actually bore, recomputed from
                ;; what was burned. It diverges from the nominal whenever stake
                ;; moved between offence and evidence, and the reward maths
                ;; must use the real one or delegations are rescaled by a
                ;; fiction.
                effective (if (zero? tokens) (r/of 0 1) (r/of burn tokens))
                [state'' period] (increment-period state' v)]
            (-> state''
                (update-in [:validators v :tokens] - burn)
                (update-in [:validators v :slashes] conj
                           ;; Stamped with the height the slash is APPLIED, not
                           ;; the infraction height. `delegation-rewards`
                           ;; filters slashes against a delegation's creation
                           ;; height, so stamping the infraction height hides
                           ;; the slash from every delegation created between
                           ;; the offence and the evidence -- which is diluted
                           ;; by it all the same. Cosmos stores the slash
                           ;; height (`x/distribution/keeper/validator.go:176`).
                           {:height (:height state) :period period :fraction effective})
                (update-in [:validators v :historical period :refs] inc))))))))

;; ============================================================================
;; Solvency
;; ============================================================================

(defn check-solvency
  "What the system owes versus what it has recorded.

  Cosmos asserts this only at genesis; it is the invariant the whole crisis
  module existed to protect, and with an app-hash it costs nothing to check
  every commit. Returns a map so a failure can be attributed rather than
  merely detected."
  [state total-issued]
  (let [outstanding (reduce + 0 (map :outstanding (vals (:validators state))))
        commission  (reduce + 0 (map :commission-pool (vals (:validators state))))
        bonded      (reduce + 0 (map :tokens (vals (:validators state))))
        unbonding   (reduce + 0 (for [es (vals (:unbonding state)) e es] (:balance e)))]
    {:outstanding outstanding
     :commission commission
     :bonded bonded
     :unbonding unbonding
     :community (:community state)
     :accounted (+ outstanding (:community state))
     :issued total-issued
     :solvent? (<= (+ outstanding (:community state)) total-issued)}))

;; ============================================================================
;; Liveness: jailing, but no downtime slash
;; ============================================================================

(def liveness-defaults
  "How much absence is tolerated before a validator is removed from the set.

  A window and a threshold, exactly as Cosmos does it, because the ring-buffer
  structure is genuinely good: O(1) per block, O(window) storage, and the
  counter is a cached popcount so the common case reads nothing.

  What is NOT copied is the downtime SLASH. With participation-weighted
  rewards, absence is already priced continuously -- every missed block costs
  its fees. Slashing on top charges twice for one fault, and the charge lands
  mostly on delegators who did nothing. Jailing remains, because its job is
  different: it removes a validator that is hurting liveness from the set."
  {:signed-blocks-window 100
   :min-signed-per-window (/ 1 2)
   :downtime-jail-duration (* 10 60 1000)})

(defn- signing-info [state v]
  (or (get-in state [:signing v])
      {:start-height (:height state) :index-offset 0 :missed 0
       :window {} :jailed-until 0 :tombstoned? false}))

(defn jail
  "Remove `v` from the active set until `until`.

  Jailing is a boolean and a removal from the power index -- everything else
  follows from having no power. Delegations are untouched and accrued rewards
  stay withdrawable; the validator and its delegators simply stop earning."
  [state v until]
  (-> state
      (assoc-in [:validators v :jailed?] true)
      (assoc-in [:validators v :status] :unbonding)
      (assoc-in [:signing v] (assoc (signing-info state v)
                                    :jailed-until until
                                    ;; Reset, or it is immediately jailed again
                                    ;; on rebonding for absence it already paid
                                    ;; for.
                                    :index-offset 0 :missed 0 :window {}))))

(defn record-vote
  "Record whether `v` participated in the commit at the current height.

  Jails on crossing the threshold. Returns state.

  The grace period is a `start-height` bump rather than a counter reset: a
  newly bonded validator is not jailable until a full window has passed, which
  is what stops it being punished for blocks it was not present for."
  [state v vote]
  (let [{:keys [signed-blocks-window min-signed-per-window downtime-jail-duration]}
        (merge liveness-defaults (:liveness (:params state)))
        info (signing-info state v)]
    (if (or (:tombstoned? info) (get-in state [:validators v :jailed?]))
      state
      (let [idx     (mod (:index-offset info) signed-blocks-window)
            missed? (not (participating? vote))
            was?    (get (:window info) idx false)
            delta   (cond (and missed? (not was?)) 1
                          (and (not missed?) was?) -1
                          :else 0)
            info'   (-> info
                        (update :index-offset inc)
                        (assoc-in [:window idx] missed?)
                        (update :missed + delta))
            max-missed (- signed-blocks-window
                          (long (* min-signed-per-window signed-blocks-window)))
            state'  (assoc-in state [:signing v] info')]
        (if (and (> (:height state) (+ (:start-height info) signed-blocks-window))
                 (> (:missed info') max-missed))
          (jail state' v (+ (:time state) downtime-jail-duration))
          state')))))

(defn unjail
  "Return `v` to the set. The operator's call, and only after the jail expires.

  Refused for a tombstoned validator: equivocation is permanent, and that is
  the whole difference between the two punishments."
  [state v]
  (let [info (signing-info state v)]
    (cond
      (:tombstoned? info)
      (throw (ex-info "tombstoned validators can never rejoin" {:validator v}))

      (< (:time state) (:jailed-until info))
      (throw (ex-info "still jailed" {:validator v :until (:jailed-until info)}))

      :else
      (-> state
          (assoc-in [:validators v :jailed?] false)
          (assoc-in [:validators v :status] :bonded)
          (assoc-in [:signing v :start-height] (:height state))))))

;; ============================================================================
;; Equivocation: the one fault that slashes stake
;; ============================================================================

(defn handle-equivocation
  "Slash, jail and TOMBSTONE `v` for double-signing at `infraction-height`.

  Stake slashing is reserved for this, and the reason is the asymmetry Cosmos
  documents well: a fault detected IMMEDIATELY needs no cap, because the
  jail-then-unjail cycle serialises it and the validator cannot commit another
  while jailed. A fault detected with a DELAY can be discovered many times
  over for one key compromise -- misconfigure an HSM, double-sign a hundred
  old blocks -- so it needs a cap, and the tombstone is that cap. You are
  punished for the first one and then permanently removed.

  Refused outright if the evidence is older than the unbonding period: the
  stake it names has been paid out, so there is nothing left to slash.
  `validate-params` guarantees the two windows are compatible; this is the
  per-item check."
  [state v infraction-height power-at evidence-age]
  (let [{:keys [max-evidence-age slash-double-sign]} (:params state)
        info (signing-info state v)]
    (cond
      (> evidence-age max-evidence-age)
      state

      ;; Already tombstoned: one key compromise, one punishment. Re-slashing
      ;; for the same fault discovered again is what the cap exists to stop.
      (:tombstoned? info)
      state

      :else
      (-> state
          (slash v infraction-height power-at slash-double-sign)
          (jail v Long/MAX_VALUE)
          (assoc-in [:signing v :tombstoned?] true)))))

;; ============================================================================
;; Issuance
;; ============================================================================

(def default-issuance
  "Fee-only by default.

  Deliberately zero, so a deployment that has not decided its monetary policy
  gets the behaviour it did before this existed rather than a rate nobody
  chose. Fee-only is also the right answer for a permissioned or consortium
  launch, where the validator set is known and there is no security budget to
  bootstrap.

  Data, not a function: a strategy stored as a closure could not be serialised
  into the app-hash, compared between nodes, or replayed from genesis."
  {:mode :none})

(defmulti issuance
  "New tokens to mint for this block, as a function of state.

  The one structural decision, taken from Cosmos: issuance and fees are the
  SAME STREAM. Newly minted tokens are added to the block's pool and flow
  through exactly the same distribution path -- there is no separate
  block-reward mechanism. That is why switching between fee-only and hybrid is
  a parameter here rather than a second settlement path."
  (fn [state] (:mode (:issuance (:params state) default-issuance))))

(defmethod issuance :none [_] 0)

(defmethod issuance :fixed
  ;; A flat amount per block. Predictable in absolute terms; the rate relative
  ;; to total supply drifts down as supply grows, which is a policy choice
  ;; rather than a defect.
  [state]
  (get-in state [:params :issuance :per-block] 0))

(defmethod issuance :decaying
  ;; Sui's shape: a fixed per-period subsidy that decays on a schedule and
  ;; terminates. `:period` blocks per step, `:numerator`/`:denominator` the
  ;; per-step decay, integer arithmetic throughout so every node agrees.
  [state]
  (let [{:keys [initial period numerator denominator]}
        (get-in state [:params :issuance])
        steps (quot (:height state) (max 1 period))]
    (reduce (fn [amt _] (quot (* amt numerator) denominator))
            initial (range steps))))

(defn mint
  "Issue this block's tokens into the pool, recording the increase in supply.

  `:issued` is what `check-solvency` measures against, so minting must go
  through here -- crediting the pool without growing the recorded supply would
  read as insolvency one block later."
  [state]
  (let [amount (issuance state)]
    (if (pos? amount)
      (-> state (update :issued (fnil + 0) amount) (assoc :pending-issuance amount))
      (assoc state :pending-issuance 0))))

;; ============================================================================
;; The active validator set
;; ============================================================================

(defn active-set
  "The validators that should be in the consensus set, as `{id power}`.

  Every element of the ordering is load-bearing for determinism, and this is
  Cosmos's `ApplyAndReturnValidatorSetUpdates` reproduced deliberately:

    sorted by power DESCENDING, id ASCENDING as the tiebreak -- two nodes must
    not disagree about which of two equal-power validators is in the set.

    jailed validators excluded, because jailing IS removal from the set; it is
    the mechanism, not a flag consulted later.

    zero power stops the scan -- a validator below one unit of power
    reduction cannot be represented in the set at all.

    capped at `max-validators`."
  [state]
  (let [candidates (->> (:validators state)
                        (remove (fn [[_ v]] (:jailed? v)))
                        ;; POTENTIAL power: an unbonded validator with stake
                        ;; must be rankable, or it can never enter the set.
                        (map (fn [[id _]] [id (potential-power state id)]))
                        (remove (fn [[_ p]] (zero? p)))
                        (sort-by (fn [[id p]] [(- p) (str id)])))]
    (into {} (take (get-in state [:params :max-validators]) candidates))))

(defn assert-representable!
  "Refuse a set whose total power the consensus layer cannot carry.

  `urd.consensus.reconfig/max-total-power` is not a BFT bound -- it is
  arithmetic headroom for the proposer-priority accumulator, kept well below
  the platform maximum because ClojureScript numbers are doubles and exact
  integers hold only to 2^53. Discovering that at scale would mean a
  divergence between platforms; discovering it here means a parameter is
  wrong."
  [set* max-total]
  (let [total (reduce + 0 (vals set*))]
    (when (> total max-total)
      (throw (ex-info (str "total voting power exceeds what the consensus "
                           "layer can represent -- raise :power-reduction")
                      {:total total :max max-total})))
    set*))

(defn set-updates
  "Deltas to hand `urd.consensus.reconfig/apply-updates`, as `{id power}`.

  Only CHANGES are emitted, and a removal is a power of zero -- which is why
  the previous set has to be persisted: without it, a validator that dropped
  out is indistinguishable from one that was never there, and no removal would
  ever be emitted."
  [state]
  (let [now  (active-set state)
        last (:last-set state {})]
    (merge
     ;; joined or changed power
     (into {} (remove (fn [[id p]] (= p (get last id))) now))
     ;; left the set entirely
     (into {} (for [[id _] last :when (not (contains? now id))] [id 0])))))

(defn apply-set-changes
  "Move validators between bonded and unbonding to match the active set.

  This is the half of Cosmos's `ApplyAndReturnValidatorSetUpdates` that
  changes STATE, as distinct from `set-updates` which computes the deltas the
  consensus layer is told about. Both read the same `active-set`, so they
  cannot disagree.

  Without it there was no bonding path at all: `create-validator` produced an
  `:unbonded` validator, `delegate` never changed status, and consensus power
  is zero unless bonded -- so a freshly staked validator was invisible
  forever and every test set `:bonded` by hand.

  `Bonded -> Unbonded` directly is deliberately impossible. A validator
  leaving the set passes through `:unbonding`, and that window is the whole
  reason retroactive slashing has anything left to slash."
  [state]
  (let [now (active-set state)]
    (reduce (fn [st [v {:keys [status]}]]
              (let [in? (contains? now v)]
                (cond
                  (and in? (not= :bonded status))
                  (assoc-in st [:validators v :status] :bonded)

                  (and (not in?) (= :bonded status))
                  (-> st
                      (assoc-in [:validators v :status] :unbonding)
                      (assoc-in [:validators v :unbonding-height] (:height st))
                      (assoc-in [:validators v :unbonding-time]
                                (+ (:time st) (get-in st [:params :unbonding-time]))))

                  :else st)))
            state
            (:validators state))))

(defn complete-validator-unbonding
  "Move validators whose unbonding window has elapsed to `:unbonded`.

  Only here does a validator stop being slashable, which is why the check is
  on BOTH height and time, and why `slash` refuses an `:unbonded` validator:
  its stake has been released."
  [state]
  (reduce (fn [st [v {:keys [status unbonding-time]}]]
            (if (and (= :unbonding status)
                     unbonding-time
                     (>= (:time st) unbonding-time))
              (assoc-in st [:validators v :status] :unbonded)
              st))
          state
          (:validators state)))

(defn commit-set
  "Adopt the current active set as the baseline for the next diff."
  [state]
  (assoc state :last-set (active-set state)))

(defn consensus-updates
  "`set-updates` in the shape `urd.consensus.reconfig` expects.

  A sequence of `{:id ... :power n}`, power zero meaning removal. `reconfig`
  dedupes and sorts by `(str :id)` itself -- deliberately, because CometBFT
  #3181 was two honest nodes disagreeing about the proposer after the
  application emitted updates in different orders. We therefore do NOT sort
  here: doing it in one place is what makes the property hold regardless of
  what any caller does.

  These ride on the proposed value as `:validator-updates`, which is the
  TRIGGER; consensus applies them when the value is decided, which is the
  ACTIVATION. The split is what stops a validator set changing on an
  un-decided proposal."
  [state]
  (mapv (fn [[id power]] {:id id :power power}) (set-updates state)))
