(ns skuld.staking
  "Staking as datoms: what a sender may ask for, and what the protocol does
  with it.

  ## Why an intent and not a message

  urd already had two envelope kinds -- `:tx-data` for ordinary writes and
  `:registration` for installing an invariant -- each with its own digest and
  its own admission function mirroring the other. A third would have made that
  a pattern, and the pattern is a bad one: every kind is a separate signed
  shape, a separate refusal ordering, and a separate thing a client must
  implement.

  So staking is ordinary tx-data. A sender writes

      [{:urd.stake.intent/op :delegate
        :urd.stake.intent/validator \"<validator id>\"
        :urd.stake.intent/amount 1000}]

  and that goes through the boundary every other write goes through: the same
  signature check, the same nonce, the same pricing, the same storage rules,
  the same invariants. Nothing new on the wire, and a client that can transact
  can stake.

  Solana is the precedent worth naming. Its Stake Program was a builtin inside
  the validator and has since been converted to an ordinary BPF program
  invoked like any other; the runtime no longer owns staking, it READS the
  state staking produces. This is the same move in urd's vocabulary, where the
  ordinary programming model is datoms rather than accounts.

  ## An intent is inert, and that is the security argument

  Writing one of these datoms moves nothing. It records that a sender asked.
  `apply` runs at the end of the block, re-validates every intent against
  state the sender does not control -- their balance, the shares they actually
  hold, whether the validator exists -- and only then moves value. A malformed,
  unaffordable or simply wrong intent is refused there, having paid its fee for
  the bytes.

  Two things follow, and both are deliberate:

  - The ACTOR is never read from the datoms. `apply` is handed
    `[sender intent]` pairs by `skuld.block`, which knows who signed each
    transaction. A `:urd.stake.intent/delegator` field would be a field the
    sender writes, and taking the actor from user data is the mistake
    `skuld.ledger.authz/verified-author?` exists to avoid.
  - A refused intent does not throw. `stake/undelegate` throws on more shares
    than are held -- correctly, it is a programming error there -- but here the
    argument came off the wire, so it is an ordinary refusal. A block that
    could be halted by one bad intent would be a denial of service anyone could
    trigger for the price of a transaction.

  ## The delegator is an account namespace

  Not a fresh identifier. You need an account to hold the tokens you are
  delegating, an account IS a namespace (the hex of a genesis hash), and
  keying delegations by it therefore costs nothing and gives every delegation
  an owner the protocol can already authenticate. `skuld.ledger.stake` keeps
  delegator ids opaque, so it needs no change to accept them."
  (:require [netz.identity :as identity]
            [skuld.validator-keys :as keys]
            [skuld.ledger.authz :as authz]
            [skuld.wire :as wire]
            [urd.crypto :as crypto]
            [urd.wire :as uw]
            [skuld.ledger.stake :as stake]))

(def schema
  [{:db/ident :urd.stake.intent/op
    :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/validator
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/amount
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   ;; Commission as a numerator and a denominator, not a rational. datahike
   ;; has `db.type/bigint` and `db.type/bigdec` and no ratio type, and
   ;; `skuld.ledger.rational` explains why the rate itself must stay exact: a
   ;; commission is bounded and never accumulated, which is precisely the case
   ;; where exact rationals are free. Two longs reconstruct it exactly and
   ;; survive a digest, which a `Ratio` does not -- `hasch/edn-hash` has no
   ;; coercion for one.
   {:db/ident :urd.stake.intent/recipient-genesis :db/valueType :db.type/string :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/consensus-key :db/valueType :db.type/string :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/key-proof :db/valueType :db.type/string :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/commission-num
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.intent/commission-den
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}])

(def ops
  "The operations a sender may request.

  `:redelegate` is deliberately absent. Cosmos has it and pays for it with the
  transitive-redelegation rules that stop `redelegation hopping` -- an
  immature redelegation into a validator blocks new ones out of it, which is a
  whole state machine of its own. Undelegate-then-delegate is the same thing
  at the cost of an unbonding period, and adding the fast path before the slow
  one works is how the hard part gets skipped."
  #{:fund-account :create-validator :delegate :undelegate :withdraw-rewards :withdraw-commission :unjail})

(defn intents
  "The intents in `datoms`, as maps, in a deterministic order.

  Reads PRODUCED datoms rather than submitted forms. That is the same rule the
  rest of this system runs on and it has been got wrong three times: submitted
  forms do not name what a transaction touches, so a `:db/retractEntity` or a
  lookup ref would hide an intent from anything reading the request instead of
  the result.

  Only ADDED datoms count. Retracting an intent attribute is not a request."
  [datoms]
  (->> datoms
       (filter (fn [dt] (and (nth dt 4) (= "urd.stake.intent" (namespace (nth dt 1))))))
       (group-by (fn [dt] (nth dt 0)))
       (sort-by key)
       (mapv (fn [[e dts]]
               (into {:db/id e}
                     (map (fn [dt] [(nth dt 1) (nth dt 2)]))
                     dts)))))

(defn- commission-of
  "The commission rate, or nil if it is not a rate.

  Out of [0,1] is refused rather than clamped: a validator that asked for 150%
  and silently got 100% has been given something it did not ask for, and the
  refusal is free to state."
  [{:urd.stake.intent/keys [commission-num commission-den]}]
  (when (and (integer? commission-num) (integer? commission-den)
             (pos? commission-den) (<= 0 commission-num commission-den))
    (/ (bigint commission-num) (bigint commission-den))))

(defn- tokens->shares
  "Shares worth `amount` tokens of `v`, for undelegation.

  A sender asks in TOKENS because that is the unit they think in and the unit
  their balance is denominated in; `stake/undelegate` takes SHARES because
  that is what survives a slash. Converting here rather than exposing shares
  is what keeps a slash invisible to the request: the same intent means the
  same fraction of the same stake whether or not the validator was slashed
  between signing and application."
  [state d v amount]
  (let [{:keys [tokens shares]} (get-in state [:validators v])
        held (get-in state [:delegations [d v] :shares])]
    (when (and held tokens shares (pos? tokens) (pos? amount))
      (let [want (quot (*' (bigint amount) shares) (bigint tokens))]
        ;; Asking for at least what you hold unbonds everything, rather than
        ;; failing on a rounding difference the sender cannot see.
        (min held (max (bigint 1) want))))))

(defn consensus-key-bytes [chain owner key]
  (uw/signing-bytes {:kind :skuld/validator-key-v2 :chain chain :owner owner :public-key key}))

(defn- base64url-length [bytes]
  (quot (+ (* 4 bytes) 2) 3))

(defn- proven-key? [chain sender key proof]
  (try
    (and chain (string? key) (= (base64url-length keys/public-size) (count key))
         (string? proof) (= (base64url-length keys/proof-size) (count proof))
         (let [public (crypto/base64->bytes key)
               signature (crypto/base64->bytes proof)]
           (and (= key (crypto/bytes->base64 public))
                (= proof (crypto/bytes->base64 signature))
                (keys/verify-proof public (consensus-key-bytes chain sender key) signature))))
    (catch Exception _ false)))

(defn- decode-genesis [encoded]
  (try
    (when (wire/bounded-text? encoded 4096)
      (let [g (wire/decode-frame (crypto/base64->bytes encoded) 3072)]
        (when (and (identity/genesis? g)
                   (= #{:netz/version :netz/rotation-keys :netz/rotation-threshold
                        :netz/operational-keys :netz/revocation-commit} (set (keys g)))
                   (every? #(re-matches #"[0-9a-f]{64}" %)
                           (concat (:netz/rotation-keys g) (:netz/operational-keys g)
                                   [(:netz/revocation-commit g)])))
          (into (sorted-map) g))))
    (catch Exception _ nil)))

(defn- apply-one
  "Apply one intent. Returns `{:state s :ok? bool :reason kw :debit n :credit n}`.

  Never throws. Everything here arrived over the wire."
  [state balance-of sender {:urd.stake.intent/keys [op validator amount recipient-genesis consensus-key key-proof] :as intent}
   {:keys [chain require-consensus-key? liquid-balance]}]
  (let [refuse (fn [reason] {:state state :ok? false :reason reason})]
    (cond
      (not (contains? ops op)) (refuse :unknown-op)
      (= op :fund-account)
      (if-let [g (decode-genesis recipient-genesis)]
        (let [recipient (authz/namespace-for g)]
          (cond
            (not (and (int? amount) (pos? amount))) (refuse :bad-amount)
            (< (balance-of sender) amount) (refuse :insufficient-balance)
            (and (not= sender recipient)
                 (> (+' (liquid-balance recipient) amount) Long/MAX_VALUE)) (refuse :balance-overflow)
            :else {:state state :ok? true :debit amount :recipient recipient
                   :genesis g}))
        (refuse :invalid-genesis))
      (not (string? validator)) (refuse :no-validator)

      :else
      (case op
        :create-validator
        (cond
          (get-in state [:validators validator]) (refuse :validator-exists)
          (nil? (commission-of intent)) (refuse :bad-commission)
          ;; A validator is created by the account that will operate it, and
          ;; the id is its own namespace. Cosmos separates the OPERATOR
          ;; address from the CONSENSUS address for the same reason -- the
          ;; consensus key is online and signs every block, and an online key
          ;; that can also move the stake is a validator you lose by
          ;; compromising the machine it runs on. Here the split is already
          ;; there: `urd.consensus.attest` holds the vote key and knows
          ;; nothing about accounts.
          (not= validator sender) (refuse :not-your-namespace)
          (and (or require-consensus-key? consensus-key key-proof)
               (not (proven-key? chain sender consensus-key key-proof))) (refuse :invalid-consensus-key)
          :else {:state (cond-> (stake/create-validator state validator (commission-of intent))
                          consensus-key (assoc-in [:validators validator :consensus-key] consensus-key))
                 :ok? true})

        :withdraw-rewards
        (if (get-in state [:delegations [sender validator]])
          (let [[st reward] (stake/withdraw-rewards state sender validator)]
            {:state st :credit reward :ok? true})
          (refuse :no-delegation))

        :withdraw-commission
        (cond
          (not= sender validator) (refuse :not-your-namespace)
          (nil? (get-in state [:validators validator])) (refuse :no-such-validator)
          :else (let [commission (get-in state [:validators validator :commission-pool])]
                  {:ok? true :credit commission
                   :state (-> state (assoc-in [:validators validator :commission-pool] 0)
                              (update-in [:validators validator :outstanding] - commission))}))

        :unjail
        (cond
          (not= sender validator) (refuse :not-your-namespace)
          (not (get-in state [:validators validator :jailed?])) (refuse :not-jailed)
          :else (try {:state (stake/unjail state validator) :ok? true}
                     (catch clojure.lang.ExceptionInfo _ (refuse :cannot-unjail))))

        :delegate
        (cond
          (not (get-in state [:validators validator])) (refuse :no-such-validator)
          (not (and (integer? amount) (pos? amount))) (refuse :bad-amount)
          (< (balance-of sender) amount) (refuse :insufficient-balance)
          :else (try
                  (let [[st reward] (stake/delegate-settlement state sender validator amount)]
                    {:state st :ok? true :debit amount :credit reward})
                  (catch Throwable _ (refuse :refused))))

        :undelegate
        (cond
          (not (get-in state [:validators validator])) (refuse :no-such-validator)
          (not (and (integer? amount) (pos? amount))) (refuse :bad-amount)
          (nil? (get-in state [:delegations [sender validator]])) (refuse :no-delegation)
          :else
          (if-let [shares (tokens->shares state sender validator amount)]
            (try
              (let [[st _tokens reward] (stake/undelegate-settlement state sender validator shares)]
                ;; No credit here. Tokens are RELEASED when the unbonding
                ;; entry matures, not when it is created -- that window is the
                ;; whole reason retroactive slashing has anything left to
                ;; slash, and crediting now would let a validator equivocate
                ;; and its delegators walk before the evidence arrives.
                {:state st :ok? true :credit reward})
              (catch Throwable _ (refuse :refused)))
            (refuse :bad-amount)))))))

(defn apply-intents
  "Apply `pairs` of `[sender intent]` in order.

  Returns `{:state s :debits {ns n} :results [...]}`. `:debits` are the
  balance movements the caller must transact -- this namespace does not touch
  the database, so that the whole of it stays a pure function of state and
  requests, which is what makes two validators applying the same block agree."
  ([state balance-of pairs] (apply-intents state balance-of pairs {}))
  ([state balance-of pairs context]
   (reduce (fn [{:keys [state debits results recipient-identities]} [sender intent]]
             (let [;; The balance a later intent is checked against MUST net off
                   ;; what an earlier one in the same block already spent. The
                   ;; debits are transacted once, after every intent has been
                   ;; applied, so `balance-of` reads a database that still shows
                   ;; the pre-block balance to all of them.
                   ;;
                   ;; Without this, two delegations of the same tokens both
                   ;; pass: measured at 6,000,000 delegated twice from a balance
                   ;; of 10,000,000, giving a validator 12,000,000 of bonded
                   ;; stake that nobody held. Minting, from one stale read.
                   spendable (fn [ns] (-' (balance-of ns) (get debits ns 0)))
                   {:keys [ok? reason debit credit recipient genesis] :as r}
                   (apply-one state spendable sender intent
                              (assoc context :liquid-balance
                                     (fn [ns] (-' ((:liquid-balance context balance-of) ns) (get debits ns 0)))))
                   ;; The balance a LATER intent in the same block sees must
                   ;; include what an earlier one spent, or two delegations of
                   ;; the whole balance both pass.
                   debits' (cond-> debits
                             debit (update sender (fnil + 0) debit)
                             recipient (update recipient (fnil - 0) debit)
                             (and credit (pos? credit)) (update sender (fnil - 0) credit))]
               {:state (:state r)
                :debits debits'
                :recipient-identities (cond-> recipient-identities genesis (assoc recipient genesis))
                :results (conj results {:sender sender :op (:urd.stake.intent/op intent)
                                        :ok? ok? :reason reason})}))
           {:state state :debits {} :results []}
           pairs)))
