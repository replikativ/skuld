(ns skuld.block
  "One block: the whole application, in the order it has to happen.

  Everything below this namespace is a pure function or a single-transaction
  boundary. This is where they compose into the thing a validator actually
  runs, and the composition is almost entirely about ORDER.

  ## The order is load-bearing

      mint -> allocate -> liveness -> transactions -> staking intents
           -> set changes -> persist -> conservation

  Taken from Cosmos, where it is `mint -> distribution -> slashing ->
  evidence -> staking-EndBlock` and the comment explaining it is worth more
  than the code: distribution must run BEFORE slashing so that rewards are
  allocated against the stake distribution that actually did the work. Slash
  first and you have allocated rewards against stake that no longer exists,
  leaving them stranded with nothing to pay them from.

  The same reasoning puts liveness before transactions here: a validator
  jailed this block should not be paid for it, and jailing is what removes it
  from the set.

  ## Why the stake state is persisted into the same database

  Not as a convenience. urd's app-hash exists to catch divergence one block
  after it happens, and it covers what is in the database. Stake state held
  beside the database is stake state where two nodes can silently disagree
  about a balance forever -- which is precisely the failure `apphash` defaults
  to REQUIRED in order to prevent.

  It is stored two ways, deliberately:

    an entity per validator, delegation and unbonding pair, with the fields an
    invariant must read as real attributes -- see the projection note further
    down, and `save-stake-tx-data`. It used to be one EDN blob under
    `:urd.stake/state`, rewritten whole every block; that attribute is gone.

    :urd.stake/globals the scalars that are not per-entity: height, time, the
                       community pool, the last announced set.
    :urd.stake/power   one datom per bonded validator, so an invariant can gate
                       on whether the sender is a current validator.

  Both are in the `urd.stake` namespace, which `ownership/protocol-attribute?`
  refuses to let any sender write."
  (:require [clojure.edn :as edn]
            [boring.core :as cbor]
            [hasch.core :as hasch]
            [urd.crypto :as crypto]
            [datahike.api :as d]
            [skuld.ledger.account :as account]
            [skuld.ledger.cost :as cost]
            [skuld.transaction :as transaction]
            [skuld.ledger.stake :as stake]
            [skuld.ledger.storage :as storage]
            [skuld.boundary :as boundary]
            [skuld.deploy :as deploy]
            [skuld.conservation :as conservation]
            [skuld.staking :as staking]
            [skuld.wire :as wire]))

(def default-epoch-length
  "Blocks per epoch: how long a validator set stays put.

  Stake-driven set changes are held to the epoch boundary; jailing is not. The
  reasons pull in opposite directions and both are real.

  FOR holding them: round-robin's proposer is `(mod height (count
  validators))` over the sorted ids, so every set change reindexes the whole
  rotation. Once staking is reachable from a transaction, that index is
  something an attacker can churn on demand. Cosmos's ADR-039 wants epochs for
  the same stability -- it names threshold cryptography, which cannot run a DKG
  that outlives its own validator set, and light-client proof size. Solana
  bounds the same thing differently, with a rate limit of about 9% of active
  stake per epoch.

  AGAINST holding them: ADR-039 is equally clear about the cost, and jailing is
  where it bites. A jailed validator that stays in the set keeps taking
  proposer turns it will not answer, so deferring an involuntary removal
  defeats the purpose of having one -- the mechanism exists to remove a
  validator that is hurting liveness NOW.

  So: economic churn waits for the boundary, provable absence does not. The
  griefing vector ADR-039 mentions -- a validator timing an infraction to
  remove itself from proposer duty -- is real and is the price."
  10)

(def schema
  [{:db/ident :urd.stake/id
    :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.stake/storage-initialized :db/valueType :db.type/boolean
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake/block-pending? :db/valueType :db.type/boolean
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake/block-checkpoint :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one :db/noHistory true}
   ;; Global scalars only: height, time, community pool, pending issuance, the
   ;; last announced set. Bounded by `max-validators`, not by adoption.
   {:db/ident :urd.stake/globals
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake/validator
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.stake/power
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake/fees-through
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}

   ;; ---- One entity per validator ----------------------------------------
   ;;
   ;; The fields an INVARIANT needs to read are attributes; everything else is
   ;; a bounded per-validator blob. `:shares` and `:tokens` are what
   ;; `delegator-shares` and `positive-delegation` are stated over, and a
   ;; Datalog query cannot see inside a string.
   {:db/ident :urd.stake.validator/id
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.stake.validator/tokens
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   ;; `db.type/bigint` holds a `clojure.lang.BigInt` exactly and `sum`
   ;; aggregates over it -- both checked, because the whole share-conservation
   ;; invariant rests on them.
   {:db/ident :urd.stake.validator/shares
    :db/valueType :db.type/bigint
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.validator/status
    :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.validator/jailed?
    :db/valueType :db.type/boolean
    :db/cardinality :db.cardinality/one}
   ;; commission, period, cum-ratio, historical, slashes, reward pools, and the
   ;; signing window. Bounded: `historical` is refcounted and pruned, the
   ;; window is `signed-blocks-window` entries, and there are at most
   ;; `max-validators` of these.
   {:db/ident :urd.stake.validator/internal
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}

   ;; ---- One entity per delegation ---------------------------------------
   ;;
   ;; THE point of the projection. Delegations are the only part that grows
   ;; with adoption, and datahike writes no datom for an unchanged value, so a
   ;; block that touches one delegation writes one delegation.
   {:db/ident :urd.stake.delegation/id
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.stake.delegation/delegator
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.delegation/validator
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.delegation/shares
    :db/valueType :db.type/bigint
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.stake.delegation/internal
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}

   ;; ---- One entity per unbonding pair -----------------------------------
   {:db/ident :urd.stake.unbonding/id
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.stake.unbonding/entries
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}])

;; ============================================================
;; The stake projection
;; ============================================================
;;
;; The stake model USED to be one EDN blob under `:urd.stake/state`, rewritten
;; whole on every block. Measured on this repo:
;;
;;     4 validators,      0 delegations       1.7 KB
;;     4 validators,  1,000 delegations     114   KB
;;   100 validators, 10,000 delegations    1160   KB
;;
;; written and covered by the app-hash EVERY BLOCK. That is a wall, and it is
;; also opaque: an invariant is a Datalog query, and no query can look inside a
;; string.
;;
;; So: an entity per validator, per delegation and per unbonding pair, with the
;; fields invariants read as real attributes. datahike writes NO datom for an
;; unchanged value -- measured at 0 tx-datoms for 100 unchanged entities and 2
;; for one changed -- so persistence became proportional to CHANGE rather than
;; to total size.
;;
;; What stays in a blob is bounded by construction: a validator's reward
;; internals and signing window (there are at most `max-validators` of these,
;; each a fixed size), a delegation's period snapshot, and an unbonding pair's
;; entries (capped at `max-entries`). Splitting those further would add datoms
;; without making any invariant expressible.
;;
;; Ids travel through `pr-str`/`read-string` rather than `str`/`keyword`. A
;; validator id is a namespace string in production and a keyword in most
;; tests, and `(str :v1)` loses the difference: `read-string` gives back
;; exactly what went in, for both.

(defn- id->s [x] (pr-str x))
(defn- s->id [s] (edn/read-string s))

(def ^:private validator-attrs
  "The validator fields that are real attributes, and therefore queryable."
  {:urd.stake.validator/tokens  :tokens
   :urd.stake.validator/shares  :shares
   :urd.stake.validator/status  :status
   :urd.stake.validator/jailed? :jailed?})

(defn- validator-tx-data [st]
  (vec (for [[v val*] (sort-by (comp str key) (:validators st))]
         (into {:urd.stake.validator/id (id->s v)
                :urd.stake.validator/internal
                (pr-str {:rest (apply dissoc val* (vals validator-attrs))
                         :signing (get-in st [:signing v])})}
               (map (fn [[attr k]] [attr (get val* k)]))
               validator-attrs))))

(defn- delegation-tx-data [st]
  (vec (for [[[d v] del] (sort-by (comp str key) (:delegations st))]
         {:urd.stake.delegation/id (id->s [d v])
          :urd.stake.delegation/delegator (id->s d)
          :urd.stake.delegation/validator (id->s v)
          :urd.stake.delegation/shares (:shares del)
          :urd.stake.delegation/internal (pr-str (dissoc del :shares))})))

(defn- unbonding-tx-data [st]
  (vec (for [[k entries] (sort-by (comp str key) (:unbonding st))]
         {:urd.stake.unbonding/id (id->s k)
          :urd.stake.unbonding/entries (pr-str entries)})))

(defn- globals-of [st]
  (select-keys st [:height :time :community :issued :pending-issuance :last-set :last-validator-updates]))

(defn- existing-ids
  "The ids currently stored under `attr`."
  [db attr]
  (into #{} (map first) (d/q [:find '?id :where ['?e attr '?id]] db)))

(defn- vanished-tx-data
  "Datoms neutralising rows the model no longer has.

  Without this the projection is LOSSY IN THE WORST DIRECTION. `stake/undelegate`
  dissocs a delegation when its last share is unbonded, so it simply stops
  appearing in `(:delegations st)` -- and a `save` that only writes what the
  model contains leaves the old row behind with its FULL share count. The next
  block reads that row back, so the delegation resurrects; and
  `conservation/delegator-shares` compares the sum of delegation shares against
  the validator's, sees a validator at zero and a delegation at full, and halts
  every node. Permanently, because the datom is persisted and replayed on
  restart.

  A delegator triggers it by unbonding completely -- ordinary use, not an
  attack -- for the price of two transactions.

  Zeroing rather than retracting: `load-stake` already drops zero-share rows
  and zero-power validators, so a zero is the tombstone the read path already
  understands. Real retraction needs the entity ids and is worth doing to stop
  the rows accumulating, but it is a storage question rather than a correctness
  one, and this is the correctness fix."
  [db st]
  (let [live-delegations (into #{} (map (fn [k] (id->s k))) (keys (:delegations st)))
        live-unbonding   (into #{} (map (fn [k] (id->s k))) (keys (:unbonding st)))
        live-validators  (into #{} (map (fn [v] (id->s v))) (keys (:validators st)))
        live-power       (into #{} (map (fn [[v _]] (str v))) (stake/active-set st))]
    (into
     []
     cat
     [;; A delegation that is gone reads back as zero shares.
      (for [id (sort (existing-ids db :urd.stake.delegation/id))
            :when (not (contains? live-delegations id))]
        {:urd.stake.delegation/id id :urd.stake.delegation/shares (bigint 0)})
      ;; An unbonding pair whose entries all matured.
      (for [id (sort (existing-ids db :urd.stake.unbonding/id))
            :when (not (contains? live-unbonding id))]
        {:urd.stake.unbonding/id id :urd.stake.unbonding/entries (pr-str [])})
      ;; A validator removed from the model entirely. Zero tokens AND zero
      ;; shares together, or `no-zombie-shares` would fire on the tombstone.
      (for [id (sort (existing-ids db :urd.stake.validator/id))
            :when (not (contains? live-validators id))]
        {:urd.stake.validator/id id
         :urd.stake.validator/tokens 0
         :urd.stake.validator/shares (bigint 0)
         :urd.stake.validator/status :unbonded
         :urd.stake.validator/jailed? false
         :urd.stake.validator/internal (pr-str {:rest {}})})
      ;; `:urd.stake/power` exists so an invariant can ask whether the sender
      ;; is a CURRENT validator. A row left behind after a validator leaves the
      ;; active set answers that question wrongly, forever.
      (for [id (sort (existing-ids db :urd.stake/validator))
            :when (not (contains? live-power id))]
        {:urd.stake/validator id :urd.stake/power 0})])))

(defn save-stake-tx-data
  "Persist `st` as datoms, plus the queryable power projection.

  Takes the DATABASE, because a projection has to say what is no longer there
  as well as what is -- see `vanished-tx-data`, and note that the first version
  of this function did not, which made a complete undelegation halt the chain."
  [db st through]
  (into (into [{:urd.stake/id :singleton
                :urd.stake/globals (pr-str (globals-of st))
                :urd.stake/fees-through through}]
              (concat (validator-tx-data st)
                      (delegation-tx-data st)
                      (unbonding-tx-data st)
                      (vanished-tx-data db st)))
        (for [[v p] (stake/active-set st)]
          {:urd.stake/validator (str v) :urd.stake/power p})))

(defn- load-validators [db]
  (into {}
        (for [[id tokens shares status jailed? internal]
              (d/q '[:find ?id ?tokens ?shares ?status ?jailed ?internal
                     :where
                     [?e :urd.stake.validator/id ?id]
                     [?e :urd.stake.validator/tokens ?tokens]
                     [?e :urd.stake.validator/shares ?shares]
                     [?e :urd.stake.validator/status ?status]
                     [?e :urd.stake.validator/jailed? ?jailed]
                     [?e :urd.stake.validator/internal ?internal]]
                   db)
              ;; A TOMBSTONE, not a validator: `vanished-tx-data` neutralises a
              ;; removed validator by zeroing it and emptying its internals.
              ;; A freshly created validator is also at zero tokens and zero
              ;; shares, but carries its commission, period and historical
              ;; records -- which is what tells the two apart.
              :when (not (and (zero? tokens) (zero? shares)
                              (empty? (:rest (edn/read-string internal)))))]
          [(s->id id) (assoc (:rest (edn/read-string internal))
                             :tokens tokens :shares shares
                             :status status :jailed? jailed?)])))

(defn- load-signing [db]
  (into {}
        (keep (fn [[id internal]]
                (when-let [sg (:signing (edn/read-string internal))]
                  [(s->id id) sg])))
        (d/q '[:find ?id ?internal
               :where
               [?e :urd.stake.validator/id ?id]
               [?e :urd.stake.validator/internal ?internal]]
             db)))

(defn- load-delegations [db]
  (into {}
        ;; Zero-share rows are gone as far as the model is concerned. See
        ;; `save-stake-tx-data` on why they are still in the database.
        (keep (fn [[id shares internal]]
                (when-not (zero? shares)
                  [(s->id id) (assoc (edn/read-string internal) :shares shares)])))
        (d/q '[:find ?id ?shares ?internal
               :where
               [?e :urd.stake.delegation/id ?id]
               [?e :urd.stake.delegation/shares ?shares]
               [?e :urd.stake.delegation/internal ?internal]]
             db)))

(defn- load-unbonding [db]
  (into {}
        (keep (fn [[id entries]]
                (let [es (edn/read-string entries)]
                  (when (seq es) [(s->id id) es]))))
        (d/q '[:find ?id ?entries
               :where
               [?e :urd.stake.unbonding/id ?id]
               [?e :urd.stake.unbonding/entries ?entries]]
             db)))

(defn load-stake
  "The persisted stake state, or a fresh one.

  Reassembled from datoms rather than read out of one blob -- see the
  projection note above. `params` is supplied by the caller and never
  persisted: it is node configuration, and a chain whose parameters came back
  out of its own database could not have them changed by anything but a
  migration."
  [db params]
  (if-let [g (ffirst (d/q '[:find ?g :where [?e :urd.stake/id :singleton]
                            [?e :urd.stake/globals ?g]] db))]
    (merge (stake/init params)
           (edn/read-string g)
           {:validators (load-validators db)
            :delegations (load-delegations db)
            :unbonding (load-unbonding db)}
           (let [sg (load-signing db)]
             (when (seq sg) {:signing sg})))
    (stake/init params)))

(defn- fees-through [db]
  (or (ffirst (d/q '[:find ?t :where [?e :urd.stake/id :singleton]
                     [?e :urd.stake/fees-through ?t]] db))
      0))

(defn- postcondition-refusal [db policy env admission]
  (if (contains? env :application)
    ;; The callback already did the metered work. Discard application writes,
    ;; retaining its authenticated fee and nonce when the storage check fails.
    (let [{:keys [eid balance nonce]} (account/account db (:sender env))]
      (assoc (dissoc admission :apply)
             :apply (account/charge-tx-data db {:from-eid eid :from-balance balance
                                                :from-nonce nonce :fee (:fee admission)})))
    (account/refusal-settlement db env (:schedule policy) admission)))

(def max-envelopes 8)
(def max-block-bytes (* 4 1024 1024))
(def max-preparation-units 131072)
(def max-settlement-datoms 1024)

(defn- block-frames [txs]
  (when-not (and (or (nil? txs) (sequential? txs))
                 (<= (bounded-count (inc max-envelopes) txs) max-envelopes))
    (throw (ex-info "Too many envelopes or invalid transaction sequence" {:reason :block-envelope-limit})))
  (loop [txs (seq txs) frames [] size 0]
    (if txs
      (let [x (first txs)
            frame (cond
                    (bytes? x) x
                    (not (map? x)) (wire/encode-envelope nil)
                    (transaction/bounded-input? x 262144 80 max-block-bytes) (wire/encode-envelope x)
                    :else (throw (ex-info "Decoded envelope exceeds block input limits"
                                          {:reason :block-input-limit})))
            size (+ size (alength ^bytes frame))]
        (when (> size max-block-bytes)
          (throw (ex-info "Block envelope bytes exceed allowance" {:reason :block-byte-limit})))
        (recur (next txs) (conj frames frame) size))
      {:frames frames :bytes size})))

(defn transactions-fit?
  "Check structural envelope count and byte limits before voting on a transaction batch."
  [txs]
  (try (block-frames txs) true (catch Exception _ false)))

(defn- settlement-report [db admission remaining]
  (or (::boundary/report admission)
      (if (:ok? admission)
        (try
          (cost/prepare db (:apply admission) Long/MAX_VALUE remaining)
          (catch clojure.lang.ExceptionInfo e
            (when-not (= :block-preparation-limit (:error (ex-data e))) (throw e))))
        ;; The fee and nonce bookkeeping for an authenticated refusal has
        ;; reserved capacity, bounded by the number of envelopes in a block.
        (d/with db (:apply admission)))))

(defn- prepare-envelope [conn policy frame remaining settlement-left intents]
  (let [[env refusal] (wire/decode-envelope frame)
        admission (cond
                    refusal {:ok? false :reason refusal :fee 0 :apply []}
                    (> (count (select-keys env [:registration :tx-data :application])) 1)
                    {:ok? false :reason :ambiguous-envelope :fee 0 :apply []}
                    (contains? env :application)
                    (if-let [admit (:admit-application policy)]
                      (let [r (admit @conn policy env)]
                        (cond-> r (:ok? r) (update :apply conj {:db/id "datahike.tx" :urd/sender (:sender env)})))
                      {:ok? false :reason :unsupported-application :fee 0 :apply []})
                    (contains? env :registration)
                    (deploy/admit-block-registration @conn policy env)
                    :else (boundary/admit-prepared conn policy env remaining))
        receipt (dissoc admission ::boundary/report)
        rate (:storage-rate policy storage/default-rate)
        protect-fee (fn [r]
                      (if (> (:fee r) (storage/spendable @conn (:sender env) rate))
                        {:ok? false :reason :insufficient-spendable :fee 0 :apply []}
                        r))]
    (if-not (seq (:apply receipt))
      receipt
      (let [report (settlement-report @conn admission remaining)
            n (count (:tx-data report))
            refuse! (fn [reason]
                      (let [refused (postcondition-refusal @conn policy env receipt)]
                        (protect-fee (assoc refused :ok? false :reason reason))))]
        (cond
          (not (:ok? receipt)) (protect-fee receipt)
          (nil? report) {:ok? false :reason :block-preparation-limit :fee 0 :apply []}
          (and (:ok? receipt) (> n max-settlement-datoms)) (refuse! :settlement-limit)
          (and (:ok? receipt) (> n @settlement-left))
          {:ok? false :reason :block-settlement-limit :fee 0 :apply []}
          :else
          (let [accounting (try (storage/usage-delta report)
                           (catch clojure.lang.ExceptionInfo e
                             (if (#{:storage-transfer-limit :unowned-storage} (:reason (ex-data e))) (:reason (ex-data e)) (throw e))))
                delta (when (map? accounting) accounting)
                terms (when (:tx-data env) (:storage-terms env))
                recipients (storage/transfer-recipients report (:sender env))
                owners (conj (set (keys delta)) (:sender env))
                usage (into {} (for [k owners] [k (+ (storage/recorded @conn k) (get delta k 0))]))
                balances (into {} (for [k owners] [k (:balance (account/account (:db-after report) k) 0)]))
                short (storage/check {:balances balances :usage usage :rate rate})
                counters (for [[k change] (sort-by key delta) :when (not (zero? change))]
                           {:urd.account/key k :urd.account/storage-bytes (get usage k)})
                n (+ n (reduce + 0 (for [[k change] delta :when (not (zero? change))]
                                     (if (:urd.account/storage-bytes (d/entity @conn [:urd.account/key k])) 2 1))))]
            (cond
              (keyword? accounting) (refuse! accounting)
              (some #(not (contains? terms %)) recipients) (refuse! :storage-acceptance-required)
              (some (fn [[owner change]]
                      (and (not= owner (:sender env)) (pos? change)
                           (> (storage/required change rate) (get terms owner 0))))
                    delta) (refuse! :storage-acceptance-limit)
              (seq short) (assoc (refuse! :insufficient-storage) :shortfall (vec (sort short)))
              (> n max-settlement-datoms) (refuse! :settlement-limit)
              (> n @settlement-left) {:ok? false :reason :block-settlement-limit :fee 0 :apply []}
              :else
              (do (vswap! settlement-left - n)
                  (vswap! intents into (map (fn [i] [(:sender env) i]) (staking/intents (:tx-data report))))
                  (update receipt :apply into counters)))))))))

(defn- checkpoint [db]
  (when-let [blob (:urd.stake/block-checkpoint (d/entity db [:urd.stake/id :singleton]))]
    (cbor/decode (crypto/base64->bytes blob) {:instant-type :date})))

(defn- checkpoint-form [data]
  {:urd.stake/id :singleton
   :urd.stake/block-pending? (nil? (:receipt data))
   :urd.stake/block-checkpoint (crypto/bytes->base64 (cbor/encode data {:profile :archival}))})

(defn finalized-db
  "Read the last complete block. Ordinary opens need no history walk. During
   a partial block, follow at most one commit per settled envelope."
  [db]
  (loop [head db left max-envelopes]
    (if (:urd.stake/block-pending? (d/entity head [:urd.stake/id :singleton]))
      (let [parents (d/parent-commit-ids head)
            parent (when (and (pos? left) (= 1 (count parents)))
                     (d/commit-as-db head (first parents)))]
        (when-not parent
          (throw (ex-info "Finalized snapshot unavailable" {:reason :missing-finalized-snapshot})))
        (recur parent (dec left)))
      head)))

(defn reconcile-supply
  "Audit a finalized snapshot against an independently supplied opening supply.
   Storage reserves are already in liquid balances. Commission is already in
   outstanding rewards. The audit scans accounts once and runs off the block path."
  [db genesis-supply]
  (let [db (finalized-db db)
        state (load-stake db stake/default-params)
        liquid (reduce +' 0 (map #(nth % 2) (d/datoms db :aevt :urd.account/balance)))
        assets {:liquid liquid
                :staked (reduce +' 0 (map :tokens (vals (:validators state))))
                :unbonding (reduce +' 0 (map :balance (mapcat val (:unbonding state))))
                :rewards (reduce +' 0 (map :outstanding (vals (:validators state))))
                :community (:community state)
                :unallocated-fees (:total (account/collected-fees db (fees-through db)))}
        expected (+' genesis-supply (:issued state 0))
        actual (reduce +' 0 (vals assets))]
    {:components assets :actual actual :expected expected :difference (-' actual expected)}))

(defn- execute-block! [conn policy {:keys [height time commit]} frames bytes id saved]
  (let [remaining (volatile! (get saved :remaining max-preparation-units))
        settlement-left (volatile! (get saved :settlement-left max-settlement-datoms))
        st0 (-> (load-stake @conn (:stake-params policy stake/default-params))
                (assoc :height height :time time))

        ;; 1. Fees recorded by the PREVIOUS block's transactions, distributed
        ;;    against the power recorded in the commit we just saw. One block
        ;;    late, exactly as Cosmos does it -- the commit for block N is only
        ;;    known at N+1.
        fees (or (:fees saved) (account/collected-fees @conn (fees-through @conn)))
        {:keys [total through]} fees

        st1 (-> st0
                stake/mint
                (stake/allocate-block total commit))

        ;; 2. Liveness before transactions: a validator jailed this block
        ;;    should not then be paid for it.
        st2 (reduce (fn [s [v {:keys [vote]}]] (stake/record-vote s v vote))
                    st1 (sort-by (comp str key) commit))

        ;; 3. Transactions. Each is priced, authorised and charged by the
        ;;    boundary; `:apply` is what actually lands, including on refusal.
        ;;
        ;;    Staking intents are collected HERE, paired with the sender the
        ;;    boundary authenticated, rather than queried back out of the
        ;;    database afterwards. The sender of an intent is not a field on
        ;;    it -- a field would be one the sender wrote.
        intents (volatile! (get saved :intents []))
        results
        (reduce (fn [previous frame]
                  (let [receipt (prepare-envelope conn policy frame remaining settlement-left intents)
                        results (conj previous (dissoc receipt :apply))]
                    (when (seq (:apply receipt))
                      (let [progress {:id id :fees fees :results results :intents @intents
                                      :remaining @remaining :settlement-left @settlement-left}]
                        (d/transact conn (conj (vec (:apply receipt)) (checkpoint-form progress)))))
                    results))
                (get saved :results []) (subvec frames (count (:results saved))))

        ;; 3b. Staking intents, applied in block order against the stake state
        ;;     the transactions just produced. Pure: `apply-intents` reads a
        ;;     balance function and returns the debits for the caller to
        ;;     transact, so two validators applying the same block cannot
        ;;     disagree through the database.
        {st2b :state debits :debits intent-results :results recipient-identities :recipient-identities}
        (staking/apply-intents st2 (fn [ns] (storage/spendable @conn ns (:storage-rate policy storage/default-rate)))
                               @intents (assoc policy :liquid-balance #(:balance (account/account @conn %) 0)))
        [matured payouts]
        (reduce (fn [[st payouts] [delegator validator]]
                  (let [pair [delegator validator]
                        [updated amount] (stake/complete-unbonding st delegator validator)
                        updated (cond-> updated (empty? (get-in updated [:unbonding pair]))
                                  (update :unbonding dissoc pair))]
                    [updated (cond-> payouts (pos? amount) (update delegator (fnil + 0) amount))]))
                [st2b {}] (sort-by pr-str (keys (:unbonding st2b))))
        movements (merge-with + payouts (update-vals debits -))
        balances (mapcat (fn [[sender amount]]
                           (let [genesis (get recipient-identities sender)]
                             (if (and genesis (nil? (account/account @conn sender)))
                               (account/credit-tx-data @conn sender amount genesis)
                               (account/credit-tx-data @conn sender amount))))
                         (sort-by key movements))

        ;; 4. Set changes AFTER everything that can alter stake.
        st3 (-> matured
                stake/complete-validator-unbonding
                stake/apply-set-changes)

        ;; 5. Whether consensus is TOLD about them is a separate question from
        ;;    whether the ledger applied them. See `default-epoch-length`.
        ;;    `:last-set` only advances when updates are emitted, so a change
        ;;    computed mid-epoch is not lost -- it accumulates into the diff
        ;;    the boundary block reports.
        epoch (:epoch-length policy default-epoch-length)
        boundary? (or (<= epoch 1) (zero? (mod height epoch)))
        ;; A jailed validator leaves immediately whatever the epoch says.
        jailed-now (into #{} (comp (filter (fn [[_ v]] (:jailed? v))) (map key))
                         (:validators st3))
        left-by-jailing (into [] (comp (filter (fn [{:keys [id]}] (contains? jailed-now id)))
                                       (filter (fn [{:keys [power]}] (zero? power))))
                              (stake/consensus-updates st3))
        updates (cond
                  boundary? (stake/consensus-updates st3)
                  (seq left-by-jailing) left-by-jailing
                  :else [])
        st4 (assoc (update st3 :last-set
                           (fn [announced]
                             (reduce (fn [baseline {:keys [id power]}]
                                       (if (zero? power) (dissoc baseline id) (assoc baseline id power)))
                                     announced updates)))
                   :last-validator-updates (vec (sort-by (comp pr-str :id) updates)))]

    (let [receipt {:updates updates :results results :intents intent-results
                   :block-usage {:envelopes (count frames) :bytes bytes
                                 :preparation-units (- max-preparation-units @remaining)
                                 :settlement-datoms (- max-settlement-datoms @settlement-left)}}
          forms (into (conj (save-stake-tx-data @conn st4 through)
                            (checkpoint-form {:id id :height height :receipt receipt}))
                      balances)]
      (when (:check-conservation? policy true)
        (conservation/assert! (:db-after (d/with @conn forms))))
      (d/transact conn forms)
      (assoc receipt :stake st4))))

(defn- initialize-storage! [conn]
  (when-not (:urd.stake/storage-initialized (d/entity @conn [:urd.stake/id :singleton]))
    (let [totals (storage/recompute @conn)]
      (d/transact conn (into [{:urd.stake/id :singleton :urd.stake/storage-initialized true}]
                             (for [[owner used] (sort totals)]
                               {:urd.account/key owner :urd.account/storage-bytes used}))))))

(defn apply-block
  "Apply one decided block on the validator's single-writer connection.
   Each envelope settlement checkpoints its receipt, budgets and staking intents
   atomically. Redelivery resumes an interrupted block or returns the last
   completed result. Staking, balance movements and height finalize together."
  [conn policy {:keys [height time commit txs] :as block}]
  (let [{:keys [frames bytes]} (block-frames txs)
        id (crypto/bytes->hex (byte-array (hasch/edn-hash
                                          [(wire/encode-envelope
                                            (select-keys policy [:chain :schedule :storage-rate :epoch-length
                                                                 :stake-params :application-id :require-consensus-key?]))
                                           height time commit frames])))]
    (locking conn
      (initialize-storage! conn)
      (let [saved (checkpoint @conn)]
        (cond
          (and (= id (:id saved)) (:receipt saved))
          (assoc (:receipt saved) :stake (load-stake @conn (:stake-params policy stake/default-params)))

          (and saved (nil? (:receipt saved)) (not= id (:id saved)))
          (throw (ex-info "Finish the interrupted block before applying another"
                          {:reason :pending-block}))

          (and (:height saved) (<= height (:height saved)))
          (throw (ex-info "Conflicting or obsolete block height" {:reason :block-height :height height}))

          :else (execute-block! conn policy block frames bytes id (when (= id (:id saved)) saved)))))))
