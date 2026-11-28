(ns skuld.ledger.account
  "Balances, nonces, and actually charging for a transaction.

  Everything before this namespace computed a price and charged nobody.

  ## The charge is tx-data, not a side effect

  `settle` returns the transaction to APPLY: the sender's own tx-data, plus
  the ownership stamps, plus the datoms that debit the sender, advance the
  nonce, and record the fee. One transaction.

  Splitting them would be a divergence bug waiting for a crash: a node that
  applied the effects and died before the debit would carry a different
  balance than its peers forever, and the app-hash comparison would find it
  one block later with no way to say which half was right. Making the fee part
  of the same transaction means there is no window.

  It also means a REFUSED transaction still produces a transaction: the fee
  and the nonce bump, without the sender's effects. A refusal that wrote
  nothing would leave the nonce unspent, and a transaction that can be retried
  for free after being refused is a free retry loop.

  ## Nonces are sequential, not merely increasing

  `n+1` exactly. Monotonic-but-gappy is enough to stop a replay and is simpler
  to implement, but sequential buys two things worth the strictness: a
  mempool can order an account's pending transactions without guessing, and an
  account cannot burn its own nonce space by jumping to a large value.

  The nonce lives on the account entity, so it advances in the same
  transaction as the fee -- there is no separate replay table to keep
  consistent with the balance.

  ## An account that cannot pay is refused and charged nothing

  There is nothing to take. This deliberately leaves cheap spam from empty
  accounts to the layer that can actually stop it: the mempool drops a
  transaction whose sender cannot cover the base fee, before it reaches
  consensus. Doing it here would mean pretending to charge an account with a
  zero balance, which is bookkeeping theatre.

  The cost an attacker still imposes is one signature verification at the
  network edge. That is the cheapest check we have, and it is why
  `urd.consensus.auth` refuses an unknown author before any crypto runs."
  (:require [clojure.edn :as edn]
            [datahike.api :as d]
            [skuld.ledger.cost :as cost]
            [skuld.guard :as guard]
            [skuld.ledger.ownership :as own]
            [skuld.transaction :as transaction]))

(def key-attr
  "A key's hex. `:db.unique/identity`, so the account entity is the key
  entity -- the same one `skuld.ledger.ownership` points `:urd/owner` at.

  One entity per key, carrying its balance, its nonce, and the rows it owns.
  Two entities would let a balance and an ownership record disagree about who
  a key is."
  :urd.account/key)

(def fee-attr
  "Where a transaction records what it paid.

  On the TRANSACTION entity, which is unique per transaction, so recording a
  fee contends with nothing."
  :urd/fee)

(def schema
  "Installed by genesis. Kontor runs `:schema-flexibility :write`, so none of
  this can be implicit."
  [{:db/ident key-attr
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :urd.account/balance
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.account/storage-bytes :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.account/nonce
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd.account/genesis
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :urd/sender
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident fee-attr
    :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident own/owner-attr
    :db/valueType :db.type/ref
    :db/cardinality :db.cardinality/one}])

(defn account
  "`{:eid :balance :nonce}` for `hex`, or nil when the key has no account.

  No account means no balance means cannot transact. Genesis credits the
  initial set; everyone else is credited by someone who already has funds."
  [db hex]
  ;; A nil or blank key is refused BEFORE the query, not passed to it. `nil` in
  ;; a value position binds as UNBOUND in datalog, so `[?e :urd.account/key
  ;; nil]` matches every account and returns an arbitrary one -- an unknown
  ;; sender would then be resolved to somebody else's balance and nonce.
  ;;
  ;; Third time this codebase has been bitten by nil-as-unbound: it made
  ;; `retractEntity` trigger every registered invariant, and it made an
  ;; unregistered sender read as a key mismatch instead of an unknown one.
  (when-let [e (and (string? hex) (seq hex)
                    (ffirst (d/q [:find '?e :where ['?e key-attr hex]] db)))]
    {:eid e
     :balance (or (ffirst (d/q [:find '?b :where [e :urd.account/balance '?b]] db)) 0)
     :nonce   (or (ffirst (d/q [:find '?n :where [e :urd.account/nonce '?n]] db)) 0)
     ;; The genesis record whose hash IS this namespace. Held on-chain rather
     ;; than carried in every envelope: a genesis is ~320 bytes of EDN against
     ;; a 32-byte key, and it changes only when its owner rotates. Registering
     ;; it once and looking it up keeps envelopes the size they were while
     ;; moving identity off the key.
     :genesis (some-> (ffirst (d/q [:find '?g :where [e :urd.account/genesis '?g]] db))
                      edn/read-string)}))

(defn credit-tx-data
  "Give `hex` `amount`. Upserts on the unique key, so it also creates the
  account -- which is how genesis funds the initial holders.

  The 3-arity registers the account's genesis record at the same time. That
  pairing is deliberate: an account with a balance but no genesis can be
  funded and can never transact, because nothing can authorise a key for it."
  ([db hex amount]
   (let [cur (:balance (account db hex) 0)]
     [{key-attr hex :urd.account/balance (+ cur amount)}]))
  ([db hex amount genesis]
   (let [cur (:balance (account db hex) 0)]
     [{key-attr hex
       :urd.account/balance (+ cur amount)
       :urd.account/genesis (pr-str genesis)}])))

(defn charge-tx-data
  "Debit `from`, advance `from`'s nonce, and record the fee on the transaction.

  Computed from the database value rather than expressed as an increment,
  because datahike has no atomic add and every validator must produce the same
  datoms from the same db. `meter` applies transactions in order against the
  previous one's result, so two charges to one account in a block see each
  other.

  ## Why nothing is credited here

  The obvious implementation credits the fee recipient in the same
  transaction. It is wrong, and not for an accounting reason.

  A transaction that writes the validator's balance writes SHARED state. Every
  transaction would then touch a row every other transaction touches, so no
  transaction is ever single-writer: transactions could not be scheduled in
  parallel by disjoint write sets, and the consensus fast path -- where a
  transaction touching only its sender's own rows needs witnessing rather than
  ordering -- would be unreachable. The accounting would have destroyed the
  concurrency, not the workload.

  So the debit lands on the sender (their own row) and the fee is RECORDED on
  the transaction entity. Distribution is a separate, periodic operation over
  the recorded fees -- which is what Sui does at epoch end and what Cosmos
  does with its fee pool. Neither credits a validator per transaction."
  [_db {:keys [from-eid from-balance from-nonce fee]}]
  [{:db/id from-eid
    :urd.account/balance (- from-balance fee)
    :urd.account/nonce   (inc from-nonce)}
   {:db/id "datahike.tx" fee-attr fee}])

(defn collected-fees
  "Total recorded by transactions since `since-tx` (exclusive), and the
  transactions counted.

  Distribution reads this rather than a running counter, because a counter is
  a row every transaction would have to write -- the contention this design
  exists to avoid.

  ## Why this walks datoms instead of querying

  A fee datom only counts if it sits on ITS OWN transaction entity, i.e. the
  datom's entity equals the datom's tx. Datalog cannot express that constraint
  conveniently, and the naive query -- match any `:urd/fee` and sum it --
  counted a fee planted on any row at all. A sender who owned a row, or who
  chose an unallocated id above the transaction watermark, minted money at
  distribution: measured, 999,999,999 credited for a fee of 1,375.

  `skuld.ledger.ownership/protocol-attributes` is the primary defence and now
  refuses `:urd/fee` anywhere but a transaction entity. This is the second
  one, and it is the cheaper of the two to be sure of."
  [db since-tx]
  (let [rows (->> (d/seek-datoms db :aevt fee-attr (inc since-tx))
                  (take-while #(= fee-attr (nth % 1)))
                  (filter (fn [dt] (and (= (nth dt 0) (nth dt 3))
                                        (> (nth dt 0) since-tx)))))]
    {:total (reduce +' 0 (map #(nth % 2) rows))
     :transactions (count rows)
     :through (reduce max since-tx (map #(nth % 0) rows))}))

(defn distribute-tx-data
  "Split `total` among `validators` in proportion to their power.

  `validators` is `{hex power}`. Returns tx-data crediting each.

  Integer division, and the remainder is deliberately left UNDISTRIBUTED
  rather than given to anyone: handing the dust to the first validator by
  iteration order would make the reward depend on map ordering, which differs
  between nodes and is exactly the kind of divergence an app-hash comparison
  would find a block later with no way to attribute it."
  [db total validators]
  (let [power-total (reduce +' 0 (vals validators))]
    (if (or (zero? power-total) (zero? total))
      []
      (vec (for [[hex power] (sort-by key validators)
                 :let [share (quot (*' total power) power-total)]
                 :when (pos? share)]
             {key-attr hex
              :urd.account/balance (+ (:balance (account db hex) 0) share)})))))

(defn settle
  "Price, authorise and charge a transaction. Returns what to apply.

      {:ok?     was the sender's tx-data accepted
       :reason  why not
       :fee     charged either way
       :apply   the tx-data to transact -- effects + stamps + charge, or
                just the charge when refused
       :violations ...}

  `envelope` is `{:sender <hex> :nonce n :tx-data [...]}`. The SIGNATURE is
  not checked here -- `skuld.boundary/admit` does that at the edge, before this
  is reached, for the same reason `urd.consensus.auth` verifies before the
  state machine sees anything.

  Order: nonce, then funds, then price, then scope. Each is cheaper than the
  next and each can refuse on its own.

  The accounting datoms are NOT themselves priced -- charging for the charge
  is circular, since the fee would change the datoms that carry it. They are
  protocol overhead, covered by the base fee. The consequence is that the
  applied transaction contains a few more datoms than were paid for, which is
  a constant per transaction and not a lever anyone can pull."
  [db {:keys [sender nonce tx-data fuel] :or {fuel 0}} {:keys [schedule preparation-remaining]}]
  ;; `(or schedule ...)`, NOT a `:or` default in the destructuring. `:or` fires
  ;; only when the key is ABSENT, and every caller in this system passes it
  ;; explicitly: `skuld.block` threads `{:schedule (:schedule policy)}`, which
  ;; is `{:schedule nil}` for a policy that does not set one -- the default
  ;; everywhere including the tests. `base` was then nil and `(< balance base)`
  ;; threw an NPE that nothing caught, on a transaction consensus had already
  ;; ordered, so every node died on the block and again on replay. Reachable by
  ;; any funded sender with one legitimate transaction large enough for the
  ;; storage post-condition to refuse it.
  (let [schedule (or schedule cost/default-schedule)
        {:keys [eid balance] :as acct} (account db sender)
        base (:base schedule)]
    (cond
      (nil? acct)
      {:ok? false :reason :no-account :fee 0 :apply []}

      (not= nonce (inc (:nonce acct)))
      {:ok? false :reason :bad-nonce :fee 0 :apply []
       :expected (inc (:nonce acct)) :got nonce}

      (< balance base)
      {:ok? false :reason :cannot-pay-base-fee :fee 0 :apply []}

      (not (transaction/ordinary-forms? tx-data))
      {:ok? false :reason :unsupported-transaction :fee base
       :apply (charge-tx-data db {:from-eid eid :from-balance balance
                                  :from-nonce (:nonce acct) :fee base})}

      :else
      (let [stamped (own/stamp db eid tx-data)
            ;; The sender rides on the transaction entity, so invariants can
            ;; gate on WHO -- which is what makes a multi-party contract
            ;; expressible. Ownership is deliberately NOT stamped there: a
            ;; transaction-metadata map is not a row anyone owns.
            with-meta* (conj (vec stamped)
                             {:db/id "datahike.tx" :urd/sender sender})
            priced (cost/price schedule db with-meta* preparation-remaining)
            charge #(charge-tx-data db {:from-eid eid :from-balance balance
                                        :from-nonce (:nonce acct) :fee %})]
        (cond
          (= :block-preparation-limit (:error priced))
          {:ok? false :reason :block-preparation-limit :fee 0 :apply []}

          (:error priced)
          {:ok? false :reason (cost/refusal-reason priced)
           :fee base :apply (charge base) :error (:error priced)}

          :else
          (let [vs (own/violations {:owner eid :sender-ns sender} (:report priced))]
            (cond
              (seq vs)
              {:ok? false :reason :out-of-scope :fee base :apply (charge base)
               :violations (mapv #(select-keys % [:attr :reason]) vs)}

              (> (+' (:cost priced) fuel) balance)
              {:ok? false :reason :insufficient-funds :fee base
               :apply (charge base) :needed (+' (:cost priced) fuel) :balance balance}

              :else
              (let [receipt (guard/evaluate-changes (:report priced) fuel)
                    used (:fuel receipt 0)
                    reason (:reason receipt)
                    fee (+ (if reason base (:cost priced)) used)]
                (if reason
                  (assoc receipt :ok? false :fee fee :apply (charge fee))
                  (assoc receipt :ok? true :fee fee :datoms (:datoms priced)
                         :apply (into (vec with-meta*) (charge fee))))))))))))

(defn refusal-settlement
  "Preserve already-consumed guard fuel when a later admission stage refuses."
  [db {:keys [sender nonce]} schedule admission]
  (let [r (settle db {:sender sender :nonce nonce :tx-data []} {:schedule schedule})]
    (if (contains? admission :fuel)
      (let [{:keys [eid balance]} (account db sender)
            fee (+ (:fee r) (:fuel admission))]
        (merge r (select-keys admission [:fuel :discovery-fuel :guards])
               {:fee fee :apply (charge-tx-data db {:from-eid eid :from-balance balance
                                                    :from-nonce (dec nonce) :fee fee})}))
      r)))
