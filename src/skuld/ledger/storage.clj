(ns skuld.ledger.storage
  "Who pays for state that persists, and how much.

  ## An invariant, not an escrow

  The obvious design is a deposit: lock tokens when data is written, refund
  them when it is deleted. It is what I prototyped, and it has a problem --
  a refund is a payment, so a transaction that frees a lot of data has a
  NEGATIVE fee, and a transaction that pays its sender is a minting attack
  unless refunds are bounded by a per-owner deposit ledger.

  NEAR does not have that problem because it does not have refunds. Storage
  is a POST-CONDITION on the account:

      balance  >=  bytes-used x rate

  There is no deposit account, no refund receipt, no release action. Freeing
  bytes lowers `bytes-used`, which lowers the requirement, which makes tokens
  spendable again -- automatically, exactly, in the same transaction. The
  whole mechanism is one integer per account and one comparison.

  ## Two meters, three orders of magnitude apart

  Gas is burnt and prices the WORK of writing or deleting; deleting genuinely
  costs gas. Storage prices RESIDENCY and is never spent. Measured on NEAR at
  100KB the ratio is about 3000:1 -- the burn to delete is ~0.01% of the stake
  it releases, which is what makes cleanup rational rather than something you
  pay twice for. `skuld.ledger.cost` is the first meter; this is the second.

  ## Attribution: namespace first, row owner second

  The question every design has to answer is which account a datom's bytes
  count against, and NEAR gets it wrong in a way that is instructive. Its trie
  is account-partitioned, so bytes are charged to the account whose subtree
  the data lives in -- the CONTRACT, not the writer. A fungible-token contract
  therefore pays the storage stake for every user's balance row, and one user
  can grow it until the contract can no longer be written to at all. NEP-145
  exists to work around this at the application layer: contracts make each
  user pre-pay, track it manually, and refuse to serve the unregistered.

  Datoms carry provenance, so we can do at the protocol layer what NEAR needs
  a standard for:

    a datom whose ATTRIBUTE is in a key's namespace counts against that key,
    wherever the datom sits. Annotating someone else's row with your own
    attribute is charged to you, which is the correct answer and the one
    NEAR cannot express.

    a datom on a SHARED-SCHEMA attribute counts against the row's owner, since
    the attribute names no one and the row does.

  Neither costs a lookup we do not already perform: the namespace is in the
  attribute, and the row owner is what `skuld.ledger.ownership` reads anyway.

  ## The counter will drift, so measure it

  NEAR needed FOUR protocol upgrades to fix byte-counting bugs, plus a
  hard-coded per-account correction table shipped for mainnet. An
  incrementally-maintained counter diverges from the recomputable truth; the
  only question is whether a test finds out or a chain halt does. `recompute`
  and `audit` exist for that, and are meant to be run in tests and by
  operators, not merely to exist."
  (:require [skuld.transaction :as transaction]
            [datahike.api :as d]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.ownership :as own]))

(def default-rate
  "Tokens required per byte held.

  A placeholder to be configured, not believed. What matters structurally is
  that it is orders of magnitude ABOVE the per-byte gas charge: residency is
  permanent and the work of writing is not."
  100)

(def per-datom-overhead
  "Bytes charged for a datom's own index entries, beyond its value.

  A flat approximation, as NEAR's `num_extra_bytes_record` (40) is. The true
  cost depends on index structure and shared prefixes; a slightly generous
  constant is the right kind of wrong here, because under-charging is what
  lets state grow for free."
  64)

(def value-bytes transaction/value-bytes)

(defn datom-bytes [datom]
  (+ per-datom-overhead (transaction/value-bytes (nth datom 2))))

(defn- payer [db dt]
  (let [[e a] dt
        ns* (namespace a)]
    (cond
      (authz/key-namespace? ns*) ns*
      (= ns* "invariant")
      (let [row (d/entity db e)]
        (some-> (or (:invariant/guard-target row) (:invariant/guarded-attribute row) (:invariant/contract-name row)) namespace))
      (not (own/protocol-attribute? a))
      (some-> (:urd/owner (d/entity db e)) :urd.account/key)
      ;; Built-in applications under invariant.* can write unowned protocol
      ;; rows. Attribute each fact to the signer of its creating transaction.
      (and ns* (.startsWith ^String ns* "invariant."))
      (let [fact (first (d/datoms db :eavt e a (nth dt 2)))]
        (when fact (:urd/sender (d/entity db (nth fact 3))))))))

(defn- account-bytes [usage db dt sign]
  (if-let [owner (payer db dt)]
    (update usage owner (fnil + 0) (* sign (datom-bytes dt)))
    usage))

(def max-transfer-datoms 1024)

(defn usage-delta
  "Price added and removed facts under the payer in their respective snapshots.
   For changes to an existing row owner, reattribute retained shared facts too."
  [{:keys [db-before db-after tx-data]}]
  (let [transferred (into #{} (comp (filter #(= own/owner-attr (nth % 1)))
                                    (map first)
                                    (filter #(:urd/owner (d/entity db-before %))))
                          tx-data)
        usage (reduce (fn [acc dt]
                        (cond
                          (contains? transferred (nth dt 0)) acc
                          (nth dt 4) (account-bytes acc db-after dt 1)
                          :else (account-bytes acc db-before dt -1)))
                      {} tx-data)]
    (let [remaining (volatile! max-transfer-datoms)
          charge (fn [acc db dt sign]
                   (when (neg? (vswap! remaining dec))
                     (throw (ex-info "Ownership transfer exceeds the storage scan limit"
                                     {:reason :storage-transfer-limit})))
                   (account-bytes acc db dt sign))]
      (reduce (fn [acc eid]
                (let [prior (reduce #(charge %1 db-before %2 -1) acc (d/datoms db-before :eavt eid))
                      unowned? (nil? (:urd/owner (d/entity db-after eid)))]
                  (reduce (fn [totals dt]
                            (let [attr (nth dt 1)]
                              (when (and unowned? (not (authz/key-namespace? (namespace attr)))
                                         (not (own/protocol-attribute? attr)))
                                (throw (ex-info "Shared facts require a storage payer" {:reason :unowned-storage})))
                              (charge totals db-after dt 1)))
                          prior (d/datoms db-after :eavt eid))))
              usage (sort transferred)))))

(defn transfer-recipients [{:keys [db-after tx-data]} sender]
  (into #{} (comp (filter #(and (= :urd/owner (nth % 1)) (nth % 4)))
                  (map #(or (:urd.account/key (d/entity db-after (nth % 2))) ::unknown))
                  (remove #{sender})) tx-data))

(defn recompute
  "Recompute current application and guard storage from a finalized database."
  [db]
  (reduce #(account-bytes %1 db %2 1) {} (d/datoms db :eavt)))

(defn audit
  "Accounts whose recorded usage disagrees with the recomputed truth.

  Empty is the only acceptable answer. Returns the disagreements rather than a
  boolean so a drift can be attributed to an account rather than merely
  detected."
  [db recorded]
  (let [truth (recompute db)]
    (into {}
          (for [k (into (set (keys truth)) (keys recorded))
                :let [t (get truth k 0) r (get recorded k 0)]
                :when (not= t r)]
            [k {:recorded r :actual t :drift (- r t)}]))))

(defn required
  "Tokens `account` must hold to cover `bytes`."
  ([bytes] (required bytes default-rate))
  ([bytes rate] (*' (max 0 bytes) rate)))

(defn recorded [db owner]
  (or (:urd.account/storage-bytes (d/entity db [:urd.account/key owner])) 0))

(defn spendable [db owner rate]
  (let [acct (d/entity db [:urd.account/key owner])]
    (- (:urd.account/balance acct 0) (required (recorded db owner) rate))))

(defn check
  "Return collateral shortfalls. Only the post-settlement liquid balance counts."
  [{:keys [balances usage rate] :or {rate default-rate}}]
  (into {}
        (for [[owner bytes] usage
              :let [short (- (required bytes rate) (get balances owner 0))]
              :when (pos? short)]
          [owner short])))
