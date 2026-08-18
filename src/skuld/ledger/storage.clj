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
  (:require [datahike.api :as d]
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

(defn value-bytes
  "A deterministic size for a datom's value.

  Deterministic is the requirement, not accurate: every validator must agree.
  `pr-str` is identical everywhere for the value types datahike stores."
  [v]
  (cond
    (string? v) (count v)
    (nil? v)    0
    :else       (count (pr-str v))))

(defn datom-bytes [datom]
  (+ per-datom-overhead (value-bytes (nth datom 2))))

(defn- key-of
  "The account key hex an owner ref points at."
  [db owner-eid]
  (ffirst (d/q [:find '?k :where [owner-eid :urd.account/key '?k]] db)))

(defn- owner-index
  "Entity -> account key, resolved from `db` AND from owner assignments made
  by `datoms` themselves.

  Both halves are needed. A pre-existing row's owner is only in the database;
  a row created by this very transaction has its owner assigned in the
  transaction, so a lookup against `:db-before` finds nothing and the bytes
  would be charged to nobody -- silently free storage for every new row."
  [db datoms]
  (reduce (fn [acc datom]
            (if (and (= own/owner-attr (nth datom 1)) (true? (nth datom 4)))
              (if-let [k (key-of db (nth datom 2))]
                (assoc acc (nth datom 0) k)
                acc)
              acc))
          {}
          datoms))

(defn charged-to
  "Which account a datom's bytes count against.

  Namespace first, row owner second, and `fallback` -- the transaction's
  sender -- last. See the namespace docstring on why the first two are the
  half NEAR could not express.

  The fallback is not a nicety. Returning nil for an unowned row meant those
  bytes were charged to NOBODY and skipped entirely, which is unbounded free
  state growth: exactly the failure this namespace exists to prevent. NEAR has
  no equivalent gap because every byte lives in some account's subtree by
  construction; here a row without an owner is representable, so somebody has
  to pay for it and the writer is the only defensible answer."
  [db assigned fallback datom]
  (let [attr (nth datom 1)
        ns*  (namespace attr)]
    (if (authz/key-namespace? ns*)
      ns*
      (or (get assigned (nth datom 0))
          (when-let [owner (ffirst (d/q [:find '?o :where [(nth datom 0) own/owner-attr '?o]] db))]
            (key-of db owner))
          fallback))))

(defn usage-delta
  "Byte change per account produced by `report`, as `{account delta}`.

  Additions add, retractions subtract, and BOTH use the same expression --
  that symmetry is what makes release exact, with no rounding drift between
  the two directions. Attribution resolves against `:db-before` plus the
  transaction's own owner assignments, so a row created and a row retracted
  are both charged to somebody."
  ([report] (usage-delta report nil))
  ([report fallback]
   (let [before   (:db-before report)
         datoms   (:tx-data report)
         assigned (owner-index before datoms)]
     (reduce (fn [acc datom]
               (if-let [who (charged-to before assigned fallback datom)]
                 (update acc who (fnil + 0)
                         (if (true? (nth datom 4))
                           (datom-bytes datom)
                           (- (datom-bytes datom))))
                 acc))
             {}
             datoms))))

(defn recompute
  "Byte usage for every account, derived from the database itself.

  The ground truth the incrementally-maintained counter is checked against.
  NEAR ships the equivalent (`compute_storage_usage`) plus a delta tool, and
  needed both."
  ([db] (recompute db nil))
  ([db fallback]
   (reduce (fn [acc datom]
             (if-let [who (charged-to db {} fallback datom)]
               (update acc who (fnil + 0) (datom-bytes datom))
               acc))
           {}
           (d/datoms db :eavt))))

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
  ([bytes rate] (* (max 0 bytes) rate)))

(defn covered?
  "Does `balance` cover `bytes` of residency?

  Bonded stake counts toward the requirement, following NEAR: staking your
  tokens must not cost you your data, or the two incentives fight."
  ([balance bytes] (covered? balance 0 bytes default-rate))
  ([balance bonded bytes rate]
   (>= (+ balance bonded) (required bytes rate))))

(defn check
  "Accounts left under-funded by a transaction, as `{account shortfall}`.

  A POST-condition, evaluated after every effect of the transaction, never
  per-datom: a transaction must be free to grow and shrink internally, and
  only its net result has to be affordable. NEAR checks per-receipt for the
  same reason, and rolls the whole receipt back on failure.

  Empty means the transaction is affordable and may be applied."
  [{:keys [balances bonded usage rate] :or {bonded {} rate default-rate}}]
  (into {}
        (for [[account bytes] usage
              :let [have (+ (get balances account 0) (get bonded account 0))
                    need (required bytes rate)]
              :when (< have need)]
          [account (- need have)])))
