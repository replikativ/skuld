(ns skuld.ledger.datahike
  "A ledger: urd's committed prefix, applied to a datahike database.

  This is the consumer the effect protocol was designed against, and it is
  worth saying what it does NOT need. There is no reconciliation layer, no
  undo log, no shadow copy of the committed sequence. Three effects map onto
  three datahike calls:

      commit  -> transact!        extend the prefix
      revert  -> force-branch!    move the branch pointer back
      resync  -> force-branch!    state the prefix wholesale, after a restart

  ## Why the revert is cheap

  `node/revert`'s docstring claims reverting is cheap on a copy-on-write
  substrate because the blocks are immutable and still in the store, so a
  rollback is a pointer move. datahike is that substrate: `force-branch!`
  writes a new head record naming an older db value and every index node it
  refers to is still there. There is no per-datom undo, and nothing is
  rewritten in place.

  This is the half of the design that Bitcoin pays for and Bullshark does not.
  btcd's two-phase reorg machinery exists because its UTXO set is a
  destructively mutated map; at the header layer, where every quantity is a
  fold over the ancestor path, its undo log is empty. Here the whole database
  is at the header layer.

  ## Idempotence, and why it is not optional

  A ledger is handed the same vertex more than once in normal operation: Raft
  and SCP both announce their committed prefix on restart, a `resync` restates
  it, and a catching-up node may re-learn a height it already had. So each
  vertex carries its id in `:tx-meta` and a vertex already applied is skipped.

  That also makes the mapping RECOVERABLE. `:tx-meta` becomes attributes on the
  tx entity, so `[?tx :urd/vertex ?id]` is an ordinary query, and
  `branch-history` walks the commit graph -- so after a process restart the
  ledger rebuilds vertex -> commit-id from the database rather than from
  memory it no longer has. A ledger that could only revert within one process
  lifetime would be a ledger that cannot revert.

  ## The connection is owned here

  `force-branch!` warns that existing connections see stale state and must be
  released and reconnected. A caller cannot be expected to know that a revert
  invalidated the connection it is holding, so the ledger owns it: `db` hands
  out a value, never the connection, and the revert path releases and
  reconnects before returning."
  (:require [datahike.api :as d]
            [hasch.core :as hasch]
            [urd.consensus.apphash :as ah]
            [datahike.versioning :as v]
            [superv.async :refer [<?? S]]))

(def vertex-attr
  "Where a vertex's consensus id is recorded. Namespaced so a ledger sharing a
  database with an application cannot collide with it."
  :urd/vertex)

(defn- reconnect!
  "RELEASE, then re-open. The order is the whole of it.

  Connecting first and releasing after looks equivalent and is not: datahike
  hands back a cached connection for a config that is still open, so the
  \"new\" connection was the stale one and the revert appeared to do nothing at
  all -- the branch pointer had moved and every query still answered from the
  old value. See the namespace docstring on why the connection is owned here."
  [{:keys [cfg conn]}]
  ;; `release-all?`, and it is not optional. `d/release` is REFCOUNTED
  ;; (`datahike.connector/release`): it decrements and only evicts the cached
  ;; connection when the count reaches zero. So if anything else in the process
  ;; holds a connection to the same store and branch -- a co-tenant
  ;; application, a monitoring thread, a second `ledger/open` on the same
  ;; config -- the plain arity decrements and evicts nothing, `d/connect` hands
  ;; back the SAME stale object, and the release-then-connect ordering above,
  ;; which is correct, is not sufficient.
  ;;
  ;; Measured with one co-tenant connection held open:
  ;;
  ;;     before revert: (a b c)
  ;;     after revert : (a b c)     <- the branch head DID move; we did not
  ;;     after commit : (a b c d)   <- and d was written on top of the stale db
  ;;
  ;; So a revert silently did nothing and the next commit durably resurrected
  ;; the facts consensus had dropped. Worse than a loud failure by a wide
  ;; margin, and invisible from inside the ledger.
  ;;
  ;; This does evict a connection a co-tenant may be using. That is the honest
  ;; consequence of what the docstring already says: this ledger OWNS the
  ;; branch. `force-branch!` discards every transaction after the target
  ;; anyway, co-tenant writes included, so sharing a branch with an application
  ;; was never safe -- an application that wants to share the database must use
  ;; its own branch.
  (try (d/release @conn true) (catch Exception _ nil))
  (reset! conn (d/connect cfg)))

(defn- applied-vertices
  "Vertex ids already in this database. One query, not a walk."
  [db]
  (into #{} (map second) (d/q [:find '?tx '?vid :where ['?tx vertex-attr '?vid]] db)))

(defn- linear-recovery [dbs]
  ;; On an ordinary branch a vertex mark is metadata on the very transaction
  ;; that introduced it. Its entity id and assertion transaction id coincide.
  ;; Find the first saved commit covering each transaction in one ordered pass.
  (when (and (seq dbs)
             (get-in (peek dbs) [:config :keep-history?])
             (every? (fn [[parent child]]
                       (and (= #{(d/commit-id parent)} (set (v/parent-commit-ids child)))
                            (< (:max-tx parent) (:max-tx child))))
                     (partition 2 1 dbs)))
    (let [head-marks (d/datoms (d/history (peek dbs)) :aevt vertex-attr)]
      ;; A retracted or non-metadata marker needs the historical fallback,
      ;; including when the same value was later applied again.
      (when (every? #(and (:added %) (= (:e %) (:tx %))) head-marks)
        (loop [[db & more] dbs, marks {}, base nil, remaining (seq head-marks)]
          (if db
            (let [cid (d/commit-id db)
                  ;; :aevt lists markers in transaction-entity order.
                  [arrived later] (split-with #(<= (:e %) (:max-tx db)) remaining)]
              (recur more
                     (reduce (fn [m datom]
                               (let [vid (:v datom)]
                                 (if (contains? m vid) m (assoc m vid cid))))
                             marks arrived)
                     (if (and (empty? marks) (empty? arrived)) cid base)
                     (seq later)))
            (when (empty? remaining) {:marks marks :base base})))))))

(defn- recover
  "Rebuild `{:marks vertex-id -> commit-id, :base commit-id}` from the database.

  One walk of the branch history, because `branch-history` is not cheap and
  both answers come from the same traversal, oldest commit first.

  ## `:marks`

  Each stored db knows its own commit id and carries the tx metadata of the
  transaction that produced it, so the pair falls out. Oldest-first, so a
  vertex applied twice (which idempotence should prevent) resolves to its
  FIRST commit.

  ## `:base`, and why it cannot be `(d/commit-id @conn)`

  `:base` means \"before anything consensus told me\" -- it is where a revert to
  a vertex we never applied lands, and where `resync` rebuilds the prefix from.

  It used to be read at `open` as the connection's current commit. On a first
  boot those coincide. After a RESTART they do not: the current commit already
  contains every vertex applied before the restart, so `:base` meant \"where
  this process happened to start\" instead.

  The consequence is precise and bad. A node that lost its consensus state
  re-derives what it can and announces `resync` with what it now holds --
  possibly nothing. Both Bullshark and round-robin do exactly this, and
  emitting the EMPTY case is a fix made this same session. Against a ledger
  whose `:base` had drifted forward, `on-resync []` rebuilt from a base that
  already contained everything, so the database kept a prefix consensus no
  longer vouched for, and then had newly re-derived vertices appended on top.
  That is the doubled log I fixed in Bullshark, reproduced one layer down where
  it is durable.

  So the base is recovered, not remembered: the newest commit in the history
  that carries no urd vertex is the state immediately before we first applied
  one. On a first boot that is the current commit, which is what the old code
  returned -- correct in the one case it was ever tested in."
  [conn]
  (let [dbs (vec (reverse (<?? S (v/branch-history conn))))]
    (or (linear-recovery dbs)
        ;; Branch rewinds retain abandoned parents. Recover their first-seen
        ;; commits in historical order, then keep only current vertex marks.
        (let [live (applied-vertices @conn)]
          (-> (reduce (fn [acc db]
                        (let [cid (d/commit-id db)
                              ids (applied-vertices db)]
                          (-> acc
                              (cond-> (empty? ids) (assoc :base cid))
                              (update :marks
                                      (fn [m] (reduce (fn [m vid]
                                                        (if (contains? m vid) m (assoc m vid cid)))
                                                      m ids))))))
                      {:marks {} :base nil}
                      dbs)
              (update :marks #(select-keys % live)))))))

(defn open
  "Open a ledger on an existing datahike config.

  ## The ledger OWNS its branch, exclusively

  `on-revert` calls `force-branch!`, which discards every transaction after the
  target -- including transactions an application wrote itself. There is no way
  to keep them: a reorg means consensus decided a different history, and a
  transaction that was interleaved with the abandoned one has no defined place
  in the new one.

  So sharing a branch between this ledger and application writes is not
  supported, and the failure is silent: the application's data disappears at
  the next reorg, on the nodes that reorged, which is also when nobody is
  looking at the application. An application with its own writes should use its
  own BRANCH; `:branch` selects which one this ledger advances.

  Options:
    :tx-data-fn   (fn [vertex]) -> tx-data. Default `:tx-data`.
    :vertex-id-fn (fn [vertex]) -> id.      Default `:id`.
    :branch       the branch to advance. Default `:db`.
    :on-divergence (fn [{:keys [claimed ours value]}]) -- called when a DECIDED
                  value carries an app-hash that disagrees with ours. Defaults
                  to throwing; see `on-finalize`.

  The database must already exist; creating one is the application's decision,
  not consensus's."
  [cfg {:keys [tx-data-fn vertex-id-fn branch on-divergence]
        :or {tx-data-fn :tx-data vertex-id-fn :id branch :db}}]
  (let [conn (d/connect cfg)
        ledger {:cfg cfg
                :conn (atom conn)
                :branch branch
                :tx-data-fn tx-data-fn
                :vertex-id-fn vertex-id-fn
                :on-divergence on-divergence
                ;; The commit this ledger started from. A revert to a vertex
                ;; that was never applied -- Nakamoto reverting to genesis --
                ;; lands here rather than being refused, because "before
                ;; anything I know about" is a real and reachable position.
                :base (atom nil)
                :marks (atom {})}
        {:keys [marks base]} (recover conn)]
    ;; Both recovered from the database. `:base` in particular must NOT be the
    ;; connection's current commit -- see `recover`.
    (reset! (:base ledger) (or base (d/commit-id @conn)))
    (reset! (:marks ledger) marks)
    ledger))

(defn close [{:keys [conn]}]
  (try (d/release @conn) (catch Exception _ nil)))

(defn db
  "The current database VALUE. Never the connection: a revert replaces it."
  [{:keys [conn]}]
  @@conn)

(defn marks
  "vertex-id -> commit-id, for assertions."
  [{:keys [marks]}]
  @marks)

;; ============================================================
;; The three effects
;; ============================================================

(defn app-hash
  "This ledger's digest of the state it has applied, for `urd.consensus.apphash`.

  ## NOT `d/commit-id`, and that was the design note's assumption

  The plan said datahike supplies a digest for free with `:crypto-hash? true`,
  because the commit id then becomes a merkle hash over the stored roots.
  Measured, on two genuinely independent replicas -- distinct stores, released
  between runs, identical content:

      d/commit-id                        DIFFER
      hash over [e a v] datoms           MATCH
      hash over [e a v tx] datoms        MATCH

  So `:crypto-hash?` makes the commit id tamper-evident WITHIN one database's
  history, which is what `datahike.audit/verify-chain` walks. It does not make
  it comparable ACROSS nodes: something per-database is in the commit that is
  not the content. Two correct replicas would have accused each other of
  divergence on every single value.

  (Worth knowing how nearly this went the other way: sharing the store `:id`
  across the two configs DID make the ids match, and it took reading the datoms
  to see why -- both configs had resolved to the same database, so the second
  replica's datoms contained the first's. A green result for the wrong reason,
  and the check that caught it was reading the data rather than the digest.)

  ## The cost of the digest that does work

  Hashing the datoms is O(size of the database), per proposal. That is fine for
  a ledger of thousands of datoms and wrong for one of millions, so this is
  honest rather than finished: the scalable version is a merkle root over the
  index, which is exactly what `:crypto-hash?` computes internally and does not
  expose separately from the commit id. Getting at it is a datahike-side
  question, not a urd one, and the convention above this function does not
  change when the answer arrives -- `urd.consensus.apphash` compares opaque
  values and never learns which of these produced them."
  [ledger]
  (hasch/uuid (mapv (juxt :e :a :v) (d/datoms (db ledger) :eavt))))

(defn on-finalize
  "`commit`: extend the prefix.

  Skips a vertex already applied. See the namespace docstring -- being handed
  the same vertex twice is ordinary, not exceptional."
  [{:keys [conn marks tx-data-fn vertex-id-fn on-divergence] :as ledger} vertices]
  (doseq [vertex vertices]
    (let [vid (vertex-id-fn vertex)]
      (when-not (contains? @marks vid)
        ;; BEFORE transacting, and only for a vertex we are about to apply.
        ;;
        ;; The digest lags by one -- it describes the state after the PREVIOUS
        ;; value -- so the moment to check it is while our state still is that
        ;; state. Checking a vertex we SKIPPED would compare against a state
        ;; already past it and fail for a node that is perfectly correct.
        ;;
        ;; A mismatch here is not a bad proposal. A quorum already decided this
        ;; value, so the disagreement means WE diverged, and continuing to
        ;; transact onto a state the network does not share makes it worse with
        ;; every vertex. Halting is the default because silence is the failure
        ;; this exists to prevent; an application that wants to alarm and
        ;; resync instead supplies `:on-divergence`.
        (when (some? (ah/claimed vertex))
          (ah/verify! vertex (app-hash ledger)
                      (or on-divergence
                          (fn [info]
                            (throw (ex-info (str "application state diverged from the network "
                                                 "-- a quorum decided a value whose app-hash "
                                                 "does not match ours")
                                            info))))))
        (d/transact @conn {:tx-data (tx-data-fn vertex)
                           :tx-meta {vertex-attr vid}})
        (swap! marks assoc vid (d/commit-id (db ledger))))))
  ledger)

(defn on-revert
  "`revert`: move the branch pointer back to `to-vertex`, dropping `dropped`.

  `dropped` is not merely informational here. The runtime has already checked
  it against the tail it holds, and this checks it against what was actually
  applied: a revert naming vertices this ledger never saw means the two
  disagree about history, and continuing would move the branch somewhere
  neither of them intended.

  A `to-vertex` that was never applied is the genesis case -- Nakamoto's reorg
  to the root -- and lands on the commit this ledger opened at."
  [{:keys [conn marks branch vertex-id-fn base] :as ledger} to-vertex dropped]
  (let [target (get @marks (vertex-id-fn to-vertex) @base)
        applied (applied-vertices (db ledger))
        claimed (mapv vertex-id-fn dropped)
        unknown (remove #(or (contains? applied %) (contains? @marks %)) claimed)]
    (when (seq unknown)
      (throw (ex-info "revert drops vertices this ledger never applied"
                      {:to (vertex-id-fn to-vertex) :unknown (vec unknown)})))
    (v/force-branch! (v/commit-as-db (:store (db ledger)) target)
                     branch
                     #{(d/commit-id (db ledger))})
    (reconnect! ledger)
    (swap! marks #(apply dissoc % claimed))
    ledger))

(defn on-resync
  "`resync`: the node is stating what its committed prefix now IS.

  Not a revocation and not an extension, which is exactly why it is its own
  effect. The prefix is rebuilt from the base commit rather than diffed against
  what we hold: a restarting node does not know what we hold, and that is the
  whole reason it is telling us."
  [{:keys [conn marks branch] :as ledger} vertices]
  (v/force-branch! (v/commit-as-db (:store (db ledger)) @(:base ledger))
                   branch
                   #{(d/commit-id (db ledger))})
  (reconnect! ledger)
  (reset! marks {})
  (on-finalize ledger vertices))

(defn handlers
  "The three callbacks, shaped for `runtime/start-runtime!`."
  [ledger]
  {:on-finalize (fn [vertices] (on-finalize ledger vertices))
   :on-revert (fn [to-vertex dropped] (on-revert ledger to-vertex dropped))
   :on-resync (fn [vertices] (on-resync ledger vertices))
   ;; The ledger is the authority on what the ledger has applied, and it knows
   ;; without being told: `marks` is rebuilt from the database itself by
   ;; `recover`, so this survives a process restart on either side.
   ;;
   ;; A COUNT, not a vertex id, because the node counts vertices and knows
   ;; nothing about datahike commits -- keeping the two vocabularies separate
   ;; is what stops this seam from becoming datahike-specific.
   :delivered-through (fn [] (count @(:marks ledger)))})
