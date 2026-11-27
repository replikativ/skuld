(ns skuld.ledger.datahike-test
  "The ledger, driven by the effects a real algorithm emits.

  These are scenario tests rather than unit tests, because what is being
  checked is a CORRESPONDENCE: that a committed prefix in urd and a branch in
  datahike say the same thing after commits, reverts, resyncs, restarts and
  reorgs. A unit test of `on-revert` would confirm that `force-branch!` was
  called; it would not confirm that the database afterwards holds what
  consensus believes it holds."
  (:require [hasch.core :as hasch]
            [clojure.test :refer [deftest testing is use-fixtures]]
            [datahike.api :as d]
            [urd.consensus.node :as n]
            [urd.consensus.sim :as sim]
            [urd.consensus.algorithms.raft :as raft]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.runtime :as rt]
            [urd.consensus.store :as store]
            [urd.consensus.networks.simulation :as sn]
            [urd.consensus.auth :as auth]
            [clojure.core.async :refer [<!! timeout]]
            [skuld.ledger.datahike :as ledger]))

(defn auth-for-peers
  "Real Ed25519 identities for a peer set.

  NOT `:auth :none`. Unauthenticated mode yields an empty `verified-by` by
  design, and Tendermint checks it, so with `:none` it refuses every message
  and the cluster makes no progress -- which is the intended, visible
  consequence of opting out."
  [ids]
  (let [kps (into {} (map (fn [id] [id (<!! (auth/generate-keypair))])) ids)
        pubs (into {} (map (fn [[id kp]] [id (:public kp)])) kps)]
    (into {} (map (fn [[id kp]]
                    [id {:chain :urd-ledger :peer-id id
                         :private-key (:private kp) :public-keys pubs}]))
          kps)))

;; ============================================================
;; Fixtures
;; ============================================================

(def ^:dynamic *cfg* nil)

(defn- fresh-cfg []
  {:store {:backend :file
           :path (str "/tmp/urd-ledger-test/" (java.util.UUID/randomUUID))
           :id (java.util.UUID/randomUUID)}
   :keep-history? true
   :schema-flexibility :read
   ;; Silences a size-cap warning that has nothing to do with what we test.
   :max-string-length 0})

(defn with-db [f]
  (let [cfg (fresh-cfg)]
    (d/create-database cfg)
    (binding [*cfg* cfg] (f))
    (try (d/delete-database cfg) (catch Exception _ nil))))

(use-fixtures :each with-db)

;; A vertex is whatever the algorithm commits. These carry their own id and
;; tx-data, which is the shape `open`'s defaults expect.
(defn- vtx [id & facts]
  {:id id :tx-data (vec facts)})

(defn- names [l]
  (sort (map first (d/q '[:find ?n :where [_ :name ?n]] (ledger/db l)))))

(defn- open! [] (ledger/open *cfg* {}))

;; ============================================================
;; commit
;; ============================================================

(deftest a-committed-prefix-becomes-the-database
  (let [l (open!)]
    (try
      (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
      (is (= ["a" "b"] (names l)))
      (ledger/on-finalize l [(vtx :v3 {:name "c"})])
      (is (= ["a" "b" "c"] (names l)))
      (is (= #{:v1 :v2 :v3} (set (keys (ledger/marks l))))
          "each vertex is marked with the commit it produced")
      (finally (ledger/close l)))))

(deftest re-delivering-a-committed-vertex-changes-nothing
  (testing "being handed the same vertex twice is ordinary: a restart announces
            its prefix, a resync restates it, a catching-up node re-learns a
            height. A ledger that applied it twice would double every fact."
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"})])
        (let [cid (get (ledger/marks l) :v1)]
          (ledger/on-finalize l [(vtx :v1 {:name "a"})])
          (is (= ["a"] (names l)) "not applied twice")
          (is (= cid (get (ledger/marks l) :v1)) "and the mark did not move"))
        (finally (ledger/close l))))))

;; ============================================================
;; revert
;; ============================================================

(deftest a-revert-moves-the-branch-back
  (let [l (open!)]
    (try
      (ledger/on-finalize l [(vtx :v1 {:name "a"})
                             (vtx :v2 {:name "b"})
                             (vtx :v3 {:name "c"})])
      (is (= ["a" "b" "c"] (names l)))
      (ledger/on-revert l (vtx :v1) [(vtx :v2) (vtx :v3)])
      (is (= ["a"] (names l)) "the dropped facts are gone")
      (is (= #{:v1} (set (keys (ledger/marks l))))
          "and so are their marks")
      (finally (ledger/close l)))))

(deftest a-reverted-prefix-can-be-extended-again
  (testing "a reorg is not a terminal state: the branch must accept new commits
            on top of where it was moved to"
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
        (ledger/on-revert l (vtx :v1) [(vtx :v2)])
        (ledger/on-finalize l [(vtx :v2b {:name "b-prime"})])
        (is (= ["a" "b-prime"] (names l)))
        (finally (ledger/close l))))))

(deftest a-revert-to-a-never-applied-vertex-empties-the-prefix
  (testing "Nakamoto's reorg to the root. `node/revert` records that this is
            the case which made `:dropped` mandatory -- a never-committed
            target is indistinguishable from a mistyped one unless the effect
            names what it drops."
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
        (ledger/on-revert l (vtx ::genesis) [(vtx :v1) (vtx :v2)])
        (is (= [] (names l)))
        (is (= {} (ledger/marks l)))
        (finally (ledger/close l))))))

(deftest a-revert-naming-vertices-we-never-applied-is-refused
  (testing "the runtime checks `:dropped` against the tail it holds; this
            checks it against what was actually APPLIED. A revert the two
            disagree about would move the branch somewhere neither intended."
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"})])
        (is (thrown? clojure.lang.ExceptionInfo
                     (ledger/on-revert l (vtx :v1) [(vtx :never-seen)])))
        (is (= ["a"] (names l)) "and nothing moved on the way to failing")
        (finally (ledger/close l))))))

;; ============================================================
;; resync
;; ============================================================

(deftest a-resync-replaces-the-prefix-wholesale
  (testing "not a revocation and not an extension, which is why it is its own
            effect. A restarting node does not know what we hold -- that is the
            whole reason it is telling us."
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
        (ledger/on-resync l [(vtx :x1 {:name "x"}) (vtx :x2 {:name "y"})])
        (is (= ["x" "y"] (names l)) "the old prefix is gone, not merged")
        (is (= #{:x1 :x2} (set (keys (ledger/marks l)))))
        (finally (ledger/close l))))))

(deftest a-resync-to-a-prefix-we-already-hold-is-stable
  (testing "the common case after a clean restart: the node announces exactly
            what we already applied"
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
        (ledger/on-resync l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
        (is (= ["a" "b"] (names l)) "no duplication")
        (finally (ledger/close l))))))

;; ============================================================
;; Across a process restart
;; ============================================================

(deftest a-reopened-ledger-can-still-revert
  (testing "the vertex -> commit map lives in memory, so a ledger that could
            only rebuild it from memory could not revert after a restart. It is
            recovered from the database: `:tx-meta` becomes queryable
            attributes and `branch-history` walks the commit graph."
    (let [l (open!)]
      (ledger/on-finalize l [(vtx :v1 {:name "a"})
                             (vtx :v2 {:name "b"})
                             (vtx :v3 {:name "c"})])
      (ledger/close l)
      ;; A new process opens the same database.
      (let [l2 (open!)]
        (try
          (is (= ["a" "b" "c"] (names l2)) "the data is there")
          (is (= #{:v1 :v2 :v3} (set (keys (ledger/marks l2))))
              "and so is the mapping, recovered from the database")
          (ledger/on-revert l2 (vtx :v1) [(vtx :v2) (vtx :v3)])
          (is (= ["a"] (names l2)) "so a revert still works")
          (finally (ledger/close l2)))))))

(deftest a-reopened-ledger-does-not-reapply-what-it-holds
  (testing "a restarted node announces its committed prefix; the ledger must
            recognise every vertex in it"
    (let [l (open!)]
      (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
      (ledger/close l)
      (let [l2 (open!)]
        (try
          (ledger/on-finalize l2 [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})
                                  (vtx :v3 {:name "c"})])
          (is (= ["a" "b" "c"] (names l2))
              "only the genuinely new vertex is applied")
          (finally (ledger/close l2)))))))

(deftest a-reopened-ledger-resyncs-all-the-way-back-to-nothing
  (testing "`:base` means \"before anything consensus told me\", and after a
            restart it did not

           It was read at `open` as the connection's current commit. On a first
           boot that is right. After a restart the current commit already
           contains every vertex applied before it, so `:base` silently became
           \"where this process happened to start\".

           The consequence is precise. A node that lost its consensus state
           re-derives what it can and announces `resync` with what it now holds
           -- possibly nothing. Bullshark and round-robin both do this, and
           emitting the EMPTY case is a fix from this same session. Against a
           drifted `:base`, `on-resync []` rebuilt from a commit that already
           held everything: the database kept a prefix consensus no longer
           vouched for, and newly re-derived vertices were then appended on top.
           That is the doubled log fixed in Bullshark, reproduced one layer
           down, where it is durable.

           `:base` is now recovered from the database like `marks` are: the
           newest commit carrying no urd vertex."
    (let [l (open!)]
      (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
      (ledger/close l)
      (let [l2 (open!)]
        (try
          (is (= ["a" "b"] (names l2)) "the restart sees what was applied")
          (ledger/on-resync l2 [])
          (is (= [] (names l2))
              "and a node that comes back holding NOTHING empties the database,
               rather than keeping a prefix consensus no longer stands behind")
          (ledger/on-finalize l2 [(vtx :v1 {:name "a"})])
          (is (= ["a"] (names l2))
              "and it can be built up again from there -- emptying is not a
               dead end")
          (finally (ledger/close l2)))))))

(deftest a-reopened-ledger-reverts-to-a-vertex-it-never-saw
  (testing "the other `:base` consumer. A revert naming a vertex we never
            applied -- Nakamoto reverting to genesis -- lands on `:base`, so it
            drifted in exactly the same way and with the same effect: the
            database kept everything."
    (let [l (open!)]
      (ledger/on-finalize l [(vtx :v1 {:name "a"}) (vtx :v2 {:name "b"})])
      (ledger/close l)
      (let [l2 (open!)]
        (try
          (ledger/on-revert l2 (vtx :never-seen) [(vtx :v1) (vtx :v2)])
          (is (= [] (names l2))
              "reverting to something older than anything we hold empties it")
          (finally (ledger/close l2)))))))

(deftest a-revert-works-while-someone-else-holds-a-connection
  (testing "`d/release` is REFCOUNTED, and `reconnect!` used the arity that
            respects the count

           `datahike.connector/release` decrements and only evicts the cached
           connection when the count reaches zero. So with anything else in the
           process holding a connection to the same store and branch -- a
           co-tenant application, a monitoring thread, a second `ledger/open`
           on the same config -- the plain arity evicted nothing, `d/connect`
           returned the SAME stale object, and the release-then-connect
           ordering, which is correct on its own, was not sufficient.

           Measured before the fix, with one co-tenant connection open:

               before revert: (a b c)
               after revert : (a b c)     the branch head DID move; we did not
               after commit : (a b c d)   d written on top of the stale value

           A revert that silently does nothing, followed by a commit that
           durably resurrects the facts consensus dropped. The ledger reported
           success throughout.

           The co-tenant connection is the whole point of this test: without it
           the refcount hits zero, the plain arity works, and the bug is
           invisible -- which is why every existing revert test passed."
    (let [l (open!)
          co-tenant (d/connect *cfg*)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"})
                               (vtx :v2 {:name "b"})
                               (vtx :v3 {:name "c"})])
        (is (= ["a" "b" "c"] (names l)))
        (ledger/on-revert l (vtx :v1) [(vtx :v2) (vtx :v3)])
        (is (= ["a"] (names l))
            "the revert takes effect even though someone else is connected")
        (ledger/on-finalize l [(vtx :v4 {:name "d"})])
        (is (= ["a" "d"] (names l))
            "and the next commit lands on the reverted value, not on a stale
             one that quietly resurrects what was dropped")
        (finally
          (try (d/release co-tenant) (catch Exception _ nil))
          (ledger/close l))))))

;; ============================================================
;; Driven by a real algorithm
;; ============================================================

(deftest raft-drives-the-ledger-end-to-end
  (testing "the correspondence that matters: what Raft committed in the
            simulator and what the database holds are the same sequence, in the
            same order.

            Raft is the algorithm used here because it is the one that has run
            over the real runtime; building a ledger on an algorithm that has
            only ever run in the simulator would re-import exactly the risk
            this project spent a day removing."
    (let [peers [:a :b :c]
          value-fn (fn [_sim peer ctx] {:from peer :n (:index ctx 0)})
          s (sim/run (sim/make {:seed 4
                                :nodes (zipmap peers (repeat (raft/make)))
                                :config {:value-fn value-fn}})
                     120)
          committed (sim/committed s :a)
          ;; Each Raft entry becomes one transaction.
          vertices (map-indexed (fn [i e]
                                  {:id [:entry i]
                                   :tx-data [{:name (str "e" i)
                                              :payload (pr-str (:data e))}]})
                                committed)
          l (open!)]
      (try
        (is (seq vertices) "Raft must actually have committed something")
        (ledger/on-finalize l vertices)
        (is (= (mapv #(str "e" %) (range (count vertices)))
               (vec (names l)))
            "every committed entry is in the database, in commit order")
        (is (= (count vertices) (count (ledger/marks l))))
        (finally (ledger/close l))))))

(deftest a-reorg-driven-by-nakamotos-effects-lands-correctly
  (testing "commit, then revert, then commit again -- the shape a
            proof-of-work reorg produces, applied through the same three
            handlers a runtime would call"
    (let [l (open!)
          {:keys [on-finalize on-revert]} (ledger/handlers l)]
      (try
        (on-finalize [(vtx :b1 {:name "b1"}) (vtx :b2 {:name "b2"})
                      (vtx :b3 {:name "b3"})])
        (is (= ["b1" "b2" "b3"] (names l)))
        ;; A longer chain arrives; b2 and b3 are abandoned.
        (on-revert (vtx :b1) [(vtx :b2) (vtx :b3)])
        (on-finalize [(vtx :c2 {:name "c2"}) (vtx :c3 {:name "c3"})
                      (vtx :c4 {:name "c4"})])
        (is (= ["b1" "c2" "c3" "c4"] (names l))
            "the abandoned branch is gone and the new one is applied")
        (finally (ledger/close l))))))

;; ============================================================
;; The whole stack
;; ============================================================

(deftest ^:integration a-bft-cluster-over-the-runtime-drives-four-databases
  (testing "the end the rest of this was built for: real consensus, real
            runtime, real databases, and the databases agree.

            Everything above drives the ledger from a committed sequence
            computed elsewhere. This runs four Tendermint nodes on
            `urd.consensus.runtime` -- core.async, wall-clock timers, a real
            store -- each applying its OWN committed prefix to its OWN datahike
            database through the effect handlers. Nothing coordinates the four
            databases; if they agree it is because consensus made them agree.

            ORDER is asserted, not just content. The transaction entity id
            increases with commit order, so sorting by it recovers the sequence
            each node actually applied -- which is the property the runtime's
            out-of-order `on-finalize` bug broke, and which set equality would
            not have caught."
    (let [cfgs (into {} (map (fn [p] [p (fresh-cfg)])) [:a :b :c :d])
          _ (doseq [[_ c] cfgs] (d/create-database c))
          ledgers (into {} (map (fn [[p c]] [p (ledger/open c {})])) cfgs)
          router (sn/create-router)
          counter (atom 0)
          ;; REAL Ed25519 identities, not `:auth :none`. Unauthenticated mode
          ;; yields an EMPTY `verified-by` by design, and Tendermint checks it
          ;; -- so with `:none` it correctly refuses every message and the
          ;; cluster makes no progress at all. Authenticated is both the
          ;; realistic configuration and the only one in which this test can
          ;; run, which is the clearest statement that the check is live.
          auths (auth-for-peers (keys cfgs))
          runtimes (into {}
                         (for [id (keys cfgs)]
                           [id (<!! (rt/start-runtime!
                                     (merge {:peer-id id :node (tm/make)
                                             :auth (get auths id)
                                             :validators (vec (keys cfgs))
                                             :network (sn/create-simulation-network id router)
                                             :store (store/memory-store) :tick-ms 30
                                             :on-propose
                                             (fn [_]
                                               ;; `i`, not `n`: `n` is the alias
                                               ;; for urd.consensus.node.
                                               (let [i (swap! counter inc)]
                                                 {:id [:tx i]
                                                  :tx-data [{:name (str "tx" i)}]}))}
                                            (ledger/handlers (get ledgers id)))))]))]
      (try
        (is (empty? (filter #(instance? Throwable %) (vals runtimes)))
            "every node must start")
        (<!! (timeout 8000))
        (is (empty? (keep #(some-> (rt/last-error %) ex-message) (vals runtimes)))
            "and none may halt")

        ;; The sequence each database actually applied, in commit order.
        (let [applied (into {}
                            (for [[id l] ledgers]
                              [id (->> (d/q '[:find ?tx ?vid
                                              :where [?tx :urd/vertex ?vid]]
                                            (ledger/db l))
                                       (sort-by first)
                                       (mapv second))]))
              lengths (map count (vals applied))
              n (apply min lengths)]
          (is (< 20 n)
              (str "the cluster must actually get somewhere -- lengths " (vec lengths)))
          (is (apply = (map #(vec (take n %)) (vals applied)))
              "all four databases applied the same transactions in the same order")
          ;; And the databases hold the facts, not just the metadata.
          (let [facts (into {}
                            (for [[id l] ledgers]
                              [id (count (d/q '[:find ?n :where [_ :name ?n]]
                                              (ledger/db l)))]))]
            (is (every? #(>= % n) (vals facts))
                (str "each database holds a fact per applied transaction -- "
                     (pr-str facts)))))
        (finally
          (doseq [[_ r] runtimes]
            (when-not (instance? Throwable r) (<!! (rt/stop-runtime! r))))
          (doseq [[_ l] ledgers] (ledger/close l))
          (doseq [[_ c] cfgs] (try (d/delete-database c) (catch Exception _ nil))))))))

;; ============================================================
;; The app-hash convention
;; ============================================================

(deftest the-commit-id-is-not-a-cross-node-digest-but-the-content-is
  (testing "the premise the convention rests on, and it is NOT what the design
            note assumed.

           `:crypto-hash? true` makes the commit id a merkle hash over the
           stored roots, which is what makes a database's own history
           tamper-evident -- `datahike.audit/verify-chain` walks exactly that.
           It does NOT make the id comparable across nodes: something
           per-database is in the commit that is not the content, so two
           correct replicas would have accused each other of divergence on
           every value.

           `d/release` matters here. Without it, two configs sharing a store
           `:id` resolve to the SAME database -- and then their ids match, for
           entirely the wrong reason. That false positive is what this test
           exists to not repeat, which is why it asserts on the datoms too."
    (let [root (str "/tmp/urd-ledger-test/apphash-" (java.util.UUID/randomUUID))
          mk (fn [n] {:store {:backend :file :path (str root "/" n)
                              :id (java.util.UUID/randomUUID)}
                      :crypto-hash? true :schema-flexibility :read
                      :keep-history? false :max-string-length 0})
          run (fn [n] (let [cfg (mk n)]
                        (d/create-database cfg)
                        (let [c (d/connect cfg)]
                          (d/transact c {:tx-data [{:db/id -1 :name "x"}]})
                          (let [db @c
                                r {:cfg cfg
                                   :commit (d/commit-id db)
                                   :datoms (mapv (juxt :e :a :v) (d/datoms db :eavt))
                                   :content (hasch/uuid
                                             (mapv (juxt :e :a :v) (d/datoms db :eavt)))}]
                            (d/release c true)
                            r))))
          a (run "a"), b (run "b")]
      (try
        (is (= (:datoms a) (:datoms b))
            "the two replicas really do hold the same content -- without this
             the rest of the test proves nothing, and it is the assertion that
             would have caught the shared-store-id false positive")
        (is (not= (:commit a) (:commit b))
            "and their COMMIT IDS still differ, which is why `app-hash` cannot
             be `d/commit-id`")
        (is (= (:content a) (:content b))
            "while a digest over the content matches, which is what it is")
        (finally
          (doseq [{:keys [cfg]} [a b]]
            (try (d/delete-database cfg) (catch Exception _ nil))))))))

(deftest a-decided-value-that-disagrees-with-our-state-halts-the-ledger
  (testing "SAFETY. A mismatch on a value a quorum ALREADY decided does not
            mean the value is bad -- it means this node's application state is
            not the network's. Continuing to transact onto it makes the
            divergence deeper with every vertex, and the whole point of the
            convention is that this stops being silent.

           Halting by default rather than warning: a ledger that keeps
           accepting transactions onto a state nobody else has is producing
           history that can never be reconciled."
    (let [ledger (ledger/open *cfg* {})]
      ;; Applied normally: no claim, nothing to check.
      (ledger/on-finalize ledger [{:id :v1 :tx-data [{:db/id -1 :name "one"}]}])
      (is (= 1 (count @(:marks ledger))))

      (testing "a value claiming a state we do have is applied"
        (let [ours (ledger/app-hash ledger)]
          (ledger/on-finalize ledger [{:id :v2 :app-hash ours
                                       :tx-data [{:db/id -1 :name "two"}]}])
          (is (= 2 (count @(:marks ledger))))))

      (testing "a value claiming a state we do NOT have throws"
        (is (thrown-with-msg?
             clojure.lang.ExceptionInfo #"diverged"
             (ledger/on-finalize ledger [{:id :v3 :app-hash "not-our-state"
                                          :tx-data [{:db/id -1 :name "three"}]}])))
        (is (nil? (get @(:marks ledger) :v3))
            "and the vertex is NOT applied -- halting after transacting would
             be the same divergence with an exception attached"))

      (testing "an application can take over from the default"
        (let [seen (atom nil)
              lenient (assoc ledger :on-divergence #(reset! seen %))]
          (ledger/on-finalize lenient [{:id :v4 :app-hash "still-wrong"
                                        :tx-data [{:db/id -1 :name "four"}]}])
          (is (= "still-wrong" (:claimed @seen)))
          (is (some? (:ours @seen)) "with both sides, so it can say what it holds"))))))

(deftest a-reopened-ledger-does-not-inherit-marks-from-abandoned-commits
  (testing "SILENT DATA LOSS after a reorg, and it only shows up on restart.

           `force-branch!` keeps the old head as a PARENT, deliberately, so the
           discarded history stays auditable. `branch-history` therefore still
           walks it, and `recover` derived a mark from every commit it saw --
           including commits whose vertices are no longer in the database.

           `on-finalize` skips a vertex whose id is already in `marks`. So a
           reopened ledger, asked to apply the very vertices the reorg dropped,
           silently declines: it believes it already has them. The transactions
           are never written and nothing reports anything.

           In-memory this was correct -- `on-revert` dissocs the dropped marks.
           It is only recovery that re-derives them, which is why a process
           that never restarted would never see it."
    (let [l (open!)]
      (try
        (ledger/on-finalize l [(vtx :v1 {:name "a"})
                               (vtx :v2 {:name "b"})
                               (vtx :v3 {:name "c"})])
        (ledger/on-revert l (vtx :v1) [(vtx :v2) (vtx :v3)])
        (is (= ["a"] (names l)))
        (is (= #{:v1} (set (keys (ledger/marks l)))) "correct in memory")
        (finally (ledger/close l)))
      ;; Reopen: marks are rebuilt from the branch history alone.
      (let [l2 (open!)]
        (try
          (is (= #{:v1} (set (keys (ledger/marks l2))))
              "a reopened ledger must not claim vertices the reorg discarded")
          ;; The consequence, which is the part that actually hurts.
          (ledger/on-finalize l2 [(vtx :v2 {:name "b-again"})])
          (is (= ["a" "b-again"] (names l2))
              "and it must APPLY a re-decided vertex rather than skipping it as
               already-seen -- skipping loses the transaction with no error")
          (finally (ledger/close l2)))))))

(deftest reopening-linear-history-preserves-every-revert-target
  (let [l (open!)
        base @(:base l)
        expected (try
                   (ledger/on-finalize l (mapv #(vtx % {:name (str %)}) (range 48)))
                   (ledger/marks l)
                   (finally (ledger/close l)))
        reopened (open!)]
    (try
      (is (= base @(:base reopened)))
      (is (= expected (ledger/marks reopened)))
      (finally (ledger/close reopened)))))
