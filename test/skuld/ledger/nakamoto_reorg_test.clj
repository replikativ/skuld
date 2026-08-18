(ns skuld.ledger.nakamoto-reorg-test
  "Does a real proof-of-work reorg correct a real database?

  `a-reorg-driven-by-nakamotos-effects-lands-correctly` drives the ledger's
  three handlers BY HAND, in the shape a reorg produces. That is a useful test
  and it is not this one: here the drop set is produced by Nakamoto walking an
  actual fork, delivered by the real runtime, and applied to a real datahike
  database through `force-branch!`.

  The fork is made the way the conformance suite makes one -- drop messages to
  one node while it keeps mining, so it builds a branch nobody adopts while the
  other node overtakes it on work -- and then the branch loses.

  Nakamoto commits BLOCK IDS, not transaction maps, so the ledger is given an
  explicit mapping: the block id is the vertex id, and each block becomes one
  transaction recording it. That is the whole of what an application has to
  supply to put a proof-of-work chain behind a datalog database."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!! timeout]]
            [datahike.api :as d]
            [urd.consensus.node :as n]
            [urd.consensus.runtime :as rt]
            [urd.consensus.store :as store]
            [urd.consensus.auth :as auth]
            [urd.consensus.networks.simulation :as sn]
            [urd.consensus.algorithms.nakamoto :as nk]
            [skuld.ledger.datahike :as ledger]))

(def genesis
  {:version 1 :prev nk/zero-hash :merkle-root nk/zero-hash
   :time 1600000000 :bits 0x207fffff :nonce 0})

(def params
  {:pow-limit-bits 0x207fffff :blocks-per-retarget 100000 :target-timespan 1209600})

(defn- auths [ids]
  (let [kps (into {} (map (fn [id] [id (<!! (auth/generate-keypair))])) ids)
        pubs (into {} (map (fn [[id kp]] [id (:public kp)])) kps)]
    (into {} (map (fn [[id kp]]
                    [id {:chain :urd-reorg :peer-id id
                         :private-key (:private kp) :public-keys pubs}]))
          kps)))

(defn- blocks-in
  "The block ids the database holds, in the order it applied them."
  [l]
  (->> (d/q '[:find ?tx ?b :where [?e :block ?b] [?e :block _ ?tx]] (ledger/db l))
       (sort-by first)
       (mapv second)))

(deftest ^:integration a-real-reorg-corrects-a-real-database
  (testing "the abandoned branch must leave the database, and the winning one
            must be in it, with the correction driven by the algorithm rather
            than by the test"
    (let [peers [:a :b]
          cfg {:store {:backend :file
                       :path (str "/tmp/urd-reorg-" (random-uuid))
                       :id (random-uuid)}
               :keep-history? true :schema-flexibility :read :max-string-length 0}
          _ (d/create-database cfg)
          l (ledger/open cfg {:vertex-id-fn identity
                              :tx-data-fn (fn [block-id] [{:block block-id}])})
          h (ledger/handlers l)
          router (sn/create-router)
          as (auths peers)
          reverts (atom [])
          runtimes (into {}
                         (for [id peers]
                           [id (<!! (rt/start-runtime!
                                     (merge
                                      {:peer-id id :node (nk/create) :validators peers
                                       :auth (get as id)
                                       :network (sn/create-simulation-network id router)
                                       :store (store/memory-store) :tick-ms 20
                                       :params params :genesis genesis
                                       :now 2000000000}
                                      ;; ONLY :a drives the database. Two nodes
                                      ;; writing one datahike is not a test of
                                      ;; consensus, it is a race.
                                      (when (= id :a)
                                        (assoc h :on-revert
                                               (fn [to dropped]
                                                 (swap! reverts conj (count dropped))
                                                 ((:on-revert h) to dropped)))))))]))
          mine! (fn [id tag]
                  (let [r (get runtimes id)
                        tpl (nk/template (rt/get-state r)
                                         {:merkle-root (format "%064x" (hash tag))})]
                    (when-let [hdr (nk/mine tpl 2000000)]
                      (rt/send-event! r (n/vertex-received hdr)))))
          saved (get-in @router [:peers :b])]
      (try
        ;; :b is deaf; :a mines a short branch that the database adopts.
        (swap! router update :peers dissoc :b)
        (dotimes [i 2] (mine! :a (str "a" i)) (<!! (timeout 120)))
        (<!! (timeout 400))
        (let [short-branch (blocks-in l)]
          (is (= 2 (count short-branch))
              "the losing branch really was applied, or the reorg proves nothing")

          ;; :b, unheard, builds a longer one.
          (dotimes [i 4] (mine! :b (str "b" i)) (<!! (timeout 120)))
          (<!! (timeout 600))
          (swap! router assoc-in [:peers :b] saved)
          (dotimes [i 2] (mine! :b (str "c" i)) (<!! (timeout 250)))
          (<!! (timeout 3000))

          (is (seq @reverts) "a reorg must actually have happened")
          (is (nil? (rt/last-error (get runtimes :a)))
              "and the runtime's :dropped check accepted it -- a mismatch halts
               the loop, which is how we would know")
          (let [final (blocks-in l)
                tip (:tip (rt/get-state (get runtimes :a)))]
            (is (= tip (last final))
                "the database ends on the winning tip")
            (is (empty? (filter (set short-branch) final))
                "and every block of the abandoned branch is GONE from the
                 database -- this is the whole question: `force-branch!` moved
                 the branch pointer back and the losing history left with it")
            (is (= (count (distinct final)) (count final))
                "with nothing applied twice")))
        (finally
          (doseq [[_ r] runtimes] (<!! (rt/stop-runtime! r)))
          (ledger/close l)
          (try (d/delete-database cfg) (catch Exception _ nil)))))))
