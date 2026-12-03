(require '[clojure.core.async :refer [<!!]]
         '[clojure.edn :as edn]
         '[datahike.api :as d]
         '[skuld.ledger.datahike :as ledger]
         '[urd.consensus.algorithms.tendermint :as tm]
         '[urd.consensus.attest :as attest]
         '[skuld.validator-keys :as validator-keys]
         '[urd.consensus.networks.simulation :as transport]
         '[urd.consensus.node :as node]
         '[urd.consensus.runtime :as rt]
         '[urd.consensus.store :as store]
         '[urd.consensus.stores.konserve :as wal]
         '[urd.crypto :as crypto])

(def mode (first *command-line-args*))
(def dir (second *command-line-args*))
(def ids [:a :b :c :d])
(defn path [n] (str dir "/" n))
(defn await! [ch]
  (let [v (<!! ch)] (if (instance? Throwable v) (throw v) v)))
(defn ensure! [ok message] (when-not ok (throw (ex-info message {:phase mode}))))
(defn config [db-dir]
  {:store {:backend :file :path (path db-dir) :id (java.util.UUID/nameUUIDFromBytes (.getBytes (if (= db-dir "staged") "db-a" db-dir) "UTF-8"))}
   :schema-flexibility :read :keep-history? true :max-string-length 0})
(defn db-dir [p] (str "db-" (name p)))
(defn open-wal [p] (wal/connect-fs-store! (path (str "wal-" (name p)))))
(defn summary [l]
  {:cursor (count (ledger/marks l)) :app-hash (ledger/app-hash l)})

(defn run-cluster [peers limit staged?]
  (let [router (transport/create-router)
        keys (edn/read-string (slurp (path "identity.edn")))
        pubs (into {} (map (fn [[id pair]] [id (crypto/base64->bytes (:public pair))]) keys))
        running (atom {})]
    (try
      (doseq [p peers]
        (let [l (ledger/open (config (if (and staged? (= p :d)) "staged" (db-dir p))) {})
              w (open-wal p)
              {:keys [vote envelope]} (validator-keys/credentials
                                       :restore-drill p (crypto/base64->bytes (get-in keys [p :private]))
                                       (constantly pubs))
              runtime (await! (rt/start-runtime!
                               (merge (ledger/handlers l) (attest/attestations vote)
                                      {:peer-id p :node (tm/make) :validators ids :auth envelope
                                       :network (transport/create-simulation-network p router)
                                       ;; Exercise file-backed recovery at the runtime's normal clock rate.
                                       :store w :wal-retention 2 :decision-retention 3
                                       :valid-fn tm/valid-content-id?
                                       :on-propose (fn [{:keys [height]}]
                                                     (when (< height limit)
                                                       (let [v (cond-> {:tx-data [{:n height}]}
                                                                 (= height 4)
                                                                 (assoc :validator-updates [{:id :b :power 2}]))]
                                                         (assoc v :id (tm/content-id v)))))})))]
          (swap! running assoc p [l w runtime])))
      (let [deadline (+ (System/nanoTime) 60000000000)]
        (loop []
          (doseq [[_ [_ _ r]] @running] (when-let [e (rt/last-error r)] (throw e)))
          (when-not (every? (fn [[_ [l _ _]]] (= limit (count (ledger/marks l)))) @running)
            (when (>= (System/nanoTime) deadline)
              (throw (ex-info "Cluster failed to reach the target cursor"
                              {:phase mode :target limit
                               :peers (into {} (for [[peer [l _ r]] @running]
                                                 [peer (assoc (select-keys (rt/get-state r) [:height :round :step])
                                                              :cursor (count (ledger/marks l)))]))})))
            (Thread/sleep 50)
            (recur))))
      (let [histories (mapv (fn [[_ [l _ _]]]
                              (->> (d/q '[:find ?tx ?vid :where [?tx :urd/vertex ?vid]] (ledger/db l))
                                   (sort-by first) (mapv second))) @running)]
        (ensure! (and (apply = histories) (= limit (count (first histories))))
                 "Application histories differ or contain duplicate deliveries"))
      (when (= mode "restore")
        (let [st (rt/get-state (last (get @running :d)))
              cert (get (:certificates st) (dec limit))
              vid (get-in st [:decisions (dec limit) :id])]
          (ensure! (= 2 (get-in st [:powers :b])) "Restored voting power is stale")
          (ensure! (and (tm/valid-certificate? st cert (dec limit) vid)
                        (contains? (:votes cert) :d)
                        (contains? (ledger/marks (first (get @running :d))) vid))
                   "Restored validator did not attest and apply the final decision")))
      (finally
        (doseq [[_ [_ _ r]] @running] (await! (rt/stop-runtime! r)))
        (doseq [[_ [l w _]] @running] (await! (store/close-store! w)) (ledger/close l))))))

(defn app-summary [location]
  (let [l (ledger/open (config location) {})]
    (try (summary l) (finally (ledger/close l)))))

(defn preflight [boundary own cursor]
  (node/init (tm/make) {:peer-id :d :validators ids :delivered-through cursor
                        :restored {:durable (merge boundary own) :writes []}}))

(defn matches? [{:keys [application consensus]} actual]
  (and (= actual application) (= (:cursor actual) (inc (:decided-through consensus)))))

(try
  (case mode
    "seed"
    (do
      (spit (path "identity.edn")
            (pr-str (into {} (for [id ids :let [pair (validator-keys/generate-keypair)]]
                               [id (update-vals pair crypto/bytes->base64)]))))
      (doseq [id ids] (d/create-database (config (db-dir id))))
      (run-cluster ids 3 false))
    "advance"
    (do
      (run-cluster [:a :b :c] 12 false)
      (let [w (open-wal :a)]
        (try
          (let [d (:durable (await! (store/restore w)))
                manifest {:application (app-summary (db-dir :a))
                          :consensus (select-keys d [:decided-through :validators :powers
                                                    :priorities :post-activation?])}]
            (ensure! (and (matches? manifest (:application manifest))
                          (= 2 (get-in manifest [:consensus :powers :b])))
                     "Donor checkpoint is incomplete")
            (spit (path "boundary.edn") (pr-str manifest)))
          (finally (await! (store/close-store! w))))))
    "restore"
    (let [manifest (edn/read-string (slurp (path "boundary.edn")))
          staged (app-summary "staged")
          local (app-summary (db-dir :d))]
      (ensure! (= 3 (:cursor local)) "Returning peer must be behind retention")
      (ensure! (not (matches? manifest local)) "Stale application accepted")
      (ensure! (not (matches? (update-in manifest [:consensus :decided-through] dec) staged))
               "Mismatched consensus height accepted")
      (ensure! (matches? manifest staged) "Staged application does not match the pinned manifest")
      (let [w (open-wal :d)]
        (try
          (let [d (:durable (await! (store/restore w)))
                own (select-keys d [:last-signed :signing-lock])
                replay-key [:restore-drill :d :send]
                counter (first (await! (store/update-replay! w replay-key identity)))]
            (ensure! (and (:last-signed own) (pos? counter)) "Local signing or replay history is missing")
            (ensure! (try (preflight (dissoc (:consensus manifest) :priorities) own (:cursor staged))
                          false
                          (catch clojure.lang.ExceptionInfo _ true))
                     "Incomplete committee checkpoint accepted")
            (preflight (:consensus manifest) own (:cursor staged))
            (await! (store/checkpoint! w [{:durable? true :writes (merge (:consensus manifest) own)}]))
            (ensure! (= own (select-keys (:durable (await! (store/restore w))) (keys own)))
                     "Local signing witness changed")
            (ensure! (= counter (first (await! (store/update-replay! w replay-key identity))))
                     "Local replay counter changed"))
          (finally (await! (store/close-store! w)))))
      (run-cluster [:b :c :d] 15 true)))
  (println mode "passed")
  (shutdown-agents)
  (catch Throwable e (.printStackTrace e) (System/exit 1)))
