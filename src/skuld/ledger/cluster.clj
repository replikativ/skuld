(ns skuld.ledger.cluster
  "A datahike database per validator, kept in step by consensus over real
  sockets.

  Everything else in this repository is a test. This is the thing the tests are
  about: N processes' worth of validators, each with its OWN file-backed
  datahike database, talking Tendermint over kabel websockets with Ed25519
  identities, and nothing anywhere coordinating the databases. If they agree at
  the end it is because consensus made them agree.

  ## What it exercises that the test suite does not

  - **Tendermint over kabel.** The kabel integration tests run round-robin; the
    conformance suite runs Tendermint over the in-process router. This is the
    first configuration where a BFT algorithm's own topic vocabulary has to
    survive the real pubsub registration path.
  - **Real file stores**, not `:backend :memory`, so datahike's commit graph is
    genuinely on disk and a restart would find it.
  - **Wall-clock timers under real network latency**, which is where the
    simulator's logical ticks stop being a model of anything.

  ## Cost is reported, not enforced

  `skuld.ledger.cost` prices every committed transaction against the database it
  lands in, and the run reports the totals. It does not REFUSE anything here,
  and that is deliberate: refusing needs a rejected vertex to be recorded as
  consumed, or it is retried forever, and the ledger's `marks` are keyed to
  transactions that actually happened. Wiring that properly is a change to the
  ledger's bookkeeping rather than a flag on this demo. Pricing is honest
  without it, and it is the half that answers \"what would this have cost\".

  ## Running it

      clj -M -m skuld.ledger.cluster            ; 4 validators, 20 seconds
      clj -M -m skuld.ledger.cluster 5 30 48000 ; n, seconds, base port"
  (:require [clojure.core.async :refer [<!! timeout]]
            [superv.async :refer [S <?? go-try- <?-]]
            [datahike.api :as d]
            [urd.consensus.auth :as auth]
            [urd.consensus.attest :as attest]
            [urd.consensus.store :as store]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.validator :as validator]
            [skuld.ledger.cost :as cost]
            [skuld.ledger.datahike :as ledger]
            [urd.consensus.stores.konserve :as kstore]
            [konserve.filestore :as fs]))

(defn- db-config [dir i]
  {:store {:backend :file :path (str dir "/node-" i) :id (random-uuid)}
   :keep-history? true
   :schema-flexibility :read
   :max-string-length 0})

(defn- identities
  "One Ed25519 keypair per validator, and everyone's public key.

  Real keys, not `:auth :none`. Tendermint checks `verified-by`, and
  unauthenticated mode yields an empty one by design -- so with `:none` this
  cluster would refuse every message and sit at height 0 forever, which is the
  intended, visible consequence of opting out."
  [ids]
  (let [kps  (into {} (map (fn [id] [id (<!! (auth/generate-keypair))])) ids)
        pubs (into {} (map (fn [[id kp]] [id (:public kp)])) kps)]
    (into {} (map (fn [[id kp]]
                    [id {:chain :urd-cluster :peer-id id
                         :private-key (:private kp) :public-keys pubs}]))
          kps)))

(defn- metering-handlers
  "The ledger's three handlers, with every committed transaction priced.

  The price is taken BEFORE applying, against the database value the
  transaction actually lands in -- which is the only place it can be taken
  honestly, since the cost of a transaction depends on the state it meets."
  [ledger costs]
  (let [base (ledger/handlers ledger)]
    (assoc base
           :on-finalize
           (fn [vertices]
             (doseq [v vertices]
               (let [priced (cost/price (ledger/db ledger) (:tx-data v))]
                 (swap! costs (fn [c] (-> c
                                          (update :n inc)
                                          (update :total + (:cost priced))
                                          (update :datoms + (:datoms priced)))))))
             ((:on-finalize base) vertices)))))

(defn valid-proposal?
  "The socket demo accepts one numbered fact per proposal, under a content ID."
  [{:keys [tx-data] :as proposal}]
  (and (tm/valid-content-id? proposal)
       (= #{:id :tx-data} (set (keys proposal)))
       (vector? tx-data)
       (= 1 (count tx-data))
       (let [fact (first tx-data)]
         (and (map? fact)
              (= #{:seq :name} (set (keys fact)))
              (pos-int? (:seq fact))
              (= (:name fact) (str "tx-" (:seq fact)))))))

(defn start!
  "Bring up `n` validators over kabel, each on its own datahike database.

  Returns `{:validators :ledgers :cfgs :costs :ids}`."
  [{:keys [n dir base-port gossip-interval]
    :or {n 4 dir "/tmp/urd-cluster" base-port 47600}}]
  (let [ids   (mapv (fn [_] (random-uuid)) (range n))
        auths (identities ids)
        cfgs  (into {} (map-indexed (fn [i id] [id (db-config dir i)])) ids)
        _     (doseq [[_ c] cfgs] (d/create-database c))
        ledgers (into {} (map (fn [[id c]] [id (ledger/open c {})])) cfgs)
        costs (atom {:n 0 :total 0 :datoms 0})
        counter (atom 0)
        vset  (into {} (map (fn [id] [id nil])) ids)
        server-url (str "ws://localhost:" base-port)
        config-for
        (fn [id server?]
          (merge {:peer-id id
                  :auth (get auths id)
                  ;; DURABLE consensus state, on disk beside the database.
                  ;; Without it the runtime keeps its records in memory, so a
                  ;; restarted node comes back at height 0 with a full database
                  ;; -- and then has to re-derive from nothing while the chain
                  ;; keeps moving. Measured before this was here: it climbed
                  ;; 4 -> 12 -> 24 -> 37 while the cluster went 129 -> 205. It
                  ;; was falling further behind, not catching up.
                  :store (kstore/konserve-store
                          (<?? S (fs/connect-fs-store (str dir "/consensus-" id))))
                  :validator-set vset
                  :validators (vec ids)
                  :network-type :kabel
                  :node (tm/make)
                  :valid-fn valid-proposal?
                  :on-propose (fn []
                                (let [i (swap! counter inc)
                                      payload {:tx-data [{:name (str "tx-" i) :seq i}]}]
                                  (assoc payload :id (tm/content-id payload))))}
                 (attest/attestations (get auths id))
                 (metering-handlers (get ledgers id) costs)
                 ;; Only when asked. An explicit nil is NOT the same as absent
                 ;; here: `arm-gossip` skips on nil, so passing the key
                 ;; unconditionally turned gossip off entirely and the cluster
                 ;; sat at height 0.
                 (when gossip-interval {:gossip-interval gossip-interval})
                 (if server?
                   {:port base-port}
                   {:connect-to server-url})))]
    (let [server (<?? S (validator/start-validator! (config-for (first ids) true)))
          _      (<!! (timeout 1000))
          clients (doall (for [id (rest ids)]
                           (let [v (<?? S (validator/start-validator! (config-for id false)))]
                             (<!! (timeout 500))
                             v)))]
      {:validators (atom (into {} (map (fn [v] [(:peer-id v) v]))
                               (into [server] clients)))
       :ledgers (atom ledgers) :cfgs cfgs :costs costs :ids ids
       :config-for config-for})))

(defn- stop-node! [v]
  (<?? S (validator/stop-validator! v))
  (<?? S (store/close-store! (:store (:config v)))))

(defn crash!
  "Stop one validator and close its local consensus store and database."
  [{:keys [validators ledgers]} id]
  (stop-node! (get @validators id))
  (ledger/close (get @ledgers id))
  (swap! validators dissoc id)
  ;; Out of the map as well as closed. A closed ledger left in place is a
  ;; released connection that `snapshot` will happily deref -- "Connection has
  ;; been released", from the reporting path rather than from the fault.
  (swap! ledgers dissoc id)
  true)

(defn restart!
  "Reopen the same database and consensus WAL with this validator’s original
  identity. The Datahike cursor tells Tendermint which decisions to deliver."
  [{:keys [validators ledgers cfgs config-for ids costs]} id]
  (let [l (ledger/open (get cfgs id) {})
        server? (= id (first ids))
        v (<?? S (validator/start-validator!
                  (merge (config-for id server?)
                         (metering-handlers l costs))))]
    (swap! ledgers assoc id l)
    (swap! validators assoc id v)
    v))

(defn stop! [{:keys [validators ledgers cfgs]}]
  (doseq [[_ v] @validators] (stop-node! v))
  (doseq [[_ l] @ledgers] (try (ledger/close l) (catch Exception _ nil)))
  (doseq [[_ c] cfgs] (try (d/delete-database c) (catch Exception _ nil))))

(defn snapshot
  "What each node's database holds, in the order it applied it.

  Ordered by transaction entity id, not by content: datahike allocates those
  monotonically, so sorting by them recovers the sequence each node actually
  applied. Comparing SETS would pass for four databases that agree on content
  and disagree on order, which is exactly the failure the runtime's
  out-of-order `on-finalize` bug produced."
  [ledgers]
  (into {}
        (map (fn [[id l]]
               [id (->> (d/q '[:find ?tx ?nm :where [?e :name ?nm] [?e :name _ ?tx]]
                             (ledger/db l))
                        (sort-by first)
                        (mapv second))]))
        ledgers))

(defn report
  "Print what happened, and return true when every database agrees."
  [{:keys [ledgers costs]}]
  (let [snaps (snapshot @ledgers)
        seqs  (vals snaps)
        ;; Agreement is about POSITIONS, not lengths. The run is stopped while
        ;; the cluster is still deciding, so one node being a height ahead of
        ;; another is normal and is not a disagreement -- comparing the vectors
        ;; whole reports every healthy run as a failure, which is what the
        ;; first version of this did.
        common (apply min (map count seqs))
        divergence (first (filter (fn [i] (apply not= (map #(nth % i) seqs)))
                                  (range common)))
        agree? (nil? divergence)
        c @costs]
    (println)
    (println "=== urd cluster: datahike under consensus ===")
    (doseq [[id s] snaps]
      (println (format "  %s  %4d transactions" (str id) (count s))))
    (println)
    (println (format "  common prefix              : %d heights" common))
    (println (format "  agree at every position    : %s" agree?))
    (println (format "  transactions priced        : %d" (:n c)))
    (println (format "  datoms written             : %d" (:datoms c)))
    (println (format "  total cost                 : %d" (:total c)))
    (when (pos? (:n c))
      (println (format "  mean cost per transaction  : %d" (quot (:total c) (:n c)))))
    (when-not agree?
      (println)
      (println (format "  DISAGREEMENT at position %d:" divergence))
      (doseq [[id s] snaps] (println "   " id "->" (nth s divergence))))
    agree?))

(defn fault-run
  "Start, run, crash one node, keep going, restart it, and see what its
  database looks like when it comes back.

  Returns a map describing what happened, for a caller to assert on."
  [{:keys [n dir base-port before during after victim-idx]
    :or {n 4 before 8000 during 6000 after 14000 victim-idx 1}}]
  (let [c (start! {:n n :dir dir :base-port base-port})
        ids (:ids c)
        victim (nth ids victim-idx)]
    (try
      (<!! (timeout before))
      (let [pre (count (get (snapshot @(:ledgers c)) victim))]
        (crash! c victim)
        (<!! (timeout during))
        (let [others (snapshot @(:ledgers c))
              moved-on (apply min (map count (vals others)))]
          (restart! c victim)
          (<!! (timeout after))
          (let [snaps (snapshot @(:ledgers c))
                seqs (vals snaps)
                common (apply min (map count seqs))
                divergence (first (filter (fn [i] (apply not= (map #(nth % i) seqs)))
                                          (range common)))]
            {:victim victim
             :before-crash pre
             :others-while-down moved-on
             :counts (into {} (map (fn [[k v]] [k (count v)])) snaps)
             :common common
             :divergence divergence
             :agree? (nil? divergence)
             :cluster c
             :snaps snaps})))
      (catch Exception e
        (stop! c)
        (throw e)))))

(defn -main
  [& args]
  (let [n       (if (first args) (parse-long (first args)) 4)
        seconds (if (second args) (parse-long (second args)) 20)
        port    (if (nth args 2 nil) (parse-long (nth args 2)) 47600)
        dir     (str "/tmp/urd-cluster-" (random-uuid))
        cluster (start! {:n n :dir dir :base-port port})]
    (println (format "%d validators over kabel on port %d, databases under %s"
                     n port dir))
    (println (format "running for %ds..." seconds))
    (try
      (<!! (timeout (* 1000 seconds)))
      (let [ok? (report cluster)]
        (stop! cluster)
        (shutdown-agents)
        (System/exit (if ok? 0 1)))
      (catch Exception e
        (println "FAILED:" (ex-message e))
        (stop! cluster)
        (shutdown-agents)
        (System/exit 2)))))
