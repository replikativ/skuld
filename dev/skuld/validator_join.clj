(ns skuld.validator-join
  "Start four incumbents and bring an independently generated fifth validator online."
  (:require [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [skuld.block :as block]
            [skuld.client :as client]
            [skuld.consensus :as consensus]
            [skuld.join :as join]
            [skuld.ledger.account :as account]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.staking :as staking]
            [skuld.wire :as wire]
            [superv.async :refer [S <??]]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.auth :as auth]
            [urd.consensus.store :as store]
            [urd.consensus.stores.konserve :as wal]
            [urd.consensus.validator :as validator]
            [urd.crypto :as crypto])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net InetSocketAddress ServerSocket URI HttpURLConnection]))

(def chain :skuld-join-drill)
(def policy {:chain chain :epoch-length 3 :require-consensus-key? true})

(defn- operator []
  {:wallet (client/signer (client/new-identity)) :vote (<!! (auth/generate-keypair))})

(defn- check [ok message]
  (when-not ok (throw (ex-info message {}))))

(defn- wait-for [f description]
  (let [end (+ (System/nanoTime) 90000000000)]
    (loop []
      (or (f) (do (check (< (System/nanoTime) end) description)
                  (Thread/sleep 50)
                  (recur))))))

(defn- replica [dir label genesis]
  (let [cfg {:store {:backend :file :path (str dir "/db-" label) :id (random-uuid)}
             :schema-flexibility :write :keep-history? true :value-caps :default}
        _ (d/create-database cfg)
        c (d/connect cfg)
        st (reduce (fn [s {:keys [id key]}]
                     (-> s (stake/create-validator id (r/of 0 1))
                         (assoc-in [:validators id :consensus-key] key)
                         (stake/delegate id id 1000000)))
                   (stake/init) genesis)]
    (doseq [schema [account/schema block/schema staking/schema]] (d/transact c schema))
    (doseq [{:keys [id identity]} genesis]
      (d/transact c (account/credit-tx-data @c id 10000000 identity)))
    (d/transact c (block/save-stake-tx-data @c (-> st stake/apply-set-changes stake/commit-set) 0))
    {:conn c :digest (atom nil) :driver (atom (consensus/driver c policy))
     :wal (wal/connect-fs-store! (str dir "/wal-" label))}))

(defn- valid-payload? [{:keys [height txs] :as v}]
  (and (every? #{:id :height :txs :validator-updates} (keys v))
       (nat-int? height) (vector? txs) (<= (count txs) block/max-envelopes)
       (every? #(wire/bounded-text? % 8192) txs)))

(defn- apply-value! [{:keys [driver digest]} {:keys [height] :as proposal}]
  (let [h (inc height)
        [next-driver result] (consensus/apply! @driver {:height h :time (* h 1000) :commit {}
                                                        :txs (join/proposal-frames proposal)})]
    (swap! digest #(join/history-digest chain % proposal))
    (reset! driver next-driver)
    result))

(defn- options [replica powers {:keys [wallet vote]}]
  (join/node-options (:driver replica) powers (:ns wallet) (:private vote) valid-payload?))

(defn- certified [v h]
  (let [st (validator/get-state v)]
    (when-let [cert (get-in st [:certificates h])]
      {:proposal (get-in st [:decisions h]) :certificate cert})))

(defn- gateway [peers pending]
  (let [http (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)]
    (.createContext http "/" (reify HttpHandler
                               (handle [_ req]
                                 (try
                                   (let [path (.getPath (.getRequestURI req))
                                         method (.getRequestMethod req)
                                         height (second (re-matches #"/history/([0-9]{1,9})" path))]
                                     (cond
                                       (and (= "POST" method) (= "/transactions" path))
                                       (let [frame (wire/read-frame (.getRequestBody req) wire/max-envelope-bytes)]
                                         (swap! pending conj (crypto/bytes->base64 frame))
                                         (.sendResponseHeaders req 202 -1))
                                       (and (= "GET" method) height)
                                       (if-let [record (certified (first @peers) (Long/parseLong height))]
                                         (let [body (wire/encode-envelope record)]
                                           (.sendResponseHeaders req 200 (alength body))
                                           (.write (.getResponseBody req) body))
                                         (.sendResponseHeaders req 404 -1))
                                       :else (.sendResponseHeaders req 404 -1)))
                                   (finally (.close req))))))
    (.start http)
    http))

(defn- submit! [base env]
  (let [^HttpURLConnection conn (.openConnection (.toURL (URI. (str base "/transactions"))))]
    (try
      (.setRequestMethod conn "POST")
      (.setDoOutput conn true)
      (with-open [out (.getOutputStream conn)] (.write out (wire/encode-envelope env)))
      (check (= 202 (.getResponseCode conn)) "Gateway refused signed transaction")
      (finally (.disconnect conn)))))

(defn exercise! [dir]
  (let [incumbents (vec (repeatedly 4 operator))
        genesis (mapv (fn [{:keys [wallet vote]}]
                        {:id (:ns wallet) :identity (:genesis wallet) :key (crypto/bytes->base64 (:public vote))}) incumbents)
        powers (zipmap (map :id genesis) (repeat 1))
        port (with-open [s (ServerSocket. 0)] (.getLocalPort s))
        batches (atom {0 []})
        peers (atom []) replicas (atom [])
        pending (atom []) http (gateway peers pending)
        url (str "http://127.0.0.1:" (.getPort (.getAddress http)))
        open! (fn [i]
                (let [r (replica dir i genesis)] (swap! replicas conj r) r))
        start! (fn [r opts server?]
                 (let [v (<?? S (validator/start-validator!
                                 (merge opts
                                        {:store (:wal r) :network-type :kabel
                                         :on-propose (fn [{:keys [height]}]
                                                       (when-let [batch (get @batches height)]
                                                         (let [v (consensus/value @(:driver r) {:height height :txs batch})]
                                                           (assoc v :id (tm/content-id v)))))
                                         :on-finalize (fn [vs] (doseq [v vs] (apply-value! r v)))}
                                        (if server? {:port port} {:connect-to (str "ws://localhost:" port)}))))]
                   (swap! peers conj v) v))
        batch! (fn [h envs] (doseq [env envs] (submit! url env))
                  (swap! batches assoc h (first (reset-vals! pending []))))
        wait-height (fn [h] (wait-for #(every? (fn [r] (>= (:height @(:driver r)) h)) @replicas)
                                      (str "Timed out at ledger cursor " h)))]
    (try
      (doseq [[i id] (map-indexed vector incumbents)]
        (let [r (open! i)] (start! r (options r powers id) (zero? i))))
      (wait-height 1)
      ;; This identity did not exist when the incumbents started.
      (let [{:keys [wallet vote] :as candidate} (operator)
            id (:ns wallet)
            sponsor (:wallet (first incumbents))]
        (batch! 1 [(client/fund-account sponsor chain 1 (:genesis wallet) 6000000)])
        (wait-height 2)
        (check (= 6000000 (:balance (client/account-state @(-> @replicas first :conn) id))) "Funding failed")
        (batch! 2 [(client/register-validator wallet chain 1 vote 0 1)
                   (client/sign-write wallet chain 2 [{:db/id "stake" :urd.stake.intent/op :delegate
                                                      :urd.stake.intent/validator id :urd.stake.intent/amount 3000000}])])
        (wait-height 3)
        (check (= [{:id id :power 3}] (:pending @(-> @replicas first :driver))) "Missing stake-derived activation")
        (batch! 3 [])
        (wait-height 4)
        (let [r (open! "new")
              opts (options r powers candidate)
              history (join/http-history (str url "/history"))]
          (check (nil? (get (get-in opts [:auth :public-keys]) id)) "Candidate preloaded in genesis")
          (let [record (history 0)
                correct (join/history-digest chain nil (:proposal record))]
            (doseq [[alter pin] [[identity (apply str (repeat 64 "0"))]
                                 [#(assoc-in % [:certificate :votes] {}) correct]
                                 [#(assoc-in % [:proposal :height] 100) correct]
                                 [#(update-in % [:proposal :txs] conj "forged") correct]]]
              (let [rejected? (try
                                (join/bootstrap! (:driver r) (:wal r) opts {:cursor 1 :digest pin}
                                                 (fn [_] (alter record)) #(apply-value! r %))
                                false
                                (catch clojure.lang.ExceptionInfo _ true))]
                (check (and rejected? (zero? (:height @(:driver r)))) "Accepted corrupt history or checkpoint"))))
          (join/bootstrap! (:driver r) (:wal r) opts
                           {:cursor 4 :digest @(-> @replicas first :digest)} history #(apply-value! r %))
          (check (= 3 (get (:announced-powers @(:driver r)) id)) "Joining replica failed to reconstruct stake")
          (start! r opts false)
          (batch! 4 [])
          (wait-height 5)
          (doseq [peer @peers]
            (let [st (validator/get-state peer)
                  {:keys [certificate proposal]} (wait-for #(certified peer 4) "Missing five-member certificate")]
              (check (and (= 3 (get (:powers st) id)) (contains? (:votes certificate) id)
                          (tm/valid-certificate? st certificate 4 (:id proposal)))
                     "New validator's vote failed verification"))))
        (println "Verified five validators, a stake-derived handoff and the new validator's signed commit."))
      (finally
        (.stop http 0)
        (doseq [v (reverse @peers)] (<?? S (validator/stop-validator! v)))
        (doseq [{:keys [wal conn]} @replicas] (<!! (store/close-store! wal)) (d/release conn))))))

(defn -main [dir]
  (try (exercise! dir) (shutdown-agents) (System/exit 0)
       (catch Throwable e (.printStackTrace e) (System/exit 1))))
