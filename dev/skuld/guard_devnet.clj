(ns skuld.guard-devnet
  "Local four-validator integration exercise. Client and validators use
  separate JVMs. A private directory carries the genesis, request and receipt."
  (:require [clojure.string :as str]
            [clojure.core.async :refer [<!!]]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [datahike.api :as d]
            [skuld.block :as block]
            [skuld.wire :as wire]
            [skuld.guard :as guard]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.client :as client]
            [superv.async :refer [S <??]]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.attest :as attest]
            [skuld.validator-keys :as keys]
            [urd.consensus.validator :as validator]
            [urd.crypto :as crypto]
            [urd.wire :as cbor])
  (:import [java.nio.file Files StandardCopyOption]
           [java.net ServerSocket]))

(defn ensure! [condition message]
  (when-not condition (throw (ex-info message {}))))

(defn await! [f]
  (let [end (+ (System/nanoTime) 90000000000)]
    (loop []
      (or (f) (do (ensure! (< (System/nanoTime) end) "Devnet timed out")
                  (Thread/sleep 50)
                  (recur))))))

(defn publish-text! [dir name text]
  (let [temp (io/file dir (str name ".tmp"))]
    (spit temp text :encoding "UTF-8")
    (Files/move (.toPath temp) (.toPath (io/file dir name))
                (into-array StandardCopyOption [StandardCopyOption/ATOMIC_MOVE]))))

(defn publish! [dir name value]
  (publish-text! dir name (pr-str value)))

(defn read-request [file limit]
  (with-open [in (io/input-stream file)]
    (str (.decode (.newDecoder java.nio.charset.StandardCharsets/UTF_8)
                  (java.nio.ByteBuffer/wrap (wire/read-frame in limit))))))

(defn encode-batch [envelopes]
  (crypto/bytes->base64 (cbor/signing-bytes (mapv wire/encode-envelope envelopes))))

(def empty-batch (encode-batch []))

(defn parse-batch [text limit max-envelopes]
  (when-not (wire/bounded-text? text limit)
    (throw (ex-info "Invalid batch size or encoding" {:reason :wire-limit})))
  (let [frames (wire/decode-frame (crypto/base64->bytes text) limit)]
    (when-not (and (vector? frames) (<= (count frames) (min block/max-envelopes max-envelopes)))
      (throw (ex-info "Invalid batch" {})))
    (mapv (fn [frame]
            (when-not (bytes? frame) (throw (ex-info "Expected CBOR envelope" {})))
            (let [[env reason] (wire/decode-envelope frame)]
              (when reason (throw (ex-info "Invalid envelope" {:reason reason})))
              env))
          frames)))

(defn receive! [dir name]
  (let [file (io/file dir name)]
    (await! #(when (.isFile file) (edn/read-string (slurp file))))))

(defn open-ledger [genesis]
  (let [cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write
             :keep-history? false}
        sender (authz/namespace-for genesis)]
    (d/create-database cfg)
    (let [c (d/connect cfg)]
      (doseq [schema [account/schema block/schema guard/schema
                      [{:db/ident (keyword sender "level")
                        :db/valueType :db.type/long :db/cardinality :db.cardinality/one
                        :db/unique :db.unique/identity}]]]
        (d/transact c schema))
      (d/transact c [{account/key-attr sender :urd.account/genesis (pr-str genesis)
                      :urd.account/balance 10000000 :urd.account/nonce 0}])
      c)))

(defn- demo-registration [attr]
  {:guards attr :reads []
   :query '[:find ?e :in $before $after $delta :where [$delta ?e _ ?v ?op]
            (or-join [?v ?op] (and [(= ?op :added)] [(< ?v 0)]) [(= ?op :retracted)])]})

(defn envelopes [id chain]
  (let [sender (:ns id)
        level (keyword sender "level")
        registration (demo-registration level)
        transport #(update % :public-key crypto/bytes->base64)
        write-tx (fn [nonce ops] (transport (client/sign-write id chain nonce ops 16)))
        valid (write-tx 2 [{:db/id "new" level 7}])]
    [(transport (client/sign-guard id chain 1 registration))
     valid (write-tx 3 [{:db/id "new" level -4}])
     (write-tx 4 [[:db/retract [level 7] level 7]]) valid]))

(defn demo-batch?
  "The socket adapter admits signed registrations and single long-valued level writes."
  [genesis chain body]
  (try
    (let [txs (parse-batch body 16384 16)
          sender (authz/namespace-for genesis)
          attr (keyword sender "level")
          common #{:sender :chain :nonce :signature :public-key}]
      (and (vector? txs) (<= (count txs) 16)
           (every?
            (fn [{:keys [registration tx-data] :as env}]
              (and (= sender (:sender env)) (= chain (:chain env))
                   (pos-int? (:nonce env)) (string? (:signature env))
                   (= 32 (count (crypto/base64->bytes (:public-key env))))
                   (if registration
                     (and (= (conj common :registration) (set (keys env)))
                          (= registration (demo-registration attr)))
                     (and (= (conj common :tx-data :fuel) (set (keys env))) (= 16 (:fuel env))
                          (vector? tx-data) (= 1 (count tx-data))
                          (or (= [[:db/retract [attr 7] attr 7]] tx-data)
                              (let [op (first tx-data)]
                                (and (map? op) (= #{:db/id attr} (set (keys op)))
                                     (= "new" (:db/id op)) (int? (get op attr)))))))))
            txs)))
    (catch Exception _ false)))

(defn apply-value! [c chain {:keys [height batch]}]
  (let [txs (mapv #(update % :public-key crypto/base64->bytes) (parse-batch batch 16384 16))
        result (block/apply-block c {:chain chain} {:height (inc height) :time (* 1000 (inc height))
                                                    :commit {} :txs txs})]
    (mapv #(select-keys % [:ok? :reason :fee :fuel :guards :guard-digest]) (:results result))))

(defn state [c genesis]
  (let [sender (authz/namespace-for genesis)]
    {:account (select-keys (account/account @c sender) [:balance :nonce])
     :values (d/q [:find '?v :where ['?e (keyword sender "level") '?v]] @c)}))

(defn replay-history! [apply-value! db chain committee history submitted]
  (ensure! (and (= 4 (count committee)) (vector? history) (seq history))
           "Missing committee or certified history")
  (ensure! (= (vec (range 1 (inc (count submitted))))
              (into [] (comp (map #(get-in % [:proposal :request])) (remove zero?)) history))
           "Missing, repeated or out-of-order request")
  (reduce-kv
   (fn [_ height {:keys [proposal votes round]}]
     (let [id (:id proposal)
           certificate (attest/certificate
                        {:chain chain :payload (tm/vote-payload height round id)
                         :votes (update-vals votes crypto/base64->bytes)})]
       (ensure! (and (= height (:height proposal)) (nat-int? round)
                     (tm/valid-content-id? proposal)
                     (= (get submitted (:request proposal) empty-batch) (:batch proposal))
                     (:valid? (<!! (attest/verify-certificate certificate committee))))
                "Invalid history, submitted batch or commit certificate")
       (apply-value! db chain proposal)))
   nil history))

(defn client! [dir]
  (let [id (client/signer (client/new-identity))
        genesis (:genesis id)
        chain (random-uuid)
        [registration & writes] (envelopes id chain)
        batches [(encode-batch [registration]) (encode-batch writes)]]
    (publish! dir "genesis" {:genesis genesis :chain chain})
    (let [committee (update-vals (receive! dir "committee") crypto/base64->bytes)]
      (loop [n 1 submitted {} fees 0]
        (let [batch (nth batches (dec n))
              submitted (assoc submitted n batch)
              _ (publish-text! dir (str "request-" n) batch)
              {:keys [history results ledger]} (receive! dir (str "receipt-" n))
              db (open-ledger genesis)
              fees (+ fees (reduce + (map :fee results)))]
          (try
            (ensure! (= n (get-in (peek history) [:proposal :request])) "Wrong final request")
            (ensure! (= results (replay-history! apply-value! db chain committee history submitted))
                     "Receipt differs from independent execution")
            (ensure! (= ledger (state db genesis)) "Ledger read differs from independent execution")
            (if (= n 1)
              (ensure! (= [true] (mapv :ok? results)) "Deployment failed")
              (do
                (ensure! (= [true false false false] (mapv :ok? results)) "Unexpected transaction outcomes")
                (ensure! (= [nil :invariant-violated :invariant-violated :bad-nonce] (mapv :reason results)) "Unexpected refusal")
                (ensure! (= [7 6 7 nil] (mapv :fuel results)) "Unexpected guard fuel")
                (ensure! (= {:account {:nonce 4 :balance (- 10000000 fees)} :values #{[7]}} ledger)
                         "Unexpected balance, nonce or stored value")))
            (println (pr-str {:verified-height (dec (count history)) :receipts results :state ledger}))
            (finally (d/release db)))
          (if (< n (count batches))
            (recur (inc n) submitted fees)
            (publish! dir "stop" true)))))))

(defn run-validators! [dir {:keys [open-ledger demo-batch? apply-value! state batch-limit]}]
  (let [{:keys [genesis chain]} (receive! dir "genesis")
        ids (vec (repeatedly 4 random-uuid))
        pairs (zipmap ids (repeatedly 4 keys/generate-keypair))
        pubs (update-vals pairs :public)
        pending (atom nil)
        public-url (System/getenv "SKULD_DEVNET_WSS_URL")
        fixed-port (System/getenv "SKULD_DEVNET_PORT")
        _ (when public-url
            (ensure! (and (str/starts-with? public-url "wss://") fixed-port)
                     "WSS mode requires a wss:// URL and SKULD_DEVNET_PORT"))
        port (if fixed-port (parse-long fixed-port)
                 (with-open [s (ServerSocket. 0)] (.getLocalPort s)))
        _ (ensure! (and port (<= 1 port 65535)) "Invalid SKULD_DEVNET_PORT")
        connect-url (or public-url (str "ws://localhost:" port))
        dbs (zipmap ids (repeatedly 4 #(open-ledger genesis)))
        outcomes (atom {})
        nodes (atom {})]
    (try
      (doseq [peer ids]
        (let [first? (= peer (first ids))
              {:keys [vote envelope]} (keys/credentials chain peer (:private (pairs peer)) (constantly pubs))
              config (merge (attest/attestations vote)
                            (if first? {:port port :bind-address "127.0.0.1"} {:connect-to connect-url})
                            {:peer-id peer :auth envelope :network-type :kabel :node (tm/make)
                             :validators ids :validator-set (zipmap ids (repeat nil))
                             :valid-fn (fn [v] (and (= #{:height :request :batch :id} (set (keys v)))
                                                    (demo-batch? genesis chain (:batch v))
                                                    (tm/valid-content-id? v)))
                             :valid-at-height? (fn [h v]
                                                 (and (= h (:height v))
                                                      (if (= empty-batch (:batch v))
                                                        (= 0 (:request v))
                                                        (= (:request v) (inc (get-in @outcomes [peer :proposal :request] 0))))))
                             :on-propose (fn [{:keys [height]}]
                                           (let [request @pending
                                                 ready? (and first? request
                                                             (> (:request request) (get-in @outcomes [peer :proposal :request] 0)))
                                                 v (assoc (if ready? request {:request 0 :batch empty-batch}) :height height)]
                                             (assoc v :id (tm/content-id v))))
                             :on-finalize (fn [vertices]
                                            (doseq [v vertices]
                                              (let [results (apply-value! (dbs peer) chain v)]
                                                (when (seq results)
                                                  (swap! outcomes assoc peer {:proposal v :results results
                                                                              :ledger (state (dbs peer) genesis)})))))})]
          (swap! nodes assoc peer (<?? S (validator/start-validator! config)))
          (Thread/sleep 350)))
      (publish! dir "committee" (update-vals pubs (comp crypto/bytes->base64 :vote keys/public-keys)))
      (loop [n 1]
        (let [file (io/file dir (str "request-" n))
              action (await! #(cond (.isFile (io/file dir "stop")) :stop (.isFile file) :submit))]
          (when (= :submit action)
            (let [batch (read-request file batch-limit)]
              (ensure! (and (not= empty-batch batch) (demo-batch? genesis chain batch)) "Invalid devnet request")
              (reset! pending {:request n :batch batch}))
            (await! #(every? (fn [peer] (= n (get-in @outcomes [peer :proposal :request]))) ids))
            (ensure! (apply = (vals @outcomes)) "Validator receipts or states disagree")
            (let [{:keys [proposal] :as outcome} (get @outcomes (first ids))
                  h (:height proposal)
                  st (await! #(let [st (validator/get-state (get @nodes (first ids)))]
                                (when (get-in st [:certificates h]) st)))
                  history (mapv (fn [height]
                                  (let [value (get-in st [:decisions height])
                                        cert (get-in st [:certificates height])]
                                    (ensure! (and value cert (= (:id value) (:value-id cert)))
                                             "Missing certified history")
                                    {:proposal value :round (:round cert)
                                     :votes (update-vals (:votes cert) crypto/bytes->base64)}))
                                (range (inc h)))]
              (publish! dir (str "receipt-" n) (assoc (dissoc outcome :proposal) :history history)))
            (recur (inc n)))))
      (finally
        (doseq [id (reverse ids) :let [n (@nodes id)] :when n] (<?? S (validator/stop-validator! n)))
        (doseq [c (vals dbs)] (d/release c))))))

(defn validators! [dir]
  (run-validators! dir {:open-ledger open-ledger :demo-batch? demo-batch? :batch-limit 16384
                        :apply-value! apply-value! :state state}))

(defn -main [mode dir]
  (case mode "client" (client! dir) "validators" (validators! dir))
  (shutdown-agents)
  (System/exit 0))
