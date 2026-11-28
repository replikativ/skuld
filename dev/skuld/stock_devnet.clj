(ns skuld.stock-devnet
  (:require [clojure.core.async :refer [<!!]]
            [clojure.edn :as edn]
            [datahike.api :as d]
            [datahike.experimental.contract :as contract]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.guard-devnet :as net]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.stock :as stock]
            [skuld.validator :as wallet]
            [urd.crypto :as crypto])
  (:import [org.replikativ.persistent_sorted_set PersistentSortedSet]))

(def restricted-account-program
  (assoc stock/match-program :meter contract/version-2 :query
         '[:find ?leg :in $ $delta
           :where [$delta ?leg ?key ?commodity]
           [?account :invariant.stock/account-commodity ?commodity]
           [?account :invariant.stock/account-key ?restricted]
           [(= ?key ?restricted)]
           (or-join [?leg ?neighbor] [(inc ?leg) ?neighbor] [(dec ?leg) ?neighbor])
           [(> ?neighbor ?leg)]]))

(defn- ledger-config [dir fanout]
  {:store (if fanout
            {:backend :file :id (random-uuid) :path (str dir "/ledger-" fanout)}
            {:backend :memory :id (random-uuid)})
   :index-config {:branching-factor (or fanout 512) :diff-buf-size 0}
   :schema-flexibility :write :keep-history? false})

(defn- create-ledger [genesis cfg]
  (let [owner (authz/namespace-for (:owner genesis))]
    (d/create-database cfg)
    (let [db (d/connect cfg)]
      (doseq [s [account/schema block/schema stock/schema]] (d/transact db s))
      (d/transact db (mapv (fn [g] {account/key-attr (authz/namespace-for g)
                                    :urd.account/genesis (pr-str g) :urd.account/nonce 0
                                    :urd.account/balance stock/initial-funds})
                           (map genesis [:publisher :owner :operator])))
      (d/transact db [{:invariant.stock/account-key "fasteners" :invariant.stock/account-commodity :bolts}
                      {:invariant.stock/account-key "general"}
                      {:invariant.stock/resource owner}
                      {:invariant.stock/resource (authz/namespace-for (:operator genesis))}
                      {:invariant.stock/slot (stock/slot owner :bolts :source) :invariant.stock/quantity 100}
                      {:invariant.stock/slot (stock/slot owner :nuts :source) :invariant.stock/quantity 100}])
      (d/transact db (mapv (fn [i] {:invariant.stock/account-key (str "restricted-" i)
                                    :invariant.stock/account-commodity :nuts}) (range 40)))
      db)))

(defn open-ledger [genesis]
  (create-ledger genesis (ledger-config nil nil)))

(defn valid-batch? [genesis chain body]
  (and (stock/bounded-text? body 32768)
       (try
         (let [batch (edn/read-string body)
               senders (set (map authz/namespace-for (vals genesis)))]
           (and (vector? batch) (<= (count batch) 8)
                (every? (fn [env]
                          (and (= #{:chain :sender :public-key :signature :nonce :application} (set (keys env)))
                               (= chain (:chain env)) (senders (:sender env)) (pos-int? (:nonce env))
                               (= 32 (count (crypto/base64->bytes (:public-key env))))
                               (string? (:signature env)) (stock/valid-command? (:application env)))) batch)))
         (catch Exception _ false))))

(defn apply-value! [db chain {:keys [batch height]}]
  (let [txs (mapv #(update % :public-key crypto/base64->bytes) (edn/read-string batch))
        block {:height (inc height) :time (* 1000 (inc height)) :commit {} :txs txs}]
    (mapv #(select-keys % [:ok? :contract :reason :clause :fuel :events :fee])
          (:results (block/apply-block db {:chain chain :admit-application stock/admit} block)))))

(defn snapshot [db genesis]
  (let [owner (authz/namespace-for (:owner genesis))]
    {:stock (into {} (for [sku stock/commodities site stock/locations]
                       [[sku site] (stock/quantity @db owner sku site)]))
     :accounts (update-vals genesis #(select-keys (account/account @db (authz/namespace-for %)) [:balance :nonce]))
     :postings (mapv second (sort (d/q '[:find ?tx ?p :where [?tx :invariant.stock/postings ?p]] @db)))
     :journal (mapv second (sort (d/q '[:find ?tx ?moves :where [?tx :invariant.stock/movements ?moves]] @db)))}))

(defn envelope [key chain nonce command]
  (let [sender (:ns key)]
    {:chain chain :sender sender :nonce nonce :application command
     :public-key (crypto/bytes->base64 (:public key))
     :signature (crypto/bytes->base64 (<!! (sign/sign (:private key) (stock/signature-input chain sender nonce command))))}))

(defn trial [keys chain]
  (let [{:keys [owner publisher operator]} keys
        install {:op :install :publisher (:ns publisher) :operator (:ns operator) :digest stock/digest}
        transfer (fn [n legs fuel] (envelope operator chain n {:op :transfer :resource (:ns owner)
                                                               :legs legs :fuel fuel}))
        post (fn [n postings fuel]
               (envelope operator chain n {:op :post :resource (:ns owner) :postings postings :fuel fuel}))
        dispatch [[:bolts :source -10] [:bolts :transit 10]]
        receive [[:bolts :transit -10] [:bolts :destination 10]]]
    [[(envelope publisher chain 1 {:op :publish :program stock/program})]
     [(envelope publisher chain 2 install) (envelope owner chain 1 install)]
     [(transfer 1 dispatch 6)]
     [(transfer 2 [[:bolts :source -5] [:nuts :destination 5]] 6)]
     [(transfer 3 receive 5)]
     [(transfer 4 receive 6)]
     [(envelope publisher chain 3 {:op :publish :program stock/match-program})]
     [(envelope owner chain 2 (assoc install :digest stock/match-digest))]
     [(post 5 [["fasteners" :bolts] ["general" :nuts]] 26)]
     [(post 6 [["fasteners" :nuts]] 13)]
     [(post 7 [["fasteners" :bolts]] 5)]
     [(post 8 [["missing" :bolts]] 7)]
     [(envelope publisher chain 4 {:op :publish :program restricted-account-program})]
     [(envelope operator chain 9 (assoc install :digest (stock/program-digest restricted-account-program)))]
     [(envelope operator chain 10 {:op :post :resource (:ns operator) :postings [["restricted-39" :nuts]] :fuel 212})]
     [(envelope operator chain 11 {:op :post :resource (:ns operator) :postings [["restricted-39" :nuts]] :fuel 100})]
     [(envelope publisher chain 5 {:op :publish :program
                                   (update stock/match-program :query conj '[(odd? ?leg)])})]]))

(defn check-outcomes! [n results]
  (let [outcomes (mapv (juxt :reason :fuel :fee) results)
        expected (nth [[[nil nil 1000]] [[:not-resource-owner nil 1000] [nil nil 1000]]
                       [[nil 6 1006]] [[:not-conserved 6 1006]] [[:out-of-fuel 5 1005]]
                       [[nil 6 1006]] [[nil nil 1000]] [[nil nil 1000]] [[nil 26 1026]]
                       [[:invariant-violated 13 1013]] [[:out-of-fuel 5 1005]]
                       [[:invariant-violated 7 1007]] [[nil nil 1000]] [[nil nil 1000]]
                       [[:invariant-violated 212 1212]] [[:out-of-fuel 100 1100]] [[:invalid-program nil 1000]]] (dec n))]
    (net/ensure! (= expected outcomes) (str "Unexpected stock receipts " outcomes))
    (when (<= 3 n 6)
      (let [{:keys [contract events]} (first results)]
        (net/ensure! (= stock/digest contract) "Activated contract changed")
        (net/ensure! (= [2 2 (if (= n 5) 1 2)] ((juxt :input :project :aggregate) events))
                     "Execution stage counters disagree")))))

(defn check-indexed! [n results]
  (let [{:keys [contract events fuel]} (first results)]
    (when (<= 7 n 12)
      (net/ensure! (= stock/match-digest contract) "Indexed binding changed"))
    (when (<= 13 n 16)
      (net/ensure! (= (stock/program-digest restricted-account-program) contract) "Published guard changed"))
    (when (= n 15)
      (net/ensure! (= [42 1 2 2 2] ((juxt :predicate :project :branch :function :union) events)) "Join cardinality changed"))
    (when (= n 17)
      (net/ensure! (= '[(odd? ?leg)] (:clause (first results))) "Missing rejected clause"))
    (when (or (<= 9 n 12) (<= 15 n 16))
      (net/ensure! (= fuel (reduce + (vals events))) "Incomplete metering receipt"))))

(defn replay! [dir warm? fanout]
  (let [{:keys [genesis chain]} (net/receive! dir "genesis")
        committee (update-vals (net/receive! dir "committee") crypto/base64->bytes)
        cfg (ledger-config dir fanout)
        seeded (create-ledger genesis cfg)
        db (if fanout (do (d/release seeded) (d/connect cfg)) seeded)]
    (try
      (when fanout
        (doseq [idx [:eavt :avet]]
          (let [root (get @db idx)]
            (net/ensure! (= fanout (.branchingFactor (.-_settings ^PersistentSortedSet root)))
                         (str "Unexpected branching factor for " idx)))))
      (when warm?
        (dotimes [_ 8]
          (d/q (:query stock/program) @db [[0 :bolts :source -10] [1 :bolts :transit 10]])
          (first (d/datoms @db :avet :invariant.stock/account-key "fasteners"))
          (stock/fetch @db :invariant.stock/account-key "fasteners")
          (snapshot db genesis)))
      (let [submitted (into {} (for [n (range 1 18)] [n (net/receive! dir (str "request-" n))]))
            {:keys [history]} (net/receive! dir "receipt-17")
            evaluate (fn [c chain proposal]
                       (let [out (apply-value! c chain proposal) n (:request proposal)]
                         (when (pos? n)
                           (let [receipt (net/receive! dir (str "receipt-" n))]
                             (net/ensure! (= (:id proposal) (get-in receipt [:history (dec (count (:history receipt))) :proposal :id]))
                                          "Receipt is from a different block")
                             (net/ensure! (= [out (snapshot c genesis)] [(:results receipt) (:ledger receipt)])
                                          "Independent ledger or receipts disagree")
                             (let [positions (mapv #(get-in receipt [:ledger :stock [:bolts %]])
                                                   [:source :transit :destination])]
                               (net/ensure! (= (cond (< n 3) [100 0 0] (< n 6) [90 10 0]
                                                     :else [90 0 10]) positions)
                                            "A refusal changed committed stock"))
                             (check-outcomes! n out)
                             (check-indexed! n out)))
                         out))]
        (net/replay-history! evaluate db chain committee history submitted)
        (let [{:keys [stock journal accounts postings]} (snapshot db genesis)]
          (net/ensure! (= stock {[:bolts :source] 90 [:bolts :transit] 0 [:bolts :destination] 10
                                 [:nuts :source] 100 [:nuts :transit] 0 [:nuts :destination] 0}) "Stock mismatch")
          (net/ensure! (= [(pr-str [["fasteners" :bolts] ["general" :nuts]])] postings) "Rejected postings reached ledger")
          (net/ensure! (= 2 (count journal)) "Refused movements reached the journal")
          (net/ensure! (= {:publisher {:balance 995000 :nonce 5} :owner {:balance 998000 :nonce 2}
                           :operator {:balance 988614 :nonce 11}} accounts) "Fee settlement mismatch")
          (println (if fanout (str "Reopened file store, branching factor " fanout)
                       (if warm? "Warm memory" "Cold memory"))
                   "independent replay verified" accounts stock)))
      (finally (d/release db)))))

(defn client! [dir]
  (let [keys (zipmap [:owner :operator :publisher] (repeatedly 3 wallet/new-identity))
        chain (random-uuid)]
    (net/publish! dir "genesis" {:chain chain :genesis (update-vals keys :genesis)})
    (net/receive! dir "committee")
    (doseq [[idx batch] (map-indexed vector (trial keys chain))]
      (let [n (inc idx)]
        (net/publish! dir (str "request-" n) (pr-str batch))
        (let [{:keys [results]} (net/receive! dir (str "receipt-" n))]
          (check-outcomes! n results)
          (println "Request" n results))))
    (net/publish! dir "stop" true)
    (replay! dir true nil)))

(defn -main [role dir & [fanout]]
  (case role
    "client" (client! dir)
    "replay" (replay! dir false (some-> fanout parse-long))
    "validators" (net/run-validators! dir {:open-ledger open-ledger :demo-batch? valid-batch?
                                          :apply-value! apply-value! :state snapshot}))
  (shutdown-agents)
  (System/exit 0))
