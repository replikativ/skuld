(ns skuld.block-cost
  (:require [clojure.core.async :refer [<!!]]
            [clojure.java.io :as io]
            [datahike.api :as d]
            [kontor.posting.build :as posting]
            [kontor.schema :as ks]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.deploy :as deploy]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.validator :as wallet]
            [skuld.wire :as wire]
            [urd.crypto :as crypto])
  (:import [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]))

(def chain :block-cost)
(def width 32)
(def per-kind 8)

(defn- invoice [i narration]
  (let [date (java.util.Date. 1000)]
    (posting/post-transaction-tx-data
     {:transaction {:kontor.transaction/external-id (str "invoice-" i)
                    :kontor.transaction/journal [:kontor.journal/code "SALES"]
                    :kontor.transaction/effective-date date :kontor.transaction/narration narration}
      :postings (mapv (fn [path amount]
                        {:kontor.posting/account [:kontor.account/path path]
                         :kontor.posting/amount amount
                         :kontor.posting/commodity [:kontor.commodity/symbol "EUR"]})
                      ["active" "income"] [100.00M -100.00M])}
     {:posted-at date})))

(defn- seed! [conn {:keys [genesis ns]} id children]
  (let [attrs (into #{:kontor.journal/code :kontor.account/path :kontor.account/active
                      :kontor.commodity/symbol} (mapcat keys (invoice 0 "Invoice")))]
    (doseq [s [account/schema block/schema deploy/schema (filterv #(attrs (:db/ident %)) ks/all)
               [{:db/ident id :db/valueType :db.type/string :db/unique :db.unique/identity
                 :db/cardinality :db.cardinality/one}
                {:db/ident children :db/valueType :db.type/ref :db/isComponent true
                 :db/cardinality :db.cardinality/many}]]]
      (d/transact conn s))
    (d/transact conn [{account/key-attr ns :urd.account/genesis (pr-str genesis)
                       :urd.account/balance 100000000000 :urd.account/nonce 0}
                      {:kontor.journal/code "SALES"} {:kontor.commodity/symbol "EUR"}
                      {:kontor.account/path "active" :kontor.account/active true}
                      {:kontor.account/path "income"}
                      {:invariant/rule :kontor.posting/account
                       :invariant/query (slurp (io/resource "invariants/account_active.edn"))}])
    (d/transact conn (mapv (fn [i] {id (str "root-" i)
                                    children (mapv #(hash-map id (str i "-" %)) (range width))})
                           (range per-kind)))))

(defn- read-state [conn sender id]
  {:account (select-keys (account/account @conn sender) [:nonce :balance])
   :postings (count (d/datoms @conn :aevt :kontor.posting/amount))
   :tree-facts (count (d/datoms @conn :aevt id))})

(defn- measure [identity id children blocks]
  (let [dir (Files/createTempDirectory "skuld-block-cost" (make-array FileAttribute 0))
        cfg {:store {:backend :file :id (random-uuid) :path (str (.resolve dir "store"))}
             :schema-flexibility :write :keep-history? false}]
    (try
      (d/create-database cfg)
      (let [conn (d/connect cfg)]
        (try (seed! conn identity id children) (finally (d/release conn))))
      (let [conn (d/connect cfg)
            measurements
            (try
              (mapv (fn [height frames]
                      (let [start (System/nanoTime)
                            result (block/apply-block conn {:chain chain}
                                                      {:height height :time height :commit {} :txs frames})
                            rs (:results result)
                            ms (/ (- (System/nanoTime) start) 1e6)]
                        (when-not (every? :ok? rs)
                          (throw (ex-info "Workload refused" {:reasons (mapv :reason rs)})))
                        {:height height :envelopes (count rs) :bytes (reduce + (map alength frames))
                         :priced-datoms (reduce + (map :datoms rs))
                         :usage (:block-usage result) :fees (mapv :fee rs) :elapsed-ms ms}))
                    (range 1 (inc (count blocks))) blocks)
              (finally (d/release conn)))
            reopened (d/connect cfg)]
        (try {:blocks measurements :state (read-state reopened (:ns identity) id)}
             (finally (d/release reopened))))
      (finally (d/delete-database cfg) (Files/deleteIfExists dir)))))

(defn -main [& _]
  (let [{:keys [ns private public] :as identity} (wallet/new-identity)
        id (keyword ns "key") children (keyword ns "children")
        frame (fn [nonce ops]
                (wire/encode-envelope
                 {:chain chain :sender ns :public-key public :nonce nonce :tx-data ops
                  :signature (crypto/bytes->base64 (<!! (sign/sign private (authz/tx-digest chain ns nonce ops))))}))
        padding (let [bytes (byte-array wire/max-envelope-bytes)]
                  (.nextBytes (java.util.Random. 4387) bytes)
                  (.encodeToString (java.util.Base64/getEncoder) bytes))
        padded (fn [nonce target]
                 (loop [n (- target 2048)]
                   (let [f (frame nonce (invoice nonce (subs padding 0 n)))
                         delta (- target (alength f))]
                     (if (zero? delta) f (recur (+ n delta))))))
        blocks [(mapv #(frame (inc %) (invoice % "Invoice")) (range per-kind))
                (mapv #(frame (+ per-kind 1 %) [[:db/retractEntity [id (str "root-" %)]]]) (range per-kind))
                [(padded 17 262144)] [(padded 18 wire/max-envelope-bytes)]
                (mapv #(padded % wire/max-envelope-bytes) (range 19 23))]
        summary #(update % :blocks (fn [bs] (mapv (fn [b] (dissoc b :elapsed-ms)) bs)))]
    (dotimes [trial 3]
      (let [live (measure identity id children blocks)
            replay (measure identity id children blocks)]
        (when-not (and (= (summary live) (summary replay))
                       (= [22 28 0]
                          [(get-in replay [:state :account :nonce]) (get-in replay [:state :postings])
                           (get-in replay [:state :tree-facts])]))
          (throw (ex-info "Replay or persisted state differed" {:live live :replay replay})))
        (prn {:trial trial :live live :replay replay})))
    (shutdown-agents)))
