(ns skuld.stock
  "Experimental ledger application for metered inventory transfers."
  (:require [clojure.core.async :refer [<!!]]
            [clojure.edn :as edn]
            [datahike.api :as d]
            [datahike.experimental.contract :as contract]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [hasch.core :as hasch]
            [urd.crypto :as crypto]))

(def program {:language :skuld/stock-transfer-v2 :meter contract/version :reads []
              :query '[:find ?sku (sum ?quantity) :with ?leg :in $ $delta
                       :where [$delta ?leg ?sku ?site ?quantity]]
              :accept :every-sum-zero})
(defn program-digest [p] (crypto/bytes->hex (byte-array (hasch/edn-hash p))))
(def digest (program-digest program))
(def readable-stock-attrs #{:invariant.stock/account-key :invariant.stock/account-commodity})
(def commodity-match-query
  '[:find ?leg :in $ $delta
    :where [$delta ?leg ?key ?posted]
    (or-join [?key ?posted]
             (and [(= ?posted ?posted)] (not-join [?key] [_ :invariant.stock/account-key ?key]))
             (and [?account :invariant.stock/account-key ?key]
                  [?account :invariant.stock/account-commodity ?actual]
                  [(not= ?actual ?posted)]))])
(def match-program {:language :skuld/posting-guard-v2 :meter contract/version
                    :reads [:invariant.stock/account-key :invariant.stock/account-commodity]
                    :query commodity-match-query :accept :no-violations})

(def match-digest (program-digest match-program))
(def locations #{:source :transit :destination})
(def commodities #{:bolts :nuts})
(def base-fee 1000)
(def initial-funds 1000000)

;; Limits for executing inventory commands against a current beta snapshot.
(def max-current-datoms 65536)
(def max-legs 32)
(def max-fuel 512)
(def max-key-bytes 64)
(def max-journal-bytes 8192)

(defn bounded-text? [value limit]
  (and (string? value) (<= 1 (count value) limit)
       (let [charset java.nio.charset.StandardCharsets/UTF_8]
         (and (.canEncode (.newEncoder charset) ^String value)
              (<= (alength (.getBytes ^String value charset)) limit)))))

(defn- identity-key? [value]
  (and (string? value) (= 64 (count value)) (re-matches #"[0-9a-f]{64}" value)))

(defn- attr [ident type unique?]
  (cond-> {:db/ident ident :db/valueType type :db/cardinality :db.cardinality/one}
    unique? (assoc :db/unique :db.unique/identity)))

(def schema
  [(attr :invariant.stock/account-key :db.type/string true)
   (assoc (attr :invariant.stock/account-commodity :db.type/keyword false) :db/index true)
   (attr :invariant.stock/match-import :db.type/string false)
   (attr :invariant.stock/match-operator :db.type/string false)
   (attr :invariant.stock/postings :db.type/string false)
   (attr :invariant.stock/publication :db.type/string true)
   (attr :invariant.stock/program :db.type/string false)
   (attr :invariant.stock/digest :db.type/string false)
   (attr :invariant.stock/resource :db.type/string true)
   (attr :invariant.stock/import :db.type/string false)
   (attr :invariant.stock/operator :db.type/string false)
   (attr :invariant.stock/slot :db.type/string true)
   (attr :invariant.stock/quantity :db.type/long false)
   (attr :invariant.stock/movements :db.type/string false)])

(defn- bounded-publication? [{:keys [language meter reads query accept] :as code}]
  (and (map? code) (= 5 (count code))
       (= #{:language :meter :reads :query :accept} (set (keys code)))
       (or (= contract/version meter)
           (and (= :skuld/posting-guard-v2 language) (= contract/version-2 meter)))
       (vector? reads) (<= (count reads) 2)
       (every? readable-stock-attrs reads) (= (count reads) (count (set reads)))
       (or (and (= :skuld/posting-guard-v2 language) (= :no-violations accept))
           (and (= :skuld/stock-transfer-v2 language) (= :every-sum-zero accept)))
       (try (contract/check-form! query) true (catch Exception _ false))))

(defn admit-posting-program [code]
  (when-not (and (bounded-publication? code) (= :skuld/posting-guard-v2 (:language code)))
    (throw (ex-info "Unsupported posting program declaration" {:error :contract/unsupported})))
  (contract/admit (:meter code) (:query code) (set (:reads code)) 3 (into {} (map (juxt :db/ident identity)) schema)))

(defn slot [resource sku site] (pr-str [resource sku site]))
(defn publication [author code-id]
  (str author "/" code-id))

(defn fetch [db attribute id]
  (d/q '[:find (pull ?e [*]) . :in $ ?a ?v :where [?e ?a ?v]] db attribute id))

(defn quantity [db resource sku site]
  (get (fetch db :invariant.stock/slot (slot resource sku site)) :invariant.stock/quantity 0))

(defn signature-input [chain sender nonce command]
  (byte-array (hasch/edn-hash [:skuld/stock-v1 chain sender nonce command])))

(defn valid-command? [{:keys [op legs fuel] :as cmd}]
  (case op
    :publish (and (= #{:op :program} (set (keys cmd))) (bounded-publication? (:program cmd)))
    :install (and (= #{:op :publisher :digest :operator} (set (keys cmd)))
                  (identity-key? (:publisher cmd)) (identity-key? (:operator cmd))
                  (let [id (:digest cmd)]
                    (and (string? id) (= 128 (count id)) (re-matches #"[0-9a-f]{128}" id))))
    :post (and (= #{:op :resource :postings :fuel} (set (keys cmd)))
               (identity-key? (:resource cmd)) (nat-int? fuel) (<= fuel max-fuel)
               (vector? (:postings cmd)) (<= 1 (count (:postings cmd)) max-legs)
               (every? (fn [p] (and (vector? p) (= 2 (count p))
                                    (bounded-text? (first p) max-key-bytes)
                                    (commodities (second p)))) (:postings cmd))
               (bounded-text? (pr-str (:postings cmd)) max-journal-bytes))
    :transfer (and (= #{:op :resource :legs :fuel} (set (keys cmd)))
                   (identity-key? (:resource cmd)) (nat-int? fuel) (<= fuel max-fuel)
                   (vector? legs) (<= 2 (count legs) max-legs)
                   (every? (fn [leg]
                             (and (vector? leg) (= 3 (count leg))
                                  (let [[sku site q] leg]
                                    (and (commodities sku) (locations site) (int? q)
                                         (<= -1000000000 q 1000000000) (not (zero? q)))))) legs)
                   (bounded-text? (pr-str legs) max-journal-bytes))
    false))

(defn- transfer [db sender {:keys [resource legs fuel]}]
  (let [binding (fetch db :invariant.stock/resource resource)]
    (if-not (= sender (:invariant.stock/operator binding))
      {:reason :not-resource-operator}
      (let [published (fetch db :invariant.stock/publication (:invariant.stock/import binding))
            code (edn/read-string (:invariant.stock/program published))
            _ (when-not (= digest (:invariant.stock/digest binding) (program-digest code))
                (throw (ex-info "Installed inventory code disagrees with its pinned digest" {})))
            rows (mapv (fn [n [sku site qty]] [n sku site qty]) (range) legs)
            result (contract/execute (:query code) #{} 4 db rows fuel)
            receipt {:contract (:invariant.stock/digest binding)
                     :fuel (:used result) :events (:events result)}]
        (cond
          (not= :ok (:status result)) (assoc receipt :reason (:status result))
          (some (comp (complement zero?) second) (:rows result)) (assoc receipt :reason :not-conserved)
          :else
          (let [deltas (reduce (fn [m [sku site q]] (update m [sku site] (fnil + 0) q)) {} legs)
                balances (for [[[sku site] delta] (sort deltas)]
                           {:invariant.stock/slot (slot resource sku site)
                            :invariant.stock/quantity (+ (quantity db resource sku site) delta)})]
            (if (some (comp neg? :invariant.stock/quantity) balances)
              (assoc receipt :reason :insufficient-stock)
              (assoc receipt :writes (conj (vec balances)
                                           {:db/id "datahike.tx" :invariant.stock/movements (pr-str legs)})))))))))

(defn- post [db sender {:keys [resource postings fuel]}]
  (let [binding (fetch db :invariant.stock/resource resource)]
    (if-not (= sender (:invariant.stock/match-operator binding))
      {:reason :not-resource-operator}
      (let [published (fetch db :invariant.stock/publication (:invariant.stock/match-import binding))
            code (edn/read-string (:invariant.stock/program published))
            id (program-digest code)
            _ (when-not (and (= id (:invariant.stock/digest published))
                             (.endsWith ^String (:invariant.stock/match-import binding) (str "/" id)))
                (throw (ex-info "Installed posting guard disagrees with its pinned digest" {})))
            rows (mapv (fn [i [account commodity]] [i account commodity]) (range) postings)
            result (contract/execute (:meter code) (:query code) (set (:reads code)) 3 db rows fuel)
            receipt {:contract id :fuel (:used result) :events (:events result)}]
        (cond
          (not= :ok (:status result)) (assoc receipt :reason (:status result))
          (seq (:rows result)) (assoc receipt :reason :invariant-violated)
          :else (assoc receipt :writes [{:db/id "datahike.tx" :invariant.stock/postings (pr-str postings)}]))))))

(defn- execute [db sender {:keys [op publisher operator] :as cmd}]
  (case op
    :publish (let [code (:program cmd)
                   refusal (when-not (= program code)
                             (try (admit-posting-program code) nil
                                  (catch Exception e
                                    (cond-> {:reason :invalid-program}
                                      (:form (ex-data e)) (assoc :clause (:form (ex-data e)))))))]
               (or refusal
                   (let [id (program-digest code)
                         name (publication sender id)]
                     (if (fetch db :invariant.stock/publication name)
                       {:reason :already-published}
                       {:contract id :writes [{:invariant.stock/publication name
                                               :invariant.stock/program (pr-str code)
                                               :invariant.stock/digest id}]}))))
    :install (let [resource (fetch db :invariant.stock/resource sender)
                   id (:digest cmd)
                   name (publication publisher id)
                   published (fetch db :invariant.stock/publication name)
                   match? (not= id digest)
                   import-attr (if match? :invariant.stock/match-import :invariant.stock/import)
                   operator-attr (if match? :invariant.stock/match-operator :invariant.stock/operator)]
               (cond
                 (nil? resource) {:reason :not-resource-owner}
                 (import-attr resource) {:reason :already-installed}
                 (not= id (:invariant.stock/digest published)) {:reason :unknown-program}
                 (nil? (account/account db operator)) {:reason :unknown-operator}
                 :else {:contract id :writes [(cond-> {:db/id (:db/id resource)
                                                       import-attr name operator-attr operator}
                                                (not match?) (assoc :invariant.stock/digest id))]}))
    :post (post db sender cmd)
    :transfer (transfer db sender cmd)))

(defn admit [db policy {:keys [chain sender public-key signature nonce application]}]
  (let [unauth (fn [reason] {:ok? false :reason reason :fee 0 :apply []})]
    (cond
      (not= chain (:chain policy)) (unauth :wrong-chain)
      (> (count db) max-current-datoms) (unauth :inventory-capacity)
      (not (valid-command? application)) (unauth :malformed-command)
      :else
      (let [{:keys [eid balance genesis] prior :nonce} (account/account db sender)]
        (cond
          (not (authz/authorised? genesis public-key sender)) (unauth :unknown-key)
          (not (try (true? (<!! (sign/verify public-key (signature-input chain sender nonce application)
                                             (crypto/base64->bytes signature))))
                    (catch Exception _ false))) (unauth :bad-signature)
          (not= nonce (inc prior)) (unauth :bad-nonce)
          (< balance (+ base-fee (:fuel application 0))) (unauth :insufficient-reserve)
          :else
          (let [{:keys [reason writes] :as result} (execute db sender application)
                fee (+ base-fee (:fuel result 0))
                settlement (account/charge-tx-data db {:from-eid eid :from-balance balance :from-nonce prior :fee fee})]
            (assoc (dissoc result :writes) :ok? (nil? reason) :fee fee :apply (into settlement writes))))))))
