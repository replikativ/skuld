(ns skuld.stock
  "Experimental ledger application for metered inventory transfers."
  (:require [clojure.core.async :refer [<!!]]
            [clojure.edn :as edn]
            [datahike.api :as d]
            [datahike.query :as query]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [hasch.core :as hasch]
            [urd.crypto :as crypto]))

(def program {:language :skuld/delta-sum-v1 :meter :datahike/delta-fuel-v1
              :query query/delta-sum-query :accept :every-sum-zero})
(defn program-digest [p] (crypto/bytes->hex (byte-array (hasch/edn-hash p))))
(def digest (program-digest program))
(def locations #{:source :transit :destination})
(def commodities #{:bolts :nuts})
(def base-fee 1000)
(def initial-funds 1000000)

(defn- attr [ident type unique?]
  (cond-> {:db/ident ident :db/valueType type :db/cardinality :db.cardinality/one}
    unique? (assoc :db/unique :db.unique/identity)))

(def schema
  [(attr :invariant.stock/publication :db.type/string true)
   (attr :invariant.stock/program :db.type/string false)
   (attr :invariant.stock/digest :db.type/string false)
   (attr :invariant.stock/resource :db.type/string true)
   (attr :invariant.stock/import :db.type/string false)
   (attr :invariant.stock/operator :db.type/string false)
   (attr :invariant.stock/slot :db.type/string true)
   (attr :invariant.stock/quantity :db.type/long false)
   (attr :invariant.stock/movements :db.type/string false)])

(defn slot [resource sku site] (pr-str [resource sku site]))
(defn publication [author] (str author "/stock-transfer"))

(defn fetch [db attribute id]
  (d/q '[:find (pull ?e [*]) . :in $ ?a ?v :where [?e ?a ?v]] db attribute id))

(defn quantity [db resource sku site]
  (get (fetch db :invariant.stock/slot (slot resource sku site)) :invariant.stock/quantity 0))

(defn signature-input [chain sender nonce command]
  (byte-array (hasch/edn-hash [:skuld/stock-v1 chain sender nonce command])))

(defn valid-command? [{:keys [op legs fuel] :as cmd}]
  (case op
    :publish (and (= #{:op :program} (set (keys cmd))) (= program (:program cmd)))
    :install (and (= #{:op :publisher :digest :operator} (set (keys cmd)))
                  (every? string? ((juxt :publisher :digest :operator) cmd)))
    :transfer (and (= #{:op :resource :legs :fuel} (set (keys cmd)))
                   (string? (:resource cmd)) (nat-int? fuel) (<= fuel 256)
                   (vector? legs) (<= 2 (count legs) 32)
                   (every? (fn [leg]
                             (and (vector? leg) (= 3 (count leg))
                                  (let [[sku site q] leg]
                                    (and (commodities sku) (locations site) (int? q)
                                         (<= -1000000000 q 1000000000) (not (zero? q)))))) legs))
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
            result (query/metered-delta-query (:query code) rows fuel)
            receipt {:contract (:invariant.stock/digest binding)
                     :fuel (:used result) :events (:events result)}]
        (cond
          (= :out-of-fuel (:status result)) (assoc receipt :reason :out-of-fuel)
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

(defn- execute [db sender {:keys [op publisher operator] :as cmd}]
  (case op
    :publish (if (fetch db :invariant.stock/publication (publication sender))
               {:reason :already-published}
               {:contract digest :writes [{:invariant.stock/publication (publication sender)
                                           :invariant.stock/program (pr-str (:program cmd))
                                           :invariant.stock/digest digest}]})
    :install (let [resource (fetch db :invariant.stock/resource sender)
                   published (fetch db :invariant.stock/publication (publication publisher))]
               (cond
                 (nil? resource) {:reason :not-resource-owner}
                 (:invariant.stock/digest resource) {:reason :already-installed}
                 (not= digest (:digest cmd) (:invariant.stock/digest published)) {:reason :unknown-program}
                 (nil? (account/account db operator)) {:reason :unknown-operator}
                 :else {:contract digest :writes [{:db/id (:db/id resource)
                                                   :invariant.stock/digest digest
                                                   :invariant.stock/operator operator
                                                   :invariant.stock/import (publication publisher)}]}))
    :transfer (transfer db sender cmd)))

(defn admit [db policy {:keys [chain sender public-key signature nonce application]}]
  (let [{:keys [eid balance genesis] prior :nonce} (account/account db sender)
        unauth (fn [reason] {:ok? false :reason reason :fee 0 :apply []})]
    (cond
      (not= chain (:chain policy)) (unauth :wrong-chain)
      (not (valid-command? application)) (unauth :malformed-command)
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
        (assoc (dissoc result :writes) :ok? (nil? reason) :fee fee :apply (into settlement writes))))))
