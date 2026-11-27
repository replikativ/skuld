(ns skuld.guard
  "The on-chain v1 Datalog subset. A binding checks each newly asserted
  value of one attribute. The evaluator has no host-function resolution."
  (:require [datahike.api :as d]
            [hasch.core :as hasch]))

(def schema
  [{:db/ident :invariant/v1-attribute :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
   {:db/ident :invariant/v1-operator :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/v1-bound :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}])

(def ^:private comparisons {'< < '<= <= '= = '>= >= '> >})

(defn registration-digest
  "Sign the complete registration under the v1 language domain."
  [chain sender nonce registration]
  (byte-array
   (hasch/edn-hash {:kind :skuld/value-guard-v1 :chain chain :sender sender
                    :nonce nonce :registration registration})))

(defn predicate-query [op bound]
  [:find '?value '. :in '?value :where [(list op '?value bound)]])

(defn compile-registration [{:keys [query guards] :as registration}]
  (let [expr (when (and (vector? query) (= 7 (count query))) (peek query))
        call (when (and (vector? expr) (= 1 (count expr))) (first expr))]
    (when (and (= #{:query :guards} (set (keys registration)))
               (qualified-keyword? guards)
               (list? call) (= 3 (count call))
               (contains? comparisons (first call)) (int? (last call))
               (= query (predicate-query (first call) (last call))))
      {:invariant/v1-attribute guards
       :invariant/v1-operator (keyword (name (first call)))
       :invariant/v1-bound (long (last call))})))

(defn binding-for [db attr]
  (d/q '[:find (pull ?e [:invariant/v1-operator :invariant/v1-bound]) .
         :in $ ?attr :where [?e :invariant/v1-attribute ?attr]] db attr))

(defn violations [db datoms]
  (when (contains? (:schema db) :invariant/v1-attribute)
    (for [[attr changes] (sort-by key (group-by second datoms))
          :let [{:invariant/keys [v1-operator v1-bound]} (binding-for db attr)]
          :when (and v1-operator
                     (some (fn [[_ _ v _ added?]]
                             (and added?
                                  (not (and (int? v)
                                            ((comparisons (symbol (name v1-operator))) v v1-bound)))))
                           changes))]
      {:attribute attr})))
