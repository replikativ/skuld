(ns skuld.guard
  "Signed attribute guards for resolved Datahike effects, including the
  original scalar assertion predicate."
  (:require [clojure.edn :as edn]
            [datahike.experimental.contract :as contract]
            [datahike.api :as d]
            [hasch.core :as hasch]
            [skuld.ledger.authz :as authz]
            [urd.crypto :as crypto]))

(def schema
  [{:db/ident :invariant/guarded-attribute :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
   {:db/ident :invariant/guard-target :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/current-guard :db/valueType :db.type/ref
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/guard-digest :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
   {:db/ident :invariant/previous-digest :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/immutable? :db/valueType :db.type/boolean
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/operator :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/bound :db/valueType :db.type/long
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/change-query :db/valueType :db.type/string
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
      {:invariant/operator (keyword (name (first call)))
       :invariant/bound (long (last call))})))

(defn binding-for [db attr]
  (d/q '[:find (pull ?r [:invariant/operator :invariant/bound :invariant/change-query
                         :invariant/guard-digest :invariant/immutable? :invariant/previous-digest]) .
         :in $ ?attr :where [?e :invariant/guarded-attribute ?attr]
         [?e :invariant/current-guard ?r]] db attr))

(defn revision [registration program]
  (let [{:keys [guards replaces immutable?]} registration
        digest (crypto/bytes->hex
                (byte-array (hasch/edn-hash [:skuld/guard-revision guards replaces
                                             (true? immutable?) program])))]
    {:guard-digest digest
     :tx-data [(cond-> (assoc program :db/id "guard-revision" :invariant/guard-target guards
                              :invariant/guard-digest digest :invariant/immutable? (true? immutable?))
                 replaces (assoc :invariant/previous-digest replaces))
               {:invariant/guarded-attribute guards :invariant/current-guard "guard-revision"}]}))

(defn violations [db datoms]
  (when (contains? (:schema db) :invariant/guarded-attribute)
    (for [[attr changes] (sort-by key (group-by second datoms))
          :let [{:invariant/keys [operator bound]} (binding-for db attr)]
          :when (and operator
                     (some (fn [[_ _ v _ added?]]
                             (and added?
                                  (not (and (int? v)
                                            ((comparisons (symbol (name operator))) v bound)))))
                           changes))]
      {:attribute attr})))

(def max-fuel 512)

(defn compile-change-registration [db {:keys [guards reads query] :as reg}]
  (when (and (= #{:guards :reads :query} (set (keys reg)))
             (qualified-keyword? guards) (<= (count (str guards)) 128)
             (#{:db.type/long :db.type/ref :db.type/string :db.type/keyword}
              (get-in (:schema db) [guards :db/valueType]))
             (vector? reads) (<= (count reads) 8)
             (every? #(and (qualified-keyword? %) (authz/key-namespace? (namespace %))
                           (contains? (:schema db) %)) reads)
             (= (count reads) (count (distinct reads))))
    (try
      (contract/admit contract/transition-profile query (set reads) 4
                      {'$before (:schema db) '$after (:schema db)})
      {:invariant/change-query (binding [*print-readably* true *print-length* nil *print-level* nil *print-meta* false]
                                 (pr-str [reads query]))}
      (catch Exception _ nil))))

(defn- check-changes [before after attr changes stored remaining]
  (cond
    (> (count changes) 32) {:status :change-limit :used 0}
    (not-every? (fn [[_ _ v]] (or (int? v)
                                  (and (or (keyword? v) (string? v))
                                       (<= (count (str v)) 128)))) changes)
    {:status :value-limit :used 0}
    :else
    (let [[reads query] (edn/read-string stored)
          rows (->> changes
                    (map (fn [[e _ v _ added?]] [e attr v (if added? :added :retracted)]))
                    (sort-by (juxt first last #(nth % 2)))
                    vec)
          r (try
              (contract/execute contract/transition-profile query (set reads) 4
                                {'$before before '$after after} rows remaining)
              (catch clojure.lang.ExceptionInfo e
                ;; An index or schema change can invalidate a previously admitted program.
                (if (= :contract/unsupported (:error (ex-data e)))
                  {:status :invalid-guard :used 0}
                  (throw e))))]
      (cond-> (select-keys r [:status :used :events])
        (and (= :ok (:status r)) (seq (:rows r))) (assoc :status :invariant-violated)))))

(defn evaluate-changes
  "Run installed guards against candidate datoms in stable attribute order.
   All guards share the ordinary transaction's signed budget."
  [{:keys [db-before db-after tx-data]} budget]
  (when (contains? (:schema db-before) :invariant/change-query)
    (let [groups (group-by second tx-data)]
      (reduce
       (fn [receipt attr]
         (let [{:invariant/keys [change-query guard-digest]} (binding-for db-before attr)]
           (if change-query
             (let [r (check-changes db-before db-after attr (groups attr) change-query (- budget (:fuel receipt 0)))
                   result (-> receipt (update :fuel (fnil + 0) (:used r))
                              (update :guards (fnil conj []) (assoc r :attribute attr :guard-digest guard-digest)))]
               (if (= :ok (:status r)) result (reduced (assoc result :reason (:status r)))))
             receipt)))
       {} (sort (keys groups))))))
