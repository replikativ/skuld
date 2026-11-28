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
   {:db/ident :invariant/contract-name :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one :db/unique :db.unique/identity}
   {:db/ident :invariant/pinned-revisions :db/valueType :db.type/ref
    :db/cardinality :db.cardinality/many}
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
  (when-let [rev (:invariant/current-guard (d/entity db [:invariant/guarded-attribute attr]))]
    (select-keys rev [:invariant/operator :invariant/bound :invariant/change-query
                      :invariant/guard-digest :invariant/immutable? :invariant/previous-digest])))

(def max-attachments 4)
(def max-invocations 8)
(def max-changed-attributes 64)
(def max-report-rows 1024)

(defn- registry [db attr]
  (d/entity db [:invariant/guarded-attribute attr]))

(defn active-revisions [db attr]
  (let [row (registry db attr)]
    (->> (cond-> (vec (:invariant/pinned-revisions row))
           (:invariant/current-guard row) (conj (:invariant/current-guard row)))
         (sort-by :invariant/guard-digest))))

(defn revision [registration program]
  (let [{:keys [guards contract replaces immutable?]} registration
        target (or contract guards)
        digest (crypto/bytes->hex
                (byte-array (hasch/edn-hash [:skuld/guard-revision (if contract [:contract contract] guards) replaces
                                             (true? immutable?) program])))]
    {:guard-digest digest
     :tx-data [(cond-> (assoc program :db/id "guard-revision" :invariant/guard-target target
                              :invariant/guard-digest digest :invariant/immutable? (true? immutable?))
                 replaces (assoc :invariant/previous-digest replaces))
               {(if contract :invariant/contract-name :invariant/guarded-attribute) target
                :invariant/current-guard "guard-revision"}]}))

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

(defn compile-change-registration [db {:keys [guards contract reads query] :as reg}]
  (when (and (= #{(if contract :contract :guards) :reads :query} (set (keys reg)))
             (qualified-keyword? (or contract guards)) (<= (count (str (or contract guards))) 128)
             (or contract (#{:db.type/long :db.type/ref :db.type/string :db.type/keyword}
                          (get-in (:schema db) [guards :db/valueType])))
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

(defn- row-order [[e a v op]]
  [a e op (cond (int? v) 0 (keyword? v) 1 :else 2) v])

(defn- check-changes [before after groups revision triggers remaining]
  (let [[reads query] (edn/read-string (:invariant/change-query revision))
        attrs (into (set reads) triggers)
        changes (mapcat groups (sort attrs))]
    (cond
      (> (reduce + (map #(count (groups %)) attrs)) 32) {:status :change-limit :used 0}
      (not-every? (fn [[_ _ v]] (or (int? v)
                                     (and (or (keyword? v) (string? v)) (<= (count (str v)) 128))))
                  changes) {:status :value-limit :used 0}
      :else
      (let [rows (->> changes
                      (map (fn [[e a v _ added?]] [e a v (if added? :added :retracted)]))
                      (sort-by row-order) vec)
            r (try
                (contract/execute contract/transition-profile query (set reads) 4
                                  {'$before before '$after after} rows remaining)
                (catch clojure.lang.ExceptionInfo e
                  (if (= :contract/unsupported (:error (ex-data e)))
                    {:status :invalid-guard :used 0} (throw e))))]
        (cond-> (select-keys r [:status :used :events])
          (and (= :ok (:status r)) (seq (:rows r))) (assoc :status :invariant-violated))))))

(defn- discover [before attrs budget]
  (reduce
   (fn [{:keys [fuel contracts] :as state} [attr revision]]
     (let [digest (:invariant/guard-digest revision)
           metered? (:invariant/change-query revision)
           next-state (cond-> state metered? (update :fuel inc))]
       (cond
         (and metered? (= fuel budget)) (reduced (assoc state :reason :out-of-fuel))
         (and (= max-invocations (count contracts)) (not (contains? contracts digest)))
         (reduced (assoc next-state :reason :invocation-limit))
         :else (-> next-state
                   (assoc-in [:contracts digest :revision] revision)
                   (update-in [:contracts digest :triggers] (fnil conj []) attr)))))
   {:fuel 0 :contracts (sorted-map)}
   (for [attr attrs revision (active-revisions before attr)] [attr revision])))

(defn- run-contracts [before after groups budget initial contracts]
  (reduce-kv
   (fn [receipt digest {:keys [revision triggers]}]
     (if (:invariant/change-query revision)
       (let [r (check-changes before after groups revision triggers (- budget (:fuel receipt 0)))
             result (-> receipt (update :fuel (fnil + 0) (:used r))
                        (update :guards (fnil conj [])
                                (assoc r :attribute (first triggers) :triggers triggers :guard-digest digest)))]
         (if (= :ok (:status r)) result (reduced (assoc result :reason (:status r)))))
       receipt))
   initial contracts))

(defn evaluate-changes
  "Discover pinned revisions from pre-state and evaluate each once per envelope."
  [{:keys [db-before db-after tx-data]} budget]
  (when (contains? (:schema db-before) :invariant/change-query)
    (if (> (count tx-data) max-report-rows)
      {:reason :dispatch-limit}
      (let [groups (group-by second tx-data)
            attrs (keys groups)]
        (if (> (count attrs) max-changed-attributes)
          {:reason :dispatch-limit}
          (let [{:keys [fuel contracts reason]} (discover db-before (sort attrs) budget)
                initial (cond-> {} (pos? fuel) (assoc :fuel fuel :discovery-fuel fuel))]
            (if reason
              (assoc initial :reason reason :fuel fuel)
              (run-contracts db-before db-after groups budget initial contracts))))))))
