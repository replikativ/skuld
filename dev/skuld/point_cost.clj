(ns skuld.point-cost
  "Measure file-backed persistent-set node reads per charged point lookup."
  (:require [datahike.api :as d]
            [datahike.experimental.contract :as contract])
  (:import [org.replikativ.persistent_sorted_set PersistentSortedSet]
           [java.nio.file Files]))

(defn probe [db index prefix]
  (let [storage (.-_storage ^PersistentSortedSet (get db index))
        reads #(get @(:stats storage) :reads 0)
        before (reads)
        [attr input] (if (= :avet index) prefix (vec (reverse prefix)))
        pattern (if (= :avet index) ['?result attr '?input] ['?input attr '?result])
        form (conj '[:find ?result :in $ $delta :where [$delta ?input]] pattern)
        receipt (contract/execute form #{attr} 1 db [[input]] 5)]
    {:reads (- (reads) before) :fuel (:used receipt) :hit (boolean (seq (:rows receipt)))}))

(defn measure [fanout n]
  (let [dir (.toFile (Files/createTempDirectory "skuld-point-" (make-array java.nio.file.attribute.FileAttribute 0)))
        cfg {:store {:backend :file :path (str dir "/db") :id (random-uuid)}
             :schema-flexibility :write :keep-history? false
             :index-config {:branching-factor fanout :diff-buf-size 0}}
        middle (quot n 2)
        key-for #(format "%08d" (* 2 %))]
    (d/create-database cfg)
    (try
      (let [c (d/connect cfg)
            eid (try
                  (d/transact c [{:db/ident :probe/key :db/valueType :db.type/string
                                  :db/unique :db.unique/identity :db/cardinality :db.cardinality/one}
                                 {:db/ident :probe/value :db/valueType :db.type/long
                                  :db/cardinality :db.cardinality/one}
                                 {:db/ident :probe/optional :db/valueType :db.type/long
                                  :db/cardinality :db.cardinality/one}])
                  (doseq [batch (partition-all 1024 (range n))]
                    (d/transact c (mapv (fn [i] {:probe/key (key-for i) :probe/value i}) batch)))
                  (first (first (d/datoms @c :avet :probe/key (key-for middle))))
                  (finally (d/release c)))]
        (doseq [[label index prefix expected] [[:unique-hit :avet [:probe/key (key-for middle)] true]
                                               [:unique-miss :avet [:probe/key (format "%08d" (inc (* 2 middle)))] false]
                                               [:entity-hit :eavt [eid :probe/value] true]
                                               [:entity-miss :eavt [eid :probe/optional] false]]]
          (let [conn (d/connect cfg)]
            (try
              (let [cold (probe @conn index prefix) warm (probe @conn index prefix)]
                (when-not (and (= expected (:hit cold) (:hit warm))
                               (= (if expected 5 3) (:fuel cold) (:fuel warm)))
                  (throw (ex-info "Unexpected point result" {:cold cold :warm warm})))
                (println fanout n label (:fuel cold) (:reads cold) (:reads warm)))
              (finally (d/release conn))))))
      (finally (d/delete-database cfg) (.delete dir)))))

(defn -main [fanout & sizes]
  (println "fanout entities probe fuel reopened-node-reads repeated-node-reads")
  (doseq [n (map parse-long sizes)] (measure (parse-long fanout) n))
  (shutdown-agents))
