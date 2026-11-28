(ns skuld.guard-cost
  "Warm in-memory dispatch benchmark. Each sample evaluates one prepared report."
  (:require [datahike.api :as d]
            [skuld.guard :as guard]))

(defn- measure [db label attrs]
  (let [report (d/with db [(into {:db/id "row"} (map #(vector % 1) attrs))])
        run #(guard/evaluate-changes report guard/max-fuel)]
    (dotimes [_ 20] (run))
    (let [samples (sort (repeatedly 51 #(let [start (System/nanoTime)]
                                         (run)
                                         (- (System/nanoTime) start))))
          receipt (run)]
      (println label {:median-us (quot (nth samples 25) 1000)
                      :discovery (:discovery-fuel receipt 0)
                      :invocations (count (:guards receipt))
                      :fuel (:fuel receipt 0)}))))

(defn -main [& _]
  (let [cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        conn (d/connect cfg)
        owner (apply str (repeat 64 "a"))
        attr #(keyword owner (str "k" %))
        attrs (mapv attr (range 6))
        digest #(format "%0128x" %)
        program (pr-str [attrs '[:find ?e :in $before $after $delta :where [$delta ?e _ 99 :added]]])]
    (try
      (d/transact conn guard/schema)
      (d/transact conn (mapv #(hash-map :db/ident % :db/cardinality :db.cardinality/one
                                        :db/valueType :db.type/long) attrs))
      (measure @conn :empty [(attr 5)])
      (doseq [batch (partition-all 100 (range 1000))]
        (d/transact conn (mapv #(hash-map :invariant/guard-target (attr %)
                                          :invariant/guard-digest (digest %)
                                          :invariant/change-query program) batch)))
      (measure @conn :unrelated-1000 [(attr 5)])
      (doseq [i (range 5)]
        (d/transact conn [{:invariant/guarded-attribute (attr i)
                           :invariant/pinned-revisions
                           (mapv #(vector :invariant/guard-digest (digest %))
                                 (if (= i 4) (range 4 8) (range 4)))}]))
      (measure @conn :four-shared-across-four (subvec attrs 0 4))
      (measure @conn :eight-distinct [(attr 0) (attr 4)])
      (finally (d/release conn) (d/delete-database cfg)))))
