(ns skuld.gas.replica
  "One replica, in its own JVM, priced and printed as EDN.

  ## Why a separate process rather than a binding

  The plan cache is a namespace-level `volatile!`, so it is shared by
  everything in a JVM. Running two `replica` histories in one process lets the
  second contaminate the first: whichever plans last wins, both read the same
  entry, and they agree for the wrong reason.

  That is not hypothetical. It produced a false negative twice while this was
  being built -- the second time after the trap was already known and
  documented. A test that binds a var instead of spawning a process would
  report determinism this codebase does not have.

  So `-main` prices exactly one replica and exits. `skuld.gas.determinism`
  spawns it twice.

  ## What a history is

  A sequence of steps that reach the SAME final content by different routes:

    [:small]           add the small batch
    [:many]            add the large batch
    [:query]           run the workload query (populates caches, if enabled)

  Two histories that end with identical datoms must price identically. Any
  difference is a divergence, and the process boundary is what makes that
  claim mean something."
  (:require [clojure.edn :as edn]
            [datahike.api :as d]
            [skuld.gas.price :as price]))

(def workload-query
  "Two patterns whose optimal scan order flips as the data grows -- the shape
  from datahike#963, chosen because it is known to expose plan staleness."
  '[:find ?e ?c :where [?e :rare "x"] [?e :common ?c]])

(def workload-tx
  "A small write, priced against whatever the history built."
  [{:db/id -1 :rare "x" :common "new"}])

(defn- conn! []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :read :keep-history? false}]
    (d/create-database cfg)
    (d/connect cfg)))

(defn- small! [c]
  (d/transact c {:tx-data (vec (for [i (range 5)]
                                 {:db/id (- (inc i)) :rare "x" :common (str "c" i)}))}))

(defn- many! [c]
  (doseq [batch (partition-all 5000 (range 20000))]
    (d/transact c {:tx-data (vec (for [i batch]
                                   {:db/id (- (+ i 100)) :rare "x"}))})))

(defn run
  "Apply `history`, then price the workload. Returns data."
  [history deterministic?]
  (let [c (conn!)
        step! (fn [s]
                (case s
                  :small (small! c)
                  :many (many! c)
                  :query (d/q workload-query @c)))
        go (fn []
             (doseq [s history] (step! s))
             (let [db @c]
               {:history history
                :deterministic? deterministic?
                ;; Proof the two replicas really did reach the same state. A
                ;; determinism test whose replicas differ in CONTENT proves
                ;; nothing, and it is the easiest way to write one by accident.
                :datom-count (count (d/datoms db :eavt))
                :query-rows (count (d/q workload-query db))
                :read-price (price/price-query db workload-query)
                :write-price (price/price db workload-tx)}))]
    (if deterministic?
      (price/with-deterministic-planning (go))
      (go))))

(defn -main
  "Usage: -main <history-edn> <deterministic?>

  Prints one EDN map on a line prefixed with `REPLICA ` so the parent can find
  it among datahike's logging."
  [& [history-str det-str]]
  (let [result (run (edn/read-string history-str)
                    (= "true" det-str))]
    (println (str "REPLICA " (pr-str result)))
    (flush)
    (System/exit 0)))
