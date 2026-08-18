(ns skuld.gas.determinism-test
  "Two replicas, two JVMs, one question: do they price the same transaction
  identically?

  ## Why this spawns processes

  Everything else in this repository tests a pure function or a simulated
  cluster in one JVM. This cannot, because the thing under test is precisely
  the state that a JVM shares and a replica does not: datahike's plan cache and
  query result cache are namespace-level, so two histories run in one process
  contaminate each other. Whichever plans last wins, both read the same entry,
  and they agree for the wrong reason.

  That produced a false negative twice while this was being written -- the
  second time after the trap was known and written down.

  As it turns out the CURRENT cost model would survive either way: it reads
  cardinalities straight from the indexes and never consults a plan, so the
  caches cannot reach it (see the third test, which was written to prove the
  opposite and failed). The process boundary stays regardless. It is the only
  arrangement that remains valid if cost is later allowed to depend on the
  plan, and a harness whose validity depends on a property of the thing it
  measures is not a harness.

  ## What the histories differ in

  Both reach identical content. They differ only in things that must not
  matter:

    [:small :query :many]   ran the workload while the data was tiny, then grew
    [:small :many]          only ever sees the workload when large
    [:small :many :query]   same, having run it once at full size

  Under datahike#963 the first holds a plan built for 5 datoms and the others
  for 20,005. If price depended on that plan, the fee would depend on a node's
  query history rather than on the chain's data."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.edn :as edn]
            [clojure.java.shell :refer [sh]]
            [clojure.string :as str]))

(defn- replica
  "Run one replica in a FRESH JVM and return its priced result."
  [history deterministic?]
  (let [{:keys [out exit err]} (sh "clojure" "-J-Xmx1500m" "-M:gas"
                                   "-m" "skuld.gas.replica"
                                   (pr-str history) (str deterministic?)
                                   ;; Relative to wherever the suite is run from,
                                   ;; not to my machine.
                                   :dir (System/getProperty "user.dir"))]
    (when-not (zero? exit)
      (throw (ex-info "replica failed" {:history history :exit exit
                                        :err (apply str (take-last 800 err))})))
    (if-let [line (->> (str/split-lines out)
                       (filter #(str/starts-with? % "REPLICA "))
                       first)]
      (edn/read-string (subs line (count "REPLICA ")))
      (throw (ex-info "replica printed no result"
                      {:history history :out (apply str (take-last 800 out))})))))

(def ^:private histories
  [[:small :query :many]
   [:small :many]
   [:small :many :query]])

(deftest replicas-reach-the-same-state-whatever-their-history
  (testing "the precondition. A determinism test whose replicas differ in
            CONTENT proves nothing, and it is the easiest such test to write by
            accident -- everything downstream would be comparing two different
            databases and calling their disagreement a bug."
    (let [rs (mapv #(replica % true) histories)]
      (is (apply = (map :datom-count rs))
          (str "datom counts: " (mapv :datom-count rs)))
      (is (apply = (map :query-rows rs))
          (str "query rows: " (mapv :query-rows rs)))
      (is (= 5 (:query-rows (first rs)))
          "and the workload actually returns something"))))

(deftest identical-data-prices-identically
  (testing "THE property. Three replicas, three histories, one price.

           A fee must depend on the chain's data and nothing else -- not on
           when a node first saw a query, not on what it has cached, not on the
           order it was fed its history. Three replicas that reached the same
           content by different routes must agree."
    (let [rs (mapv #(replica % true) histories)]
      (is (apply = (map :read-price rs))
          (str "read prices diverged: " (mapv :read-price rs)))
      (is (apply = (map :write-price rs))
          (str "write prices diverged: " (mapv :write-price rs))))))

(deftest the-price-does-not-depend-on-the-plan-at-all
  (testing "stronger than the property I set out to test, and I had the reason
            wrong.

           I expected to need `with-deterministic-planning`, on the grounds
           that a plan-derived cost would inherit datahike#963's staleness.
           This test was originally written to PIN that divergence -- and it
           failed, because the prices were identical with the caches on.

           The reason is that `skuld.gas.bound` reads exact cardinalities from
           the indexes with `count-slice` and never consults the planner. So
           the cost model is plan-independent by construction, and the caches
           cannot reach it. That is a better position than the one I argued
           for: determinism that does not depend on a deployment remembering
           to disable a cache.

           `with-deterministic-planning` stays, for two reasons. It costs
           nothing here, and the moment cost is allowed to depend on the plan
           -- which is on the table -- it becomes load-bearing. Until then
           this test records that it is NOT what makes the price deterministic,
           so nobody later mistakes it for the guarantee."
    (let [with-caches (mapv #(replica % false) histories)
          without (mapv #(replica % true) histories)]
      (is (apply = (map :read-price with-caches))
          (str "caches on, prices should still agree: "
               (mapv :read-price with-caches)))
      (is (= (map :read-price with-caches) (map :read-price without))
          "and agree with the prices computed with the caches off -- the plan
           is simply not an input")
      (is (= (map :write-price with-caches) (map :write-price without))
          "same for writes, which go through `d/with` and consult no plan"))))
