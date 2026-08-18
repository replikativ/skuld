(ns skuld.ledger.cost-test
  "Transaction costs.

  The claim under test is narrow: **cost must be measured against the agreed
  database, not estimated from the transaction, and every validator must arrive
  at the same number.** Everything else here is a corollary.

  The second half of that is what makes cost enforcement safe to add at all. A
  cost function that two validators disagree about is not a fee schedule, it is
  a fork: one node applies a transaction the other refuses, and their databases
  diverge with consensus none the wiser, because consensus agreed on the ORDER
  and said nothing about the work."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [skuld.ledger.cost :as cost]))

(defn- fresh-db!
  "A connection to a brand-new in-memory database."
  []
  (let [cfg {:store {:backend :memory :id (java.util.UUID/randomUUID)}
             :keep-history? false
             :schema-flexibility :read
             :max-string-length 0}]
    (d/create-database cfg)
    [cfg (d/connect cfg)]))

(defn- names [db]
  (sort (map first (d/q '[:find ?n :where [?e :name ?n]] db))))

(defn- wide-entity
  "One entity with `n` attributes, so its retraction costs `n` datoms while
  still being one short form to write."
  [n]
  [(into {:db/id -1 :name "wide"}
         (map (fn [i] [(keyword (str "attr" i)) i]))
         (range n))])

;; ============================================================
;; Why measuring, and not estimating
;; ============================================================

(deftest a-transactions-text-says-nothing-about-its-cost
  (testing "the reason this namespace exists

           The obvious fee model charges for the transaction as written. It is
           unsound here and the gap is unbounded: `[[:db/retractEntity e]]` is
           the same twenty-three characters whether the entity has four
           attributes or ten thousand, while the work it causes is exactly
           proportional to the entity. Bounded fee, unbounded work, which is
           the shape of every resource attack."
    (let [[cfg conn] (fresh-db!)]
      (try
        (d/transact conn (wide-entity 200))
        (let [db  (d/db conn)
              eid (ffirst (d/q '[:find ?e :where [?e :name "wide"]] db))
              tx  [[:db/retractEntity eid]]
              priced (cost/price db tx)
              tiny   (cost/price db [{:name "z"}])]
          (is (= 201 (:datoms priced))
              "the work is the entity's size, not the transaction's")
          (is (< (count (pr-str tx)) 30)
              "while the transaction itself stays tiny")
          (is (> (:cost priced) (* 10 (:cost tiny)))
              "so a text-length fee would have charged the same as a one-datom
               write for two hundred times the work"))
        (finally (d/release conn) (d/delete-database cfg))))))

(deftest pricing-commits-nothing
  (testing "`d/with` is what makes measure-before-deciding possible: the real
            cost is available without paying it"
    (let [[cfg conn] (fresh-db!)]
      (try
        (d/transact conn [{:name "a"}])
        (let [db (d/db conn)]
          (cost/price db [{:name "b"}])
          (cost/price db [{:name "c"}])
          (is (= ["a"] (names (d/db conn)))
              "two transactions priced, none applied"))
        (finally (d/release conn) (d/delete-database cfg))))))

;; ============================================================
;; The property that makes this safe to enforce
;; ============================================================

(deftest two-validators-price-the-same-transaction-identically
  (testing "a fee schedule two nodes disagree about is a FORK, not a fee

           Consensus agrees the order and says nothing about the work. So if
           cost decides inclusion, cost must be a function of things both nodes
           already agree on -- the committed prefix and the transaction -- and
           of nothing else. Here two independent databases are given the same
           prefix and then asked to price the same transactions."
    (let [[cfg-a conn-a] (fresh-db!)
          [cfg-b conn-b] (fresh-db!)
          prefix [[{:db/id -1 :name "a" :v 1}]
                  [{:db/id -2 :name "b" :v 2}]
                  [{:db/id -3 :name "c" :v 3}]]]
      (try
        (doseq [tx prefix] (d/transact conn-a tx) (d/transact conn-b tx))
        (let [db-a (d/db conn-a)
              db-b (d/db conn-b)
              eid-a (ffirst (d/q '[:find ?e :where [?e :name "b"]] db-a))
              eid-b (ffirst (d/q '[:find ?e :where [?e :name "b"]] db-b))
              txs (fn [eid] [[{:name "new"}]
                             [[:db/retractEntity eid]]
                             [{:name "big" :blob (apply str (repeat 500 "x"))}]])
              m-a (cost/meter cost/default-schedule 100000 db-a (txs eid-a))
              m-b (cost/meter cost/default-schedule 100000 db-b (txs eid-b))]
          (is (= eid-a eid-b) "the same prefix yields the same entity ids")
          (is (= (:spent m-a) (:spent m-b)) "identical total")
          (is (= (map :cost (:applied m-a)) (map :cost (:applied m-b)))
              "and identical per transaction, so no node can be talked into a
               different answer than its peers")
          (is (= (names (:db-after m-a)) (names (:db-after m-b)))
              "and the databases still match"))
        (finally (d/release conn-a) (d/delete-database cfg-a)
                 (d/release conn-b) (d/delete-database cfg-b))))))

(deftest cost-depends-on-the-state-a-transaction-lands-in
  (testing "why `meter` is sequential rather than parallel

           The same transaction costs different amounts against different
           databases -- that is the whole premise. So transactions have to be
           priced along the SAME path everyone else walks: each against the
           state the previous one produced. Pricing them all against the
           starting state would be cheaper and would give a validator that
           applied them in order a different answer."
    (let [[cfg conn] (fresh-db!)]
      (try
        (d/transact conn (wide-entity 50))
        (let [db  (d/db conn)
              eid (ffirst (d/q '[:find ?e :where [?e :name "wide"]] db))
              wipe [[:db/retractEntity eid]]
              first-time  (cost/price db wipe)
              after-wipe  (:db-after (:report first-time))
              second-time (cost/price after-wipe wipe)]
          (is (= 51 (:datoms first-time)))
          (is (= 0 (:datoms second-time))
              "retracting an entity that is already gone does no work at all")
          (is (> (:cost first-time) (:cost second-time))
              "so the identical transaction has two different honest prices,
               and only the path decides which one applies"))
        (finally (d/release conn) (d/delete-database cfg))))))

;; ============================================================
;; The budget
;; ============================================================

(deftest a-budget-bounds-what-can-be-spent
  (testing "including the fees charged for refusing things

           The first version charged every rejection its full base fee whether
           or not the budget could cover it, so a budget of 1300 recorded 3101
           spent and -1801 remaining. A budget that does not bound spending is
           not a budget, and nothing failed -- it was visible only because the
           numbers were printed."
    (let [[cfg conn] (fresh-db!)]
      (try
        (d/transact conn [{:name "seed"}])
        (let [db (d/db conn)
              txs [[{:name "p"}] [{:name "q"}] [{:name "r"}]]]
          (doseq [budget [5000 1300 300 0]]
            (let [m (cost/meter cost/default-schedule budget db txs)]
              (is (<= (:spent m) budget)
                  (str "budget " budget ": spent " (:spent m)))
              (is (<= 0 (:remaining m))
                  (str "budget " budget ": remaining " (:remaining m)))
              (is (= budget (+ (:spent m) (:remaining m)))
                  "and the two account for the whole budget"))))
        (finally (d/release conn) (d/delete-database cfg))))))

(deftest an-unmetered-ledger-behaves-as-it-did-before
  (testing "`nil` budget is the default: a deployment that has not thought
            about costs gets no limit it did not choose"
    (let [[cfg conn] (fresh-db!)]
      (try
        (let [db (d/db conn)
              m  (cost/meter db [[{:name "p"}] [{:name "q"}] [{:name "r"}]])]
          (is (= 3 (count (:applied m))))
          (is (empty? (:rejected m)))
          (is (nil? (:remaining m))))
        (finally (d/release conn) (d/delete-database cfg))))))

(deftest a-rejected-transaction-writes-nothing-and-does-not-stop-the-run
  (testing "one node halting where another continued is the divergence this
            library exists to prevent, so a refusal is local to its own
            transaction. The expensive one is skipped; the cheap one after it
            still applies."
    (let [[cfg conn] (fresh-db!)]
      (try
        ;; 4000 is chosen, not guessed: cheap1 costs 1101, refusing `big`
        ;; costs its 1000 base fee, and cheap2's 1101 must still fit in what
        ;; is left. At 3000 it does not -- a refusal CONSUMES budget, which is
        ;; the anti-free-retry property, and my first attempt at this test set
        ;; a budget that starved cheap2 and then blamed the code.
        (let [db (d/db conn)
              big {:name "big" :blob (apply str (repeat 2000 "x"))}
              m (cost/meter cost/default-schedule 4000 db
                            [[{:name "cheap1"}] [big] [{:name "cheap2"}]])]
          (is (= [0 2] (map :index (:applied m)))
              "the two cheap transactions, and not the expensive one between")
          (is (= [1] (map :index (:rejected m))))
          (is (= :over-budget (:reason (first (:rejected m)))))
          (is (= ["cheap1" "cheap2"] (names (:db-after m)))
              "and the refused transaction left no datoms behind"))
        (finally (d/release conn) (d/delete-database cfg))))))

(deftest a-malformed-transaction-is-refused-not-thrown
  (testing "transactions arrive over the network, so a malformed one is an
            expected input rather than a bug. An exception escaping into the
            apply loop would take a node down on a message anyone can send --
            and take down only the nodes that received it, which is a fork as
            well as an outage."
    (let [[cfg conn] (fresh-db!)]
      (try
        (let [db (d/db conn)
              m (cost/meter cost/default-schedule 100000 db
                            [[{:name "before"}]
                             [[:nonsense/not-a-real-op 1 2 3]]
                             [{:name "after"}]])]
          (is (= [0 2] (map :index (:applied m)))
              "the run continues past it")
          (is (= [:error] (map :reason (:rejected m))))
          (is (keyword? (:error (first (:rejected m))))
              "with a reason recorded rather than swallowed -- a KEYWORD, not
               the exception message. Datahike embeds `pr-str` of the offending
               value in its messages, and for a value with no print method that
               includes a JVM identity hash, which differs per node and per
               run. Recording that where consensus can see it is a fork on a
               message anyone can send.")
          (is (= ["after" "before"] (names (:db-after m)))))
        (finally (d/release conn) (d/delete-database cfg))))))
