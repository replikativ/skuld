(ns skuld.conservation-test
  "The stake projection, and the properties stated over it.

  Two things are under test and they support each other: that the model
  survives a trip through datoms exactly, and that the checks stated over those
  datoms actually fire. A check over a projection that lost information would
  pass for the wrong reason."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [skuld.ledger.account :as account]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.block :as block]
            [skuld.conservation :as c]))

(defn- conn! []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (let [conn (d/connect cfg)]
      (d/transact conn account/schema)
      (d/transact conn block/schema)
      conn)))

(defn- busy-state
  "A state with every shape the projection has to carry: several validators,
  several delegations, a slash, an allocation, an unbonding entry, signing
  history, and a committed set."
  []
  (-> (stake/init)
      (stake/create-validator :v1 (r/of 1 10))
      (stake/delegate :d1 :v1 5000000)
      (stake/delegate :d2 :v1 2000000)
      (stake/create-validator :v2 (r/of 0 1))
      (stake/delegate :d1 :v2 3000000)
      stake/apply-set-changes
      (stake/allocate-block 5000 {:v1 {:power 7 :vote :commit}
                                  :v2 {:power 3 :vote :absent}})
      (stake/record-vote :v1 :commit)
      (stake/record-vote :v2 :absent)
      (as-> $ (first (stake/undelegate $ :d1 :v1 (bigint 1000000000000000000000))))
      stake/commit-set))

(defn- save! [conn st] (d/transact conn (block/save-stake-tx-data @conn st 42)) conn)

;; ============================================================
;; The projection
;; ============================================================

(deftest the-model-survives-the-projection-exactly
  (testing "not a subset, not close -- EQUAL. Every validator runs
            `load-stake` after every block, so anything the projection loses
            is a divergence between a node that restarted and one that did
            not, and the app-hash would find it one block later without
            saying why."
    (let [st (busy-state)
          conn (save! (conn!) st)
          back (block/load-stake @conn stake/default-params)]
      (is (= st back))
      (testing "including the parts most likely to be dropped quietly"
        (is (= (:unbonding st) (:unbonding back)) "unbonding entries")
        (is (= (:signing st) (:signing back)) "signing windows")
        (is (= (:last-set st) (:last-set back)) "the committed set baseline")
        (is (= (get-in st [:validators :v1 :commission])
               (get-in back [:validators :v1 :commission]))
            "and the commission, which is an exact Ratio")))))

(deftest a-removed-row-is-neutralised-not-left-behind
  (testing "THE case the first version of this test missed, because it saved
            once into a FRESH connection -- so a row that should have been
            removed was never there to begin with. It needs save, remove, save
            against the SAME database.

            `stake/undelegate` dissocs a delegation when its last share is
            unbonded, so it stops appearing in `(:delegations st)`. A save that
            writes only what the model contains left the old row with its FULL
            share count; the next block read it back and the delegation
            resurrected, and `delegator-shares` then saw a validator at zero
            against a delegation at full and halted EVERY node -- permanently,
            since the datom is persisted and replayed on restart.

            An ordinary delegator triggers this by unbonding completely."
    (let [conn (conn!)
          st1 (-> (stake/init)
                  (stake/create-validator :v1 (r/of 1 10))
                  (stake/delegate :d1 :v1 1000)
                  stake/apply-set-changes)
          _ (d/transact conn (block/save-stake-tx-data @conn st1 0))
          held (get-in st1 [:delegations [:d1 :v1] :shares])
          st2 (first (stake/undelegate st1 :d1 :v1 held))
          _ (d/transact conn (block/save-stake-tx-data @conn st2 1))
          back (block/load-stake @conn stake/default-params)]
      (is (nil? (get-in st2 [:delegations [:d1 :v1]])) "precondition: gone from the model")
      (is (nil? (get-in back [:delegations [:d1 :v1]])) "and it does not resurrect")
      (is (= st2 back) "the round trip is still exact")
      (is (= [] (c/violations @conn)) "and nothing halts")))

  (testing "the same for a validator removed from the model entirely -- its
            tombstone must not read back as a zombie (shares against zero
            tokens), which would halt on `no-zombie-shares`"
    (let [conn (conn!)
          st1 (-> (stake/init)
                  (stake/create-validator :v1 (r/of 1 10))
                  (stake/delegate :d1 :v1 1000)
                  (stake/create-validator :v2 (r/of 0 1))
                  stake/apply-set-changes)
          _ (d/transact conn (block/save-stake-tx-data @conn st1 0))
          st2 (update st1 :validators dissoc :v2)
          _ (d/transact conn (block/save-stake-tx-data @conn st2 1))
          back (block/load-stake @conn stake/default-params)]
      (is (= #{:v1} (set (keys (:validators back)))))
      (is (= [] (c/violations @conn)))))

  (testing "and a `:urd.stake/power` row for a validator that left the active
            set. These exist so an invariant can ask whether the sender is a
            CURRENT validator; a row left behind answers that wrongly forever."
    (let [conn (conn!)
          ;; Above `power-reduction` (1,000,000), or the validator has ZERO
          ;; consensus power and never gets a row to go stale in the first
          ;; place.
          st1 (-> (stake/init)
                  (stake/create-validator :v1 (r/of 1 10))
                  (stake/delegate :d1 :v1 5000000)
                  stake/apply-set-changes)
          _ (d/transact conn (block/save-stake-tx-data @conn st1 0))
          _ (is (= #{[":v1" 5]}
                   (d/q '[:find ?v ?p :where [?e :urd.stake/validator ?v]
                          [?e :urd.stake/power ?p]] @conn))
                "precondition: it had a power row")
          st2 (assoc-in st1 [:validators :v1 :jailed?] true)
          _ (d/transact conn (block/save-stake-tx-data @conn st2 1))]
      (is (= #{[":v1" 0]}
             (d/q '[:find ?v ?p :where [?e :urd.stake/validator ?v]
                    [?e :urd.stake/power ?p]] @conn))
          "the power row is zeroed, not left at its old value"))))

(deftest ids-round-trip-as-themselves
  (testing "`(str :v1)` and `(str \"v1\")` are the same string and the ids are
            not. Production validator ids are namespace STRINGS and most tests
            use KEYWORDS, so a projection that went through `str` would work
            everywhere it was tested and merge two validators in production."
    (let [st (-> (stake/init)
                 (stake/create-validator :v1 (r/of 0 1))
                 (stake/delegate :d1 :v1 1000)
                 (stake/create-validator "v1" (r/of 0 1))
                 (stake/delegate "d1" "v1" 2000)
                 stake/apply-set-changes)
          back (block/load-stake @(save! (conn!) st) stake/default-params)]
      (is (= #{:v1 "v1"} (set (keys (:validators back)))))
      (is (= 1000 (get-in back [:validators :v1 :tokens])))
      (is (= 2000 (get-in back [:validators "v1" :tokens]))))))

(deftest persistence-is-proportional-to-change
  (testing "the reason for the projection. The state used to be one EDN blob
            rewritten every block -- measured at 231 KB for 20 validators and
            2,000 delegations -- and datahike writes no datom for an unchanged
            value, so a block that touches one delegation should write about
            one delegation."
    (let [nv 5 nd 200
          st (as-> (stake/init) $
               (reduce (fn [s i] (-> s (stake/create-validator (keyword (str "v" i)) (r/of 1 10))
                                     (stake/delegate (keyword (str "self" i))
                                                     (keyword (str "v" i)) 5000000)))
                       $ (range nv))
               (reduce (fn [s i] (stake/delegate s (keyword (str "d" i))
                                                 (keyword (str "v" (mod i nv))) 1000))
                       $ (range nd))
               (stake/apply-set-changes $)
               (stake/commit-set $))
          conn (conn!)
          initial (count (:tx-data (d/transact conn (block/save-stake-tx-data @conn st 0))))
          unchanged (count (:tx-data (d/transact conn (block/save-stake-tx-data @conn st 1))))
          one (count (:tx-data (d/transact conn
                                           (block/save-stake-tx-data
                                            @conn (stake/delegate st :d3 :v3 500) 2))))]
      (is (< 500 initial) "the first write is the whole state")
      (is (<= unchanged 4)
          (str "a block changing nothing should write almost nothing, wrote " unchanged))
      (is (< one (/ initial 10))
          (str "a block changing one delegation wrote " one " of " initial)))))

;; ============================================================
;; The checks
;; ============================================================

(deftest a-healthy-state-violates-nothing
  (testing "the precondition. A check that fired on legitimate state would
            halt the chain, so this runs first and over the busiest state
            available -- including a fully unbonded delegation, whose
            zero-share row `save-stake-tx-data` deliberately leaves behind."
    (let [st (busy-state)
          conn (save! (conn!) st)]
      (is (= [] (c/violations @conn)))
      (is (some? (c/assert! @conn)) "and assert! returns the db")

      (testing "still nothing after a delegation is unbonded ENTIRELY, which
                is the case a port of Cosmos's PositiveDelegationInvariant
                would halt on -- it forbids zero shares, and here a zero-share
                row is a legitimate tombstone"
        (let [held (get-in st [:delegations [:d2 :v1] :shares])
              st' (first (stake/undelegate st :d2 :v1 held))]
          (is (= [] (c/violations @(save! (conn!) st')))))))))

(deftest each-check-fires-when-it-should
  (testing "a check nothing can break is a check that proves nothing. Each is
            broken by writing the datoms directly -- which is also the only
            way, since `skuld.ledger.stake` refuses to produce these states."
    (let [broken (fn [tx-data]
                   (let [conn (save! (conn!) (busy-state))]
                     (d/transact conn tx-data)
                     (mapv :check (c/violations @conn))))]

      (testing "delegator-shares: a validator's total no longer matches its
                delegations. This is the one that makes shares meaningful --
                a slash moves TOKENS and leaves shares alone, so the two are
                only ever reconciled through this identity."
        (is (= [:delegator-shares]
               (broken [{:urd.stake.validator/id ":v1"
                         :urd.stake.validator/shares (bigint 123)}]))))

      (testing "nonnegative-power"
        (is (contains? (set (broken [{:urd.stake.validator/id ":v2"
                                      :urd.stake.validator/tokens -1}]))
                       :nonnegative-power)))

      (testing "positive-delegation"
        (is (contains? (set (broken [{:urd.stake.delegation/id "[:d1 :v2]"
                                      :urd.stake.delegation/shares (bigint -5)}]))
                       :positive-delegation)))

      (testing "no-zombie-shares: shares against zero tokens has no defined
                redemption rate, so any delegation into it divides by zero"
        (is (contains? (set (broken [{:urd.stake.validator/id ":v2"
                                      :urd.stake.validator/tokens 0}]))
                       :no-zombie-shares)))

      (testing "nonnegative-balances -- the shape of the double-spend the
                staking intent path shipped, where a stale balance read let
                the same tokens delegate twice"
        (let [conn (save! (conn!) (busy-state))]
          (d/transact conn [{account/key-attr "abc" :urd.account/balance -1
                             :urd.account/nonce 0}])
          (is (= [:nonnegative-balances] (mapv :check (c/violations @conn)))))))))

(deftest a-violation-halts-rather-than-refuses
  (testing "these run AFTER the block. A broken conservation law is damage
            already done, so refusing the current transaction undoes nothing
            and every later block builds on the wrong state. Cosmos halts the
            chain here and so does this."
    (let [conn (save! (conn!) (busy-state))]
      (d/transact conn [{:urd.stake.validator/id ":v1"
                         :urd.stake.validator/shares (bigint 1)}])
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"halting"
                            (c/assert! @conn)))
      (testing "and it says which property, so an operator has somewhere to start"
        (is (= [:delegator-shares]
               (try (c/assert! @conn)
                    (catch clojure.lang.ExceptionInfo e
                      (mapv :check (:violations (ex-data e)))))))))))
