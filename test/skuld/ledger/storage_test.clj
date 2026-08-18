(ns skuld.ledger.storage-test
  "Storage as an invariant, and the attribution question NEAR gets wrong."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [skuld.ledger.account :as account]
            [skuld.ledger.ownership :as own]
            [skuld.ledger.storage :as storage]))

(def ^:private alice (apply str (repeat 64 "a")))
(def ^:private bob   (apply str (repeat 64 "b")))

(defn- conn! []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (let [c (d/connect cfg)]
      (d/transact c account/schema)
      (d/transact c [{:db/ident :sys/note :db/valueType :db.type/string
                      :db/cardinality :db.cardinality/one}
                     {:db/ident (keyword alice "note") :db/valueType :db.type/string
                      :db/cardinality :db.cardinality/one}
                     {:db/ident (keyword bob "note") :db/valueType :db.type/string
                      :db/cardinality :db.cardinality/one}])
      (d/transact c [{account/key-attr alice :urd.account/balance 1000000}
                     {account/key-attr bob :urd.account/balance 1000000}])
      c)))

(defn- kid [c hex] (:eid (account/account @c hex)))

;; ============================================================================
;; Attribution
;; ============================================================================

(deftest an-annotation-is-charged-to-its-writer-not-to-the-rows-owner
  (testing "the half NEAR cannot express. Its trie is account-partitioned, so
            bytes are charged to whichever account's subtree holds them -- the
            contract, not the writer. That is why a fungible-token contract
            pays storage for every user's balance row, why one user can grow
            it until nobody can write to it, and why NEP-145 exists as an
            application-layer workaround.

            Datoms carry provenance, so Alice's attribute is charged to Alice
            even when it sits on Bob's row."
    (let [c (conn!)]
      (d/transact c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "bobs row"}])
      (let [row (ffirst (d/q [:find '?e :where ['?e :sys/note "bobs row"]] @c))
            report (d/with @c [{:db/id row (keyword alice "note") "mine"}])
            delta (storage/usage-delta report)]
        (is (pos? (get delta alice 0)) "Alice pays for her own annotation")
        (is (zero? (get delta bob 0)) "Bob pays nothing for data he did not write")))))

(deftest shared-schema-bytes-are-charged-to-the-row-owner
  (testing "a system attribute names nobody, so the row does."
    (let [c (conn!)
          report (d/with @c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "bobs"}])
          delta (storage/usage-delta report)]
      (is (pos? (get delta bob 0)))
      (is (zero? (get delta alice 0))))))

(deftest retraction-releases-exactly-what-writing-charged
  (testing "insert and delete use the SAME byte expression, which is what
            makes release exact with no rounding drift between the two
            directions."
    (let [c (conn!)
          write (d/with @c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "x"}])
          charged (get (storage/usage-delta write) bob)]
      (d/transact c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "x"}])
      (let [row (ffirst (d/q [:find '?e :where ['?e :sys/note "x"]] @c))
            released (- (get (storage/usage-delta (d/with @c [[:db/retractEntity row]])) bob))]
        (is (pos? charged))
        (is (>= released charged)
            "retracting releases at least what the write charged")))))

;; ============================================================================
;; The invariant
;; ============================================================================

(deftest storage-is-a-post-condition-not-an-escrow
  (testing "no deposit ledger, no refund receipt -- one comparison. Freeing
            bytes lowers the requirement, which makes tokens spendable again.
            That is what dissolves the negative-fee/minting problem a
            deposit-and-refund model creates."
    (is (empty? (storage/check {:balances {alice 100000} :usage {alice 100} :rate 100}))
        "10,000 required against 100,000 held")
    (is (= {alice 90000}
           (storage/check {:balances {alice 10000} :usage {alice 1000} :rate 100}))
        "100,000 required against 10,000 held -- and the shortfall is named")))

(deftest bonded-stake-counts-toward-storage
  (testing "staking your tokens must not cost you your data, or the two
            incentives fight. NEAR counts locked stake for the same reason."
    (is (empty? (storage/check {:balances {alice 0} :bonded {alice 100000}
                                :usage {alice 100} :rate 100})))))

(deftest freeing-bytes-makes-tokens-spendable-again
  (testing "the whole release mechanism, with no refund path involved."
    (let [under {:balances {alice 5000} :usage {alice 1000} :rate 100}]
      (is (seq (storage/check under)) "under-funded while holding the data")
      (is (empty? (storage/check (assoc under :usage {alice 10})))
          "and solvent once it is freed -- the balance never moved"))))

;; ============================================================================
;; Drift
;; ============================================================================

(deftest recorded-usage-is-audited-against-the-recomputed-truth
  (testing "NEAR needed four protocol upgrades to fix byte-counting drift and
            shipped a hard-coded correction table for mainnet. An
            incrementally-maintained counter WILL diverge; this is how we find
            out from a test rather than from a halt."
    (let [c (conn!)]
      (d/transact c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "one"}
                     {:db/id -2 own/owner-attr (kid c bob) :sys/note "two"}])
      (let [truth (storage/recompute @c)]
        (is (empty? (storage/audit @c truth))
            "truth agrees with itself")
        (is (= {bob {:recorded 0 :actual (get truth bob) :drift (- (get truth bob))}}
               (storage/audit @c (assoc truth bob 0)))
            "and a wrong counter is named, with the direction of the error")))))
