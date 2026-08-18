(ns skuld.ledger.ownership-test
  "Row-level ownership: the scenario matrix, plus the two things that were
  wrong in the prototype before it was written down."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [skuld.ledger.cost :as cost]
            [skuld.ledger.ownership :as own]))

(def ^:private alice "a1")
(def ^:private bob   "b2")

(defn- conn! []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (d/connect cfg)))

(defn- fresh
  "A database with an ownership attribute and one ordinary system attribute,
  plus a key entity for each of two users."
  []
  (let [c (conn!)]
    (d/transact c [{:db/ident own/owner-attr
                    :db/valueType :db.type/ref
                    :db/cardinality :db.cardinality/one}
                   {:db/ident :urd/key-hex
                    :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one
                    :db/unique :db.unique/identity}
                   {:db/ident :sys/note
                    :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   ;; A user-namespace attribute must be DECLARED under
                   ;; :schema-flexibility :write, which is a design point in
                   ;; its own right: a key does not get to invent attributes
                   ;; in its own namespace for free. Installing schema for
                   ;; `:<my-key>/*` is a plausible thing to permit, and is
                   ;; not built yet — see docs/ledger-backlog.md.
                   {:db/ident (keyword alice "note")
                    :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}])
    (d/transact c [{:urd/key-hex alice} {:urd/key-hex bob}])
    c))

(defn- kid [conn hex]
  (ffirst (d/q [:find '?e :where ['?e :urd/key-hex hex]] @conn)))

(defn- check [conn owner sender-ns tx]
  (let [p (cost/price @conn tx)]
    (if (:error p)
      {:error (:error p)}
      (mapv :reason (own/violations {:owner owner :sender-ns sender-ns}
                                    (:report p))))))

;; ============================================================================
;; The matrix
;; ============================================================================

(deftest the-ownership-rules
  (let [c  (fresh)
        a  (kid c alice)
        b  (kid c bob)]
    (d/transact c [{:db/id -1 own/owner-attr b :sys/note "bobs row"}
                   {:db/id -2 :sys/note "legacy, unowned"}])
    (let [bobs   (ffirst (d/q [:find '?e :where ['?e :sys/note "bobs row"]] @c))
          legacy (ffirst (d/q [:find '?e :where ['?e :sys/note "legacy, unowned"]] @c))]

      (testing "a new row that declares the sender as owner is fine"
        (is (empty? (check c a alice [{:db/id -1 own/owner-attr a :sys/note "mine"}]))))

      (testing "a new row that declares NO owner is refused -- otherwise every
                unowned row is a land grab"
        (is (= [:new-row-must-declare-owner]
               (check c a alice [{:db/id -1 :sys/note "mine"}]))))

      (testing "writing another user's row is refused"
        (is (= [:not-row-owner :not-row-owner]
               (check c a alice [{:db/id bobs :sys/note "hijack"}]))
            "a cardinality-one change produces a retraction AND an addition,
             and both are caught"))

      (testing "a row that predates ownership is refused, not up for grabs.
                This was the first prototype's hole: it read a nil owner as
                permission, leaving every genesis-written row unprotected."
        (is (= [:unowned-row :unowned-row]
               (check c a alice [{:db/id legacy :sys/note "hijack"}]))))

      (testing "the owner may transfer. Not a special case: :urd/owner is
                itself a system attribute, so the ordinary rule already says
                only its owner can change it."
        (is (empty? (check c b bob [{:db/id bobs own/owner-attr a}]))))

      (testing "a sender may not create a row owned by someone else"
        (is (= #{:new-row-must-declare-owner}
               (set (check c a alice [{:db/id -1 own/owner-attr b :sys/note "x"}])))))

      (testing "annotating another user's row with your OWN attribute is
                allowed -- entity ownership is deliberately not a thing"
        (is (empty? (check c a alice [{:db/id bobs (keyword alice "note") "hi"}]))))

      (testing "retractEntity on another user's row is refused, so the
                produced-datom check still covers the cascade cases"
        (is (seq (check c a alice [[:db/retractEntity bobs]])))))))

;; ============================================================================
;; stamp
;; ============================================================================

(deftest stamp-claims-new-rows-and-leaves-existing-ones-alone
  (testing "the boundary marks ownership so the client never has to. An
            existing row must NOT be stamped -- that would be exactly the
            land grab `violations` refuses."
    (let [c (fresh)
          a (kid c alice)]
      (d/transact c [{:db/id -1 own/owner-attr (kid c bob) :sys/note "bobs"}])
      (let [bobs    (ffirst (d/q [:find '?e :where ['?e :sys/note "bobs"]] @c))
            stamped (own/stamp @c a [{:db/id -1 :sys/note "new"}
                                     {:db/id bobs :sys/note "touch"}])
            added   (drop 2 stamped)]
        (is (= [{:db/id -1 own/owner-attr a}] (vec added))
            "only the new entity is stamped")))))

(deftest stamp-never-claims-the-transaction-entity
  (testing "all FOUR tx aliases, not the one that happened to show up.
            datahike accepts :db/current-tx, its string form, and both vendor
            aliases (transaction.cljc:65); kontor's bitemporal helper emits
            `datomic.tx`, which is how this was found.

            A stamped transaction entity would charge the sender for a datom
            they never asked for and assert ownership of the transaction."
    (let [c (fresh)
          a (kid c alice)]
      (doseq [tx-id own/tx-entity-ids]
        (let [stamped (own/stamp @c a [{:db/id tx-id :sys/note "meta"}])]
          (is (= 1 (count stamped))
              (str "stamped the transaction entity for id " (pr-str tx-id))))))))

(deftest stamp-is-deterministic
  (testing "every validator must derive the same stamped transaction from the
            same signed input, or they price and apply different things."
    (let [c (fresh)
          a (kid c alice)
          tx [{:db/id -1 :sys/note "x"} {:db/id -2 :sys/note "y"}]]
      (is (= (own/stamp @c a tx) (own/stamp @c a tx))))))

;; ============================================================================
;; the pricing change this scenario produced
;; ============================================================================

(deftest retraction-costs-the-same-as-addition
  (testing "the measured griefing fix. `[:db/retractEntity e]` is three tokens
            that make a validator walk an entity; at half price it bought
            about twice the work per unit of fee that an ordinary write did.

            Pinned as a property of the schedule rather than a number, so a
            deployment that re-tunes the schedule cannot quietly reintroduce
            the discount."
    (is (= (:datom-added cost/default-schedule)
           (:datom-retracted cost/default-schedule)))))
