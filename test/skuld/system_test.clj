(ns skuld.system-test
  "The combined system: several accounts, fees actually charged, a validator
  actually paid, ownership enforced, and invariants that fire for what a
  transaction touches rather than what it mentions."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.authz :as authz]
            [skuld.ident :as ident]
            [skuld.ledger.account :as account]
            [skuld.ledger.ownership :as own]
            [skuld.boundary :as boundary]
            [skuld.invariant :as inv]))

;; REAL keypairs, not stand-in strings. The boundary verifies signatures now,
;; so a fixture with fabricated key names would test a program that cannot
;; run. It also gives the 64-hex namespaces the scoping rules need -- with a
;; short name `authz/system-attribute?` does not recognise a key namespace at
;; all, and one user's attribute reads as SYSTEM schema.
(def ^:private chain :mvp-test)
(def ^:private alice-kp (ident/identity!))
(def ^:private bob-kp   (ident/identity!))
(def ^:private val-kp   (ident/identity!))
(def ^:private alice (:ns alice-kp))
(def ^:private bob   (:ns bob-kp))
(def ^:private validator (:ns val-kp))

(def ^:private deny-all
  (pr-str '[:find ?ok .
            :in $before $after $empty+datoms $datoms
            :where [(ground false) ?ok] [(= ?ok true)]]))

(defn- system
  "A funded three-account world."
  []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)]
    ;; Genesis. Without this the key attribute carries no uniqueness, so
    ;; crediting the validator UPSERTS INTO A NEW ENTITY every time and the
    ;; fee silently vanishes -- the balance assertions are what caught it.
    (d/transact c account/schema)
    (d/transact c [{:db/ident :guarded/value :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident :unrelated/thing :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident :invariant/rule :db/valueType :db.type/keyword
                    :db/cardinality :db.cardinality/one}
                   {:db/ident :invariant/query :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword alice "note") :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword alice "a") :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword alice "c") :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword bob "b") :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword bob "secret") :db/valueType :db.type/string
                    :db/cardinality :db.cardinality/one}])
    (d/transact c [{account/key-attr alice :urd.account/genesis (pr-str (:genesis alice-kp)) :urd.account/balance 1000000 :urd.account/nonce 0}
                   {account/key-attr bob :urd.account/genesis (pr-str (:genesis bob-kp)) :urd.account/balance 1000000 :urd.account/nonce 0}
                   {account/key-attr validator :urd.account/genesis (pr-str (:genesis val-kp)) :urd.account/balance 0 :urd.account/nonce 0}])
    c))

(defn- kid [conn hex] (:eid (account/account @conn hex)))
(defn- bal [conn hex] (:balance (account/account @conn hex)))

(def ^:private policy {:chain chain})

(defn- envelope
  "A properly signed envelope. Signing is now mandatory: the boundary trusted
  `:sender` verbatim before, so anyone could spend anyone's balance."
  [kp nonce tx]
  (let [pk (:public kp)
        hex (:ns kp)
        sig (<!! (sign/sign (:private kp) (authz/tx-digest chain hex nonce tx)))]
    {:chain chain :sender hex :public-key pk
     :signature (crypto/bytes->base64 sig) :nonce nonce :tx-data tx}))

(defn- send!
  "Submit, and APPLY whatever the boundary says to apply -- including the fee
  on a refusal, which is the point."
  [conn kp nonce tx]
  (let [r (boundary/admit conn policy (envelope kp nonce tx))]
    (when (seq (:apply r)) (d/transact conn (:apply r)))
    r))

;; ============================================================================
;; Money actually moves
;; ============================================================================

(deftest a-transaction-debits-the-sender-and-pays-the-validator
  (let [c (system)
        before-a (bal c alice)
        before-v (bal c validator)
        r (send! c alice-kp 1 [{:db/id -1 (keyword alice "note") "hello"}])]
    (is (true? (:ok? r)) (pr-str r))
    (is (pos? (:fee r)))
    (testing "the sender pays exactly the fee"
      (is (= (- before-a (:fee r)) (bal c alice))))
    (testing "the fee is RECORDED, not transferred. Crediting the validator
              inside the transaction would make every transaction write shared
              state, so nothing would ever be single-writer and the consensus
              fast path would be unreachable."
      (is (= 0 (bal c validator)) "not credited yet")
      (is (= (:fee r) (:total (account/collected-fees @c 0)))))
    (testing "and distribution pays it out"
      (let [{:keys [total]} (account/collected-fees @c 0)]
        (d/transact c (account/distribute-tx-data @c total {validator 100}))
        (is (= total (bal c validator)))))))

(deftest value-is-conserved-across-collection-and-distribution
  (testing "the property that makes the rest believable. Fees leave senders,
            sit recorded on their transactions, and arrive in full at the
            validators -- nothing minted, nothing evaporated."
    (let [c (system)
          held #(reduce + (map (fn [h] (bal c h)) [alice bob validator]))
          before (held)]
      (send! c alice-kp 1 [{:db/id -1 (keyword alice "a") "1"}])
      (send! c bob-kp   1 [{:db/id -1 (keyword bob "b") "2"}])
      (send! c alice-kp 2 [{:db/id -1 (keyword alice "c") "3"}])
      (let [{:keys [total transactions]} (account/collected-fees @c 0)]
        (is (= 3 transactions) "every transaction recorded a fee")
        (is (= before (+ (held) total))
            "what senders lost is exactly what is pending distribution")
        (d/transact c (account/distribute-tx-data @c total {validator 100}))
        (is (= before (held)) "and after distribution the total is restored")))))

(deftest distribution-splits-by-power-and-never-invents-dust
  (testing "integer division leaves a remainder. Handing it to whoever comes
            first by map order would make rewards depend on iteration order,
            which differs between nodes -- a divergence the app-hash would
            find a block later with nothing to attribute it to."
    (let [c (system)
          two {alice 1 bob 2}
          out (account/distribute-tx-data @c 100 two)
          paid (reduce + (map :urd.account/balance out))
          held (reduce + (map (fn [h] (bal c h)) [alice bob]))]
      (is (<= (- paid held) 100) "never distributes more than there was")
      (is (= #{33 66} (set (mapv #(- (:urd.account/balance %) 1000000) out)))
          "1:2 split of 100, remainder left undistributed. A SET, because the
           payout order follows key sort and the fixture's keys are now real
           hex -- asserting a vector would pin an ordering the test does not
           care about and did not choose."))))

;; ============================================================================
;; Nonces
;; ============================================================================

(deftest nonces-must-be-sequential-and-a-replay-is-refused
  (let [c (system)
        tx [{:db/id -1 (keyword alice "note") "x"}]]
    (is (true? (:ok? (send! c alice-kp 1 tx))))
    (testing "the same nonce again is a replay"
      (let [r (send! c alice-kp 1 tx)]
        (is (false? (:ok? r)))
        (is (= :bad-nonce (:reason r)))))
    (testing "and a gap is refused too -- sequential, not merely increasing"
      (is (= :bad-nonce (:reason (send! c alice-kp 3 tx)))))
    (testing "the next one in order is fine"
      (is (true? (:ok? (send! c alice-kp 2 tx)))))))

(deftest an-account-that-does-not-exist-is-refused-and-charged-nothing
  (testing "there is nothing to take. Spam from unfunded keys is the mempool's
            job, not something to fake a charge for."
    (let [c (system)
          ;; A real identity that was never funded or registered.
          r (send! c (ident/identity!) 1 [{:db/id -1 :x/y "z"}])]
      (is (false? (:ok? r)))
      (is (= :unknown-sender (:reason r))
          "no genesis is registered for that namespace, so nothing can
           authorise a key for it -- refused before we ever look for a balance")
      (is (zero? (:fee r)))
      (is (empty? (:apply r))))))

;; ============================================================================
;; A refusal still costs
;; ============================================================================

(deftest a-refused-transaction-pays-the-fee-and-burns-the-nonce
  (testing "otherwise a refused transaction can be retried for free, which is
            a free retry loop."
    (let [c (system)
          before (bal c alice)
          r (send! c alice-kp 1 [{:db/id -1 (keyword bob "secret") "not mine"}])]
      (is (false? (:ok? r)))
      (is (= :out-of-scope (:reason r)))
      (is (pos? (:fee r)))
      (is (= (- before (:fee r)) (bal c alice)) "charged")
      (is (= 1 (:nonce (account/account @c alice))) "nonce advanced")
      (testing "and the refused effects did NOT land"
        (is (empty? (d/q [:find '?v :where ['?e (keyword bob "secret") '?v]] @c)))))))

;; ============================================================================
;; Invariants, dispatched on what was touched
;; ============================================================================

(deftest an-invariant-blocks-a-write-to-the-attribute-it-guards
  (let [c (system)]
    (d/transact c [{:invariant/rule :guarded/value :invariant/query deny-all}])
    (let [r (send! c alice-kp 1 [{:db/id -1 :guarded/value "nope"
                                  own/owner-attr (kid c alice)}])]
      (is (false? (:ok? r)))
      (is (= :invariant-violated (:reason r)))
      (is (= [:guarded/value] (:violations r))))))

(deftest an-invariant-fires-when-its-attribute-is-DESTROYED
  (testing "the correction. `[:db/retractEntity e]` names no attribute, so
            dispatch by mention schedules nothing for it -- which would make
            deletion the way around every guard in a model where the invariant
            IS the access control."
    (let [c (system)]
      ;; Alice creates the row BEFORE the guard exists.
      (send! c alice-kp 1 [{:db/id -1 :guarded/value "v" own/owner-attr (kid c alice)}])
      (d/transact c [{:invariant/rule :guarded/value :invariant/query deny-all}])
      (let [e (ffirst (d/q [:find '?e :where ['?e :guarded/value "v"]] @c))
            r (send! c alice-kp 2 [[:db/retractEntity e]])]
        (is (false? (:ok? r))
            "retracting the guarded entity must consult the guard")
        (is (= :invariant-violated (:reason r)))
        (is (= [:guarded/value] (:violations r)))))))

(deftest an-invariant-does-NOT-fire-for-an-unrelated-transaction
  (testing "the other half, and the one that shows the fix is dispatch rather
            than a blanket refusal. Under dispatch-by-mention the `nil`
            attribute binds as UNBOUND and matches every registered rule, so
            an unrelated deletion is blocked by an unrelated invariant -- and
            every retraction pays for EVERY invariant in the database."
    (let [c (system)]
      (send! c alice-kp 1 [{:db/id -1 :unrelated/thing "u" own/owner-attr (kid c alice)}])
      (d/transact c [{:invariant/rule :guarded/value :invariant/query deny-all}])
      (let [e (ffirst (d/q [:find '?e :where ['?e :unrelated/thing "u"]] @c))
            r (send! c alice-kp 2 [[:db/retractEntity e]])]
        (is (true? (:ok? r))
            "an unrelated invariant must not block an unrelated deletion")))))

(deftest dispatch-is-computed-from-produced-datoms
  (testing "stated directly, since it is the root cause behind three separate
            bugs in this codebase."
    (let [c (system)]
      (send! c alice-kp 1 [{:db/id -1 :guarded/value "v" own/owner-attr (kid c alice)}])
      (let [e (ffirst (d/q [:find '?e :where ['?e :guarded/value "v"]] @c))
            touched (inv/touched-attributes @c [[:db/retractEntity e]])]
        (is (contains? touched :guarded/value)
            "the attribute is touched even though the form never names it")))))
