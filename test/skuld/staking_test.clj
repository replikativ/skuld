(ns skuld.staking-test
  "Staking driven by ordinary signed transactions.

  Every staking test before this one called `stake/delegate` directly, which
  is how the namespace was reached: there was no path from a transaction to
  the stake model at all. These drive the real boundary -- signature, nonce,
  pricing, ownership, storage -- and assert on what came out the other end."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.block :as block]
            [skuld.ident :as ident]
            [skuld.client :as client]
            [urd.consensus.attest :as attest]
            [skuld.staking :as staking]))

(def ^:private chain :staking-test)

(defn- kp [] (ident/identity!))
(defn- ns-of [k] (:ns k))

(defn- envelope [k nonce tx]
  (let [sig (<!! (sign/sign (:private k) (authz/tx-digest chain (ns-of k) nonce tx)))]
    {:chain chain :sender (ns-of k) :public-key (:public k)
     :signature (crypto/bytes->base64 sig) :nonce nonce :tx-data tx}))

(defn- intent
  "One intent, as tx-data.

  The `:db/id` is not decoration. `ownership/stamp` adds `:urd/owner` to every
  NEW entity it can see, and it can only see entities with an explicit
  `:db/id` -- a map without one is invisible to it, so the row arrives
  unowned and `ownership/violations` refuses it as
  `:new-row-must-declare-owner`. Requiring the tempid keeps intents ordinary
  owned rows rather than carving them an exemption, which means storage
  accounting and row ownership work on them unchanged."
  [m]
  [(merge {:db/id "intent"} m)])

(defn- conn! [ks]
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (let [c (d/connect cfg)]
      (d/transact c account/schema)
      (d/transact c block/schema)
      (d/transact c staking/schema)
      (d/transact c (vec (for [k ks]
                           {account/key-attr (ns-of k)
                            :urd.account/genesis (pr-str (:genesis k))
                            :urd.account/balance 10000000
                            :urd.account/nonce 0})))
      c)))

(defn- block! [conn policy h txs]
  (block/apply-block conn policy {:height h :time (* h 1000) :commit {} :txs txs}))

(def ^:private policy {:chain chain :epoch-length 5})

(defn- create-validator-tx [k nonce]
  (envelope k nonce (intent {:urd.stake.intent/op :create-validator
                             :urd.stake.intent/validator (ns-of k)
                             :urd.stake.intent/commission-num 1
                             :urd.stake.intent/commission-den 10})))

(defn- delegate-tx [k nonce v amount]
  (envelope k nonce (intent {:urd.stake.intent/op :delegate
                             :urd.stake.intent/validator v
                             :urd.stake.intent/amount amount})))

;; ============================================================
;; The happy path
;; ============================================================

(deftest a-signed-transaction-creates-a-validator
  (let [alice (kp)
        conn (conn! [alice])
        b (block! conn policy 1 [(create-validator-tx alice 1)])]
    (is (= [{:ok? true}] (mapv #(select-keys % [:ok?]) (:results b)))
        "the transaction itself was admitted")
    (is (true? (:ok? (first (:intents b)))))
    (is (contains? (:validators (:stake b)) (ns-of alice)))
    (testing "and the commission survives as an exact rational. datahike has
              no ratio type, so it travels as a numerator and a denominator --
              which is also the only form that can reach a digest, since
              `hasch` has no coercion for a Ratio."
      (is (= (r/of 1 10) (get-in (:stake b) [:validators (ns-of alice) :commission]))))))

(deftest delegating-moves-tokens-out-of-the-account
  (let [alice (kp) bob (kp)
        conn (conn! [alice bob])
        _ (block! conn policy 1 [(create-validator-tx alice 1)])
        before (:balance (account/account @conn (ns-of bob)))
        b (block! conn policy 2 [(delegate-tx bob 1 (ns-of alice) 3000000)])
        after (:balance (account/account @conn (ns-of bob)))]
    (is (true? (:ok? (first (:intents b)))))
    (is (= 3000000 (get-in (:stake b) [:validators (ns-of alice) :tokens])))
    (is (contains? (:delegations (:stake b)) [(ns-of bob) (ns-of alice)])
        "and the delegation is keyed by the delegator's ACCOUNT namespace --
         you need an account to hold the tokens, so keying by it is free")
    (testing "the balance fell by the stake AND the fee, not one or the other"
      (is (< 3000000 (- before after)))
      (is (> 3010000 (- before after))))))

(deftest undelegating-does-not-return-the-tokens-yet
  (let [alice (kp) bob (kp)
        conn (conn! [alice bob])
        _ (block! conn policy 1 [(create-validator-tx alice 1)])
        _ (block! conn policy 2 [(delegate-tx bob 1 (ns-of alice) 3000000)])
        mid (:balance (account/account @conn (ns-of bob)))
        b (block! conn policy 3
                  [(envelope bob 2 (intent {:urd.stake.intent/op :undelegate
                                            :urd.stake.intent/validator (ns-of alice)
                                            :urd.stake.intent/amount 1000000}))])
        after (:balance (account/account @conn (ns-of bob)))]
    (is (true? (:ok? (first (:intents b)))))
    (is (= 2000000 (get-in (:stake b) [:validators (ns-of alice) :tokens])))
    (is (contains? (:unbonding (:stake b)) [(ns-of bob) (ns-of alice)]))
    (testing "nothing is credited. The unbonding window is the whole reason
              retroactive slashing has anything left to slash -- crediting on
              request would let a validator equivocate and its delegators walk
              before the evidence arrived."
      (is (> mid after) "only the fee moved, and it moved down"))))

;; ============================================================
;; Refusals
;; ============================================================

(deftest an-intent-cannot-do-what-the-sender-could-not
  (let [alice (kp) bob (kp) mallory (kp)
        conn (conn! [alice bob mallory])
        _ (block! conn policy 1 [(create-validator-tx alice 1)])]

    (testing "a validator can only be created in your OWN namespace. Otherwise
              anyone could squat every operator id before its owner arrived."
      (let [b (block! conn policy 2
                      [(envelope mallory 1
                                 (intent {:urd.stake.intent/op :create-validator
                                          :urd.stake.intent/validator (ns-of bob)
                                          :urd.stake.intent/commission-num 1
                                          :urd.stake.intent/commission-den 10}))])]
        (is (= :not-your-namespace (:reason (first (:intents b)))))
        (is (not (contains? (:validators (:stake b)) (ns-of bob))))))

    (testing "you cannot delegate what you do not have"
      (let [b (block! conn policy 3 [(delegate-tx mallory 2 (ns-of alice) 999999999)])]
        (is (= :insufficient-balance (:reason (first (:intents b)))))))

    (testing "nor to a validator that does not exist"
      (let [b (block! conn policy 4 [(delegate-tx mallory 3 (ns-of bob) 1000)])]
        (is (= :no-such-validator (:reason (first (:intents b)))))))

    (testing "nor undelegate a delegation you never made"
      (let [b (block! conn policy 6
                      [(envelope mallory 4
                                 (intent {:urd.stake.intent/op :undelegate
                                          :urd.stake.intent/validator (ns-of alice)
                                          :urd.stake.intent/amount 1000}))])]
        (is (= :no-delegation (:reason (first (:intents b)))))))

    (testing "and an unknown op is refused rather than ignored"
      (let [b (block! conn policy 7
                      [(envelope mallory 5
                                 (intent {:urd.stake.intent/op :drain-the-treasury
                                          :urd.stake.intent/validator (ns-of alice)
                                          :urd.stake.intent/amount 1000}))])]
        (is (= :unknown-op (:reason (first (:intents b)))))))))

(deftest a-refused-intent-still-pays-and-does-not-halt-the-block
  (testing "an intent arrives over the wire, so a bad one is an ordinary
            refusal. `stake/undelegate` THROWS on more shares than are held --
            correct there, it is a programming error -- and a block that could
            be halted by one bad intent would be a denial of service anyone
            could buy for the price of a transaction."
    (let [alice (kp) mallory (kp)
          conn (conn! [alice mallory])
          _ (block! conn policy 1 [(create-validator-tx alice 1)])
          before (:balance (account/account @conn (ns-of mallory)))
          b (block! conn policy 2
                    [(envelope mallory 1
                               (intent {:urd.stake.intent/op :undelegate
                                        :urd.stake.intent/validator (ns-of alice)
                                        :urd.stake.intent/amount 999999999}))
                     ;; A well-formed intent AFTER the bad one, which must
                     ;; still be applied.
                     (delegate-tx mallory 2 (ns-of alice) 1000)])
          after (:balance (account/account @conn (ns-of mallory)))]
      (is (= [:no-delegation nil] (mapv :reason (:intents b))))
      (is (= [false true] (mapv :ok? (:intents b))))
      (is (< after before) "and the refused sender was charged"))))

(deftest intents-in-one-block-see-each-others-spending
  (testing "the balance a later intent is checked against must include what an
            earlier one already spent, or the same tokens delegate twice."
    (let [alice (kp) bob (kp)
          conn (conn! [alice bob])
          _ (block! conn policy 1 [(create-validator-tx alice 1)])
          b (block! conn policy 2
                    [(delegate-tx bob 1 (ns-of alice) 6000000)
                     (delegate-tx bob 2 (ns-of alice) 6000000)])]
      (is (= [true false] (mapv :ok? (:intents b))))
      (is (= :insufficient-balance (:reason (second (:intents b)))))
      (is (= 6000000 (get-in (:stake b) [:validators (ns-of alice) :tokens]))
          "exactly one of the two landed"))))

;; ============================================================
;; Epochs
;; ============================================================

(deftest set-changes-wait-for-the-epoch-boundary
  (testing "round-robin's proposer is (mod height (count validators)) over the
            sorted ids, so every set change reindexes the rotation. Once
            staking is reachable from a transaction that index is something an
            attacker can churn on demand, which is what the epoch bounds."
    (let [alice (kp) bob (kp)
          conn (conn! [alice bob])
          _ (block! conn policy 1 [(create-validator-tx alice 1)])
          b2 (block! conn policy 2 [(delegate-tx bob 1 (ns-of alice) 3000000)])
          b3 (block! conn policy 3 [])
          b4 (block! conn policy 4 [])
          b5 (block! conn policy 5 [])]
      (is (= [] (:updates b2)) "bonded, but consensus is not told yet")
      (is (= [] (:updates b3)))
      (is (= [] (:updates b4)))
      (is (seq (:updates b5)) "and told at the boundary")
      (is (= #{(ns-of alice)} (set (map :id (:updates b5))))))))

(deftest an-epoch-length-of-one-is-the-old-behaviour
  (testing "so the epoch is a parameter rather than a new mode -- ADR-039
            makes the same point, that immediate execution is the special case
            where an epoch is one block."
    (let [alice (kp) bob (kp)
          conn (conn! [alice bob])
          p {:chain chain :epoch-length 1}
          _ (block! conn p 1 [(create-validator-tx alice 1)])
          b (block! conn p 2 [(delegate-tx bob 1 (ns-of alice) 3000000)])]
      (is (seq (:updates b)) "reported the same block it happened"))))

(deftest jailing-does-not-wait-for-the-epoch
  (testing "the other half of the trade. ADR-039 names this cost explicitly: a
            jailed validator held in the set keeps taking proposer turns it
            will not answer, and the mechanism exists to remove a validator
            that is hurting liveness NOW. So economic churn waits and provable
            absence does not."
    (let [alice (kp) bob (kp)
          conn (conn! [alice bob])
          params (assoc stake/default-params
                        :liveness {:signed-blocks-window 8
                                   :min-signed-per-window (r/of 1 2)
                                   :downtime-jail-duration 600000})
          p {:chain chain :epoch-length 1000 :stake-params params}
          _ (block! conn p 1 [(create-validator-tx alice 1) (create-validator-tx bob 1)])
          _ (block! conn p 2 [(delegate-tx alice 2 (ns-of alice) 5000000)])
          ;; Force the set to be announced once, so `:last-set` has a baseline
          ;; that jailing can then diff against.
          _ (block/apply-block conn (assoc p :epoch-length 1)
                               {:height 3 :time 3000 :commit {} :txs []})
          absent (fn [h] (block/apply-block
                          conn p {:height h :time (* h 1000)
                                  :commit {(ns-of alice) {:power 5 :vote :absent}}
                                  :txs (if (= h 4) [(delegate-tx bob 2 (ns-of bob) 3000000)] [])}))
          ;; Heights 4..59, none of which is a multiple of the 1000-block
          ;; epoch, so nothing here reaches consensus by the ordinary route.
          run (mapv absent (range 4 60))
          final (last run)
          removals (filterv (fn [b] (and (seq (:updates b))
                                         (every? (comp zero? :power) (:updates b))))
                            run)]
      (is (get-in (:stake final) [:validators (ns-of alice) :jailed?])
          "the ledger jailed it")
      (is (= [{:id (ns-of bob) :power 3}] (:updates (block! conn (assoc p :epoch-length 60) 60 []))))
      (is (= 1 (count removals))
          "and the removal reached consensus without waiting for the epoch --
           exactly once, because `commit-set` advances the baseline when it is
           announced, so it is not re-announced every block afterwards")
      (is (= [{:id (ns-of alice) :power 0}] (:updates (first removals)))))))

;; ============================================================
;; Regression
;; ============================================================

(deftest delegating-after-a-reload-works
  (testing "a validator created in one block and delegated to in a LATER one
            crosses the save/load boundary between them. `:cum-ratio` is a
            java.math.BigInteger, which prints as `0` and reads back as a
            Long -- unlike clojure.lang.BigInt, which prints `0N` -- so the
            typed `.add` in `increment-period` threw
            `Long cannot be cast to BigInteger` on the first such delegation.

            Nothing caught it because nothing used to change a delegation
            after a reload: genesis built its validators and delegations in
            one in-memory state and saved once. Staking intents make this the
            normal case."
    (let [alice (kp) bob (kp)
          conn (conn! [alice bob])
          _ (block! conn policy 1 [(create-validator-tx alice 1)])
          b (block! conn policy 2 [(delegate-tx bob 1 (ns-of alice) 3000000)])]
      (is (true? (:ok? (first (:intents b))))
          "the delegation must not be refused by a swallowed cast exception")
      (is (= 3000000 (get-in (:stake b) [:validators (ns-of alice) :tokens]))))))

(deftest a-sender-cannot-write-protocol-stake-state-directly
  (testing "the intent namespace is a REQUEST channel and nothing more. Its
            neighbour `urd.stake` is protocol state, refused to every sender,
            and the two are told apart by an exact namespace match -- so
            `urd.stake.intent` being writable must not make `urd.stake` so."
    (let [alice (kp)
          conn (conn! [alice])
          b (block! conn policy 1
                    [(envelope alice 1 [{:db/id "x" :urd.stake/power 999999}])])]
      (is (= :out-of-scope (:reason (first (:results b)))))
      (is (= [:protocol-attribute]
             (mapv :reason (:violations (first (:results b)))))))))

(deftest unbonding-pays-the-delegator-once
  (let [alice (kp) bob (kp) c (conn! [alice bob])
        p (assoc policy :stake-params (assoc stake/default-params :unbonding-time 2000 :max-evidence-age 1000))
        v (ns-of alice)
        balance #(:balance (account/account @c (ns-of bob)))]
    (block! c p 1 [(create-validator-tx alice 1) (delegate-tx bob 1 v 3000000)])
    (let [result (block! c p 2 [(envelope bob 2 (intent {:urd.stake.intent/op :undelegate
                                                         :urd.stake.intent/validator v
                                                         :urd.stake.intent/amount 3000000}))])
          prior (balance)]
      (is (:ok? (first (:intents result))))
      (block! c p 3 [])
      (is (= prior (balance)))
      (block! c p 4 [])
      (is (= (+ prior 3000000) (balance)))
      (block! c p 5 [])
      (is (= (+ prior 3000000) (balance))))))

(deftest rewards-and-commission-reach-only-their-beneficiaries
  (let [alice (kp) bob (kp) c (conn! [alice bob]) v (ns-of alice)
        action (fn [id nonce op] (envelope id nonce (intent {:urd.stake.intent/op op
                                                             :urd.stake.intent/validator v})))
        balance (fn [id] (:balance (account/account @c (ns-of id))))]
    (block! c policy 1 [(create-validator-tx alice 1) (delegate-tx bob 1 v 3000000)])
    (block/apply-block c policy {:height 2 :time 2000 :commit {v {:power 3 :vote :commit}} :txs []})
    (let [a (balance alice) b (balance bob)
          out (block! c policy 3 [(action bob 2 :withdraw-commission)
                                  (action alice 2 :withdraw-commission) (action bob 3 :withdraw-rewards)])
          [bad commission rewards] (:intents out)
          [f1 f2 f3] (map :fee (:results out))]
      (is (= :not-your-namespace (:reason bad)))
      (is (:ok? commission))
      (is (:ok? rewards))
      (is (> (balance alice) (- a f2)))
      (is (> (balance bob) (- b f1 f3)))
      (is (zero? (get-in out [:stake :validators v :commission-pool])))
      (is (zero? (:difference (block/reconcile-supply @c 20000000)))))))

(deftest open-account-funding-and-key-registration
  (let [alice (kp) bob (kp) voter (<!! (attest/generate-keypair))
        conn (conn! [alice]) strict (assoc policy :require-consensus-key? true)
        fund (fn [n amount] (client/fund-account alice chain n (:genesis bob) amount))
        registration (client/register-validator bob chain 1 voter 0 1)
        form (first (:tx-data registration))]
    (try
      (let [b (block! conn strict 1 [(fund 1 1) (fund 2 6000000) (fund 3 20000000)])]
        (is (= [true true false] (mapv :ok? (:intents b))))
        (is (= :insufficient-balance (:reason (last (:intents b)))))
        (is (= 6000001 (:balance (account/account @conn (:ns bob))))))
      (let [bad-chain (first (:tx-data (client/register-validator bob :another-chain 1 voter 0 1)))
            foreign (assoc form :urd.stake.intent/validator (:ns alice))
            stolen (assoc foreign :urd.stake.intent/validator (:ns bob)
                          :urd.stake.intent/key-proof
                          (:urd.stake.intent/key-proof (first (:tx-data (client/register-validator alice chain 1 voter 0 1)))))
            cases [(dissoc form :urd.stake.intent/key-proof) bad-chain foreign stolen form form]
            blocks (mapv (fn [nonce intent]
                           (block! conn strict (inc nonce) [(client/sign-write bob chain nonce [intent])]))
                         (range 1 7) cases)]
        (is (= [:invalid-consensus-key :invalid-consensus-key :not-your-namespace
                :invalid-consensus-key nil :validator-exists]
               (mapv #(get-in % [:intents 0 :reason]) blocks))
            (pr-str (mapv :results blocks)))
        (is (= (:urd.stake.intent/consensus-key form)
               (get-in (last blocks) [:stake :validators (:ns bob) :consensus-key]))))
      (finally (d/release conn)))))
