(ns skuld.attack-test
  "The exploits an adversarial review demonstrated against this boundary.

  Every test here failed — as in, the attack SUCCEEDED — against the code as
  first written. They are kept as attacks rather than rewritten as unit tests
  because the property each one pins is 'this specific thing cannot be done',
  and the cheapest way to be wrong about that is to test the mechanism you
  built instead of the one the attacker uses."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ident :as ident]
            [skuld.ledger.ownership :as own]
            [skuld.boundary :as boundary]))

(def ^:private chain :attack-test)

(defn- kp [] (ident/identity!))
(defn- hex [k] (:ns k))

(defn- envelope [k nonce tx]
  (let [sig (<!! (sign/sign (:private k) (authz/tx-digest chain (hex k) nonce tx)))]
    {:chain chain :sender (hex k) :public-key (:public k)
     :signature (crypto/bytes->base64 sig) :nonce nonce :tx-data tx}))

(defn- world []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :read :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)
        a (kp) b (kp)]
    (d/transact c account/schema)
    (d/transact c [{account/key-attr (hex a) :urd.account/genesis (pr-str (:genesis a)) :urd.account/balance 1000000 :urd.account/nonce 0}
                   {account/key-attr (hex b) :urd.account/genesis (pr-str (:genesis b)) :urd.account/balance 1000000 :urd.account/nonce 0}])
    {:conn c :alice a :bob b}))

(defn- try! [conn k nonce tx]
  (let [r (boundary/admit conn {:chain chain} (envelope k nonce tx))]
    (when (seq (:apply r)) (d/transact conn (:apply r)))
    r))

(declare supply)

(defn- accounted
  "Tokens in accounts PLUS fees recorded and awaiting distribution.

  The fee alone is not a leak: a refused transaction is still charged, and the
  charge sits on the transaction entity until distribution credits it. Summing
  balances only would read that as destroyed value and make every refusal look
  like a bug."
  [conn]
  (+ (supply conn) (:total (account/collected-fees @conn 0))))

(defn- supply
  "Total tokens across all accounts.

  Binds the ENTITY as well as the balance: `d/q` returns a set, so two
  accounts holding the same amount collapse into one row and the total is
  silently wrong. That bit this very test before it bit anything else."
  [conn]
  (reduce + 0 (map second (d/q '[:find ?e ?b :where [?e :urd.account/balance ?b]] @conn))))

;; ============================================================================

(deftest a-key-cannot-mint-itself-an-account
  (testing "`:urd.account/balance` is an ordinary system attribute; a NEW row
            declaring `:urd/owner` = sender is writable, and `stamp` supplies
            that declaration automatically. Any funded key could therefore
            create an account with any balance it liked. Measured before the
            fix: total supply 2,000,000 -> 1,000,001,998,356."
    (let [{:keys [conn alice]} (world)
          before (accounted conn)
          r (try! conn alice 1 [{:db/id -1
                                 account/key-attr "mallory"
                                 :urd.account/balance 999999999999}])]
      (is (false? (:ok? r)) (pr-str r))
      (is (= before (accounted conn)) "nothing minted"))))

(deftest a-key-cannot-forge-a-fee
  (testing "`collected-fees` summed any `:urd/fee` datom, so planting one on a
            row you own — or on an unallocated id above the transaction
            watermark — minted money at distribution. 999,999,999 credited for
            a fee of 1,375."
    (let [{:keys [conn alice]} (world)
          r (try! conn alice 1 [{:db/id -1 :urd/fee 999999999}])]
      (is (false? (:ok? r)) (pr-str r))
      (is (= 1 (:transactions (account/collected-fees @conn 0)))
          "only the real transaction counted")
      (is (< (:total (account/collected-fees @conn 0)) 100000)
          "and its total is an actual fee, not a forged one"))))

(deftest the-transaction-entity-is-not-a-loophole
  (testing "exempting the tx entity from ownership wholesale was an
            unconditional bypass: the sender controls what lands there,
            through all four tx aliases AND through vector forms `stamp` never
            inspects. Accounts were minted and invariants registered on it."
    (let [{:keys [conn alice]} (world)
          before (accounted conn)]
      (doseq [alias own/tx-entity-ids]
        (let [r (try! conn alice 1 [{:db/id alias
                                     account/key-attr "mallory"
                                     :urd.account/balance 123456789}])]
          (is (false? (:ok? r)) (str "minted via alias " (pr-str alias)))))
      (is (= before (accounted conn))))))

(deftest a-key-cannot-install-schema
  (testing "schema entities are new rows, so `stamp` handed the sender
            ownership of them — including attributes inside ANOTHER key's
            namespace, whose valueType, uniqueness and `:db/isComponent` they
            then permanently controlled."
    (let [{:keys [conn alice bob]} (world)
          r (try! conn alice 1 [{:db/ident (keyword (hex bob) "planted")
                                 :db/valueType :db.type/ref
                                 :db/cardinality :db.cardinality/one
                                 :db/isComponent true}])]
      (is (false? (:ok? r)) (pr-str r)))))

(deftest an-unsigned-transaction-is-refused
  (testing "the composed boundary verified NO signature — its docstring
            diagram began with `signature` and nothing called `authz`. Anyone
            could spend anyone's balance."
    (let [{:keys [conn alice bob]} (world)
          ;; bob's key, but claiming to be alice
          forged (assoc (envelope bob 1 [{:db/id -1 :x/y "z"}]) :sender (hex alice))
          r (boundary/admit conn {:chain chain} forged)]
      (is (false? (:ok? r)))
      (is (= :sender-key-mismatch (:reason r)))
      (is (zero? (:fee r)) "and a forgery names no account we can debit"))))

(deftest policy-cannot-be-supplied-by-the-sender
  (testing "`:system-writers` and `:schedule` were destructured from the same
            map that carried the signature, and the signature covers only
            {:chain :sender :nonce :tx-data}. A sender could declare itself a
            system writer and price its own transaction at zero."
    (let [{:keys [conn alice]} (world)
          tx [{:db/id -1 (keyword (hex alice) "note") "hi"}]
          free (assoc (envelope alice 1 tx)
                      :schedule {:base 0 :datom-added 0 :datom-retracted 0 :byte 0}
                      :system-writers #{(hex alice)})
          r (boundary/admit conn {:chain chain} free)]
      (is (true? (:ok? r)))
      (is (pos? (:fee r)) "priced by node policy, not by the sender"))))

(deftest a-transaction-signed-for-another-chain-is-refused
  (testing "`:chain` is signed, but taking it from the same envelope means an
            attacker signs for whatever chain they declare, and the domain
            separation evaporates."
    (let [{:keys [conn alice]} (world)
          other (let [tx [{:db/id -1 :x/y "z"}]
                      sig (<!! (sign/sign (:private alice)
                                          (authz/tx-digest :some-other-chain (hex alice) 1 tx)))]
                  {:chain :some-other-chain :sender (hex alice) :public-key (:public alice)
                   :signature (crypto/bytes->base64 sig) :nonce 1 :tx-data tx})
          r (boundary/admit conn {:chain chain} other)]
      (is (false? (:ok? r)))
      (is (= :wrong-chain (:reason r))))))

(deftest an-invariant-query-cannot-execute-arbitrary-code
  (testing "THE critical one. `:invariant/query` is attacker-supplied, read
            with `edn/read-string` and handed to `d/q`, which resolves
            namespaced function symbols — so the body was arbitrary Clojure
            running on every validator. kontor validates queries at
            registration inside `assert-invariants`; correcting the dispatch
            meant calling `invariant-holds?` directly, which skipped the
            validation with it.

            Registered on `:urd/sender` — stamped on EVERY transaction — it
            ran on every validator on every transaction for a one-time fee."
    (let [{:keys [conn alice]} (world)
          marker (str "/tmp/urd-rce-canary-" (random-uuid))
          payload (pr-str (list :find '?x :in '$before '$after '$empty+datoms '$datoms
                                :where [(list 'clojure.core/spit marker "pwned") '?x]))
          r (try! conn alice 1 [{:db/id -1
                                 :invariant/rule :urd/sender
                                 :invariant/query payload}])]
      (is (false? (:ok? r)) "registration refused")
      (is (not (.exists (java.io.File. marker))) "and nothing executed"))))

;; ============================================================
;; The stake projection is protocol state
;; ============================================================

(deftest the-stake-projection-is-not-writable
  (testing "`protocol-attribute?` used to test EXACT namespace strings, and the
            set contained `urd.stake`. The projection is stored under
            `urd.stake.validator` / `urd.stake.delegation` / `urd.stake.unbonding`
            -- none of which equals `urd.stake` -- so none of it was protected.

            Any funded account could write itself a bonded validator with
            arbitrary voting power and join the consensus set at the next epoch
            boundary; or write shares against zero tokens and halt every node
            on `conservation/assert!`, permanently, since the datom persists
            and replays on restart; or squat a victim's validator id, which is
            `:db.unique/identity`.

            The check is now on namespace ROOTS, so a new namespace beneath one
            of them is protected the day it is added rather than the day
            somebody remembers to add it to a list."
    (let [{:keys [conn alice]} (world)
          ;; A refusal still transacts the fee and the nonce bump, so each
          ;; attempt needs the next nonce -- that is the point of charging for
          ;; a refusal at all.
          n (atom 0)
          try-write (fn [tx] (:reason (try! conn alice (swap! n inc) tx)))]

      (testing "a validator row"
        (is (= :out-of-scope
               (try-write [{:db/id "x"
                            :urd.stake.validator/id "\"evil\""
                            :urd.stake.validator/tokens 999999999
                            :urd.stake.validator/shares (bigint 0)
                            :urd.stake.validator/status :bonded
                            :urd.stake.validator/jailed? false
                            :urd.stake.validator/internal "{:rest {}}"}]))))

      (testing "a delegation row"
        (is (= :out-of-scope
               (try-write [{:db/id "x"
                            :urd.stake.delegation/id "[\"a\" \"b\"]"
                            :urd.stake.delegation/shares (bigint 5)}]))))

      (testing "an unbonding row"
        (is (= :out-of-scope
               (try-write [{:db/id "x"
                            :urd.stake.unbonding/id "[\"a\" \"b\"]"
                            :urd.stake.unbonding/entries "[]"}]))))

      (testing "the queryable power projection"
        (is (= :out-of-scope
               (try-write [{:db/id "x" :urd.stake/validator "evil"
                            :urd.stake/power 999}]))))

      (testing "and a rule set, whose immutability the invariant digest
                argument depends on -- `deploy` says an attacker who could edit
                a rule set could silently change what somebody else's guard
                means"
        (is (= :out-of-scope
               (try-write [{:db/id "x" :rules/address (random-uuid)
                            :rules/program "[[(evil ?x)]]"}]))))

      (testing "while a staking INTENT is still writable, which is the one
                exception and the reason the exact-match rule looked right"
        (is (not= :out-of-scope
                  (try-write [{:db/id "x"
                               :urd.stake.intent/op :delegate
                               :urd.stake.intent/validator "somebody"
                               :urd.stake.intent/amount 1}])))))))
