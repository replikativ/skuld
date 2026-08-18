(ns skuld.ledger.authz-test
  "The transaction boundary.

  Two of these tests exist because the OBVIOUS implementation of \"a
  transaction cannot write another user's data\" -- walk the submitted tx-data
  and look at the attributes it names -- is bypassable. Both bypasses are
  written here as transactions that name no attribute of the victim's and
  destroy or forge their data anyway. They are the reason `admit` reads
  produced datoms rather than submitted forms."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [kabel.identity :as kid]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.cost :as cost]))

(def ^:private chain :urd-test-chain)

(defn- keypair
  "A test identity. `:public`/`:private` are the OPERATIONAL keypair; `:ns` is
  the namespace derived from the genesis, not from the key."
  []
  (let [id (<!! (kid/generate-identity))]
    {:genesis (:genesis id)
     :ns (authz/namespace-for (:genesis id))
     :public (get-in id [:operational :public])
     :private (get-in id [:operational :private])}))

(defn- fresh-db []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :read :keep-history? false}]
    (d/create-database cfg)
    (d/connect cfg)))

(defn- schema-db
  "A database with `:schema-flexibility :write`, which the cascade and
  transaction-function cases need: `:db/isComponent` is only meaningful on a
  declared attribute."
  []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (d/connect cfg)))

(defn- signed
  "A transaction signed by `kp`, in the shape `admit` expects."
  [kp tx-data & {:keys [nonce] :or {nonce 1}}]
  (let [pk  (:public kp)
        sig (<!! (sign/sign (:private kp)
                            (authz/tx-digest chain (:ns kp) nonce tx-data)))]
    {:chain chain :sender (:ns kp) :genesis (:genesis kp)
     :public-key pk :signature (crypto/bytes->base64 sig)
     :nonce nonce :tx-data tx-data}))

(defn- attr-of [kp n] (keyword (:ns kp) n))

;; ============================================================================
;; The namespace is a capability, not a label
;; ============================================================================

(deftest a-key-owns-exactly-its-own-hex-namespace
  (testing "the whole 32 bytes, and hex. A truncated namespace would be a
            capability anyone could grind: 10 hex characters is 40 bits, and
            finding a second key with a chosen 40-bit prefix is hours of
            ordinary compute aimed at one victim."
    (let [kp (keypair)
          ns* (:ns kp)]
      (is (= 64 (count ns*)))
      (is (authz/key-namespace? ns*))
      (is (re-matches #"[0-9a-f]{64}" ns*))
      (is (not (authz/key-namespace? (subs ns* 0 10)))
          "a prefix is NOT a key namespace, so it can never be mistaken for one")
      (is (authz/system-attribute? :db/ident))
      (is (authz/system-attribute? :kontor.account/path))
      (is (not (authz/system-attribute? (attr-of kp "first-name")))))))

(deftest a-hex-namespace-cannot-collide-with-a-system-one
  (testing "why the split needs no registry. System attributes are alphabetic
            and key namespaces are 64 hex characters, so no key can ever name
            a system attribute however it is constructed."
    (let [kp (keypair)]
      (is (not= (:ns kp) "db"))
      (is (not (authz/key-namespace? "kontor.account")))
      (is (not (authz/key-namespace? (apply str (repeat 64 "z"))))
          "64 characters is not enough -- it must be hex"))))

;; ============================================================================
;; Authorship
;; ============================================================================

(deftest an-unsigned-transaction-is-refused-and-charged-nothing
  (testing "charged NOTHING, unlike every other refusal. The base fee exists so
            a refused transaction cannot be retried for free -- but a bad
            signature names no account we can debit, so charging it would take
            a fee from whoever the forger claimed to be."
    (let [conn (fresh-db)
          kp   (keypair)
          tx   [{:db/id -1 (attr-of kp "first-name") "ada"}]
          bad  (assoc (signed kp tx) :signature (crypto/bytes->base64 (byte-array 64)))
          r    (<!! (authz/admit @conn bad))]
      (is (false? (:ok? r)))
      (is (= :bad-signature (:reason r)))
      (is (zero? (:cost r))))))

(deftest a-malformed-signature-does-not-authenticate
  (testing "geheimnis puts an ExceptionInfo ON the channel rather than
            throwing, and an exception object is truthy -- so a `when` on the
            raw result admits garbage. `:sig \"\"` is the cheapest possible
            forgery and must fail."
    (let [conn (fresh-db)
          kp   (keypair)
          tx   [{:db/id -1 (attr-of kp "first-name") "ada"}]]
      (doseq [junk ["" "!!!not-base64!!!" "AAAA"]]
        (let [r (<!! (authz/admit @conn (assoc (signed kp tx) :signature junk)))]
          (is (false? (:ok? r)) (str "admitted signature " (pr-str junk)))
          (is (= :bad-signature (:reason r))))))))

(deftest a-signature-does-not-transfer-to-another-chain
  (testing "domain separation. Without `:chain` in the digest, a transaction
            signed on a testnet is a valid transaction on mainnet."
    (let [conn (fresh-db)
          kp   (keypair)
          tx   [{:db/id -1 (attr-of kp "first-name") "ada"}]
          env  (signed kp tx)
          r    (<!! (authz/admit @conn (assoc env :chain :a-different-chain)))]
      (is (false? (:ok? r)))
      (is (= :bad-signature (:reason r))))))

(deftest a-properly-signed-transaction-in-its-own-namespace-is-admitted
  (testing "the happy path, and the precondition for every refusal test below:
            if this did not pass, they would all pass for the wrong reason."
    (let [conn (fresh-db)
          kp   (keypair)
          tx   [{:db/id -1 (attr-of kp "first-name") "ada"}]
          r    (<!! (authz/admit @conn (signed kp tx)))]
      (is (true? (:ok? r)))
      (is (= (:ns kp) (:sender r)))
      (is (pos? (:cost r)))
      (is (= 1 (:datoms r))))))

;; ============================================================================
;; Scope
;; ============================================================================

(deftest a-transaction-cannot-write-another-users-attribute
  (testing "the rule, in its simplest form."
    (let [conn   (fresh-db)
          alice  (keypair)
          bob    (keypair)
          tx     [{:db/id -1 (attr-of bob "first-name") "not-mine"}]
          r      (<!! (authz/admit @conn (signed alice tx)))]
      (is (false? (:ok? r)))
      (is (= :out-of-scope (:reason r)))
      (is (= [(attr-of bob "first-name")] (mapv :attr (:violations r))))
      (is (= :other-users-namespace (:reason (first (:violations r)))))
      (is (pos? (:cost r)) "refused, and still charged"))))

(deftest retract-entity-cannot-launder-a-write-to-another-users-data
  (testing "BYPASS 1. `[:db/retractEntity e]` names no attribute at all, so a
            check over submitted forms sees nothing to object to -- and it
            produces one retraction per attribute the entity holds, including
            every other user's.

            The entity here carries an attribute from each of two users. Alice
            retracting it destroys Bob's datom, and the submitted form is
            three tokens long."
    (let [conn  (fresh-db)
          alice (keypair)
          bob   (keypair)]
      (d/transact conn {:tx-data [{:db/id -1
                                   (attr-of alice "first-name") "ada"
                                   (attr-of bob "first-name")   "bob"}]})
      (let [e (ffirst (d/q [:find '?e :where ['?e (attr-of bob "first-name") "bob"]]
                           @conn))
            r (<!! (authz/admit @conn (signed alice [[:db/retractEntity e]])))]
        (is (false? (:ok? r))
            "a form naming no attribute still destroyed another user's datom")
        (is (= :out-of-scope (:reason r)))
        (is (= [(attr-of bob "first-name")] (mapv :attr (:violations r)))
            "and the refusal names exactly Bob's attribute, not Alice's")
        (is (every? false? (map :added? (:violations r)))
            "the offending datoms are RETRACTIONS -- the destructive direction")))))

(deftest a-component-cascade-cannot-launder-a-write-to-another-users-data
  (testing "BYPASS 2, and the sharper one. `:db/isComponent` makes
            `:db/retractEntity` CASCADE, so retracting an entity destroys
            datoms on OTHER entities.

            Alice retracts an entity she owns outright. The submitted form
            names one entity id and no attribute; the cascade reaches her
            child entity and retracts Bob's datom there. Unlike the previous
            test she never names anything of Bob's, not even the entity his
            data lives on -- so no amount of inspecting the submitted
            transaction could reveal it. Only the produced datoms do.

            Measured: the expansion is
              [:alice/child 4 false] [:alice/name \"ada\" false]
              [:bob/secret \"bobs-data\" false]"
    (let [conn     (schema-db)
          alice    (keypair)
          bob      (keypair)
          child    (attr-of alice "child")
          name*    (attr-of alice "name")
          secret   (attr-of bob "secret")]
      (d/transact conn {:tx-data [{:db/ident child
                                   :db/valueType :db.type/ref
                                   :db/cardinality :db.cardinality/one
                                   :db/isComponent true}
                                  {:db/ident name*
                                   :db/valueType :db.type/string
                                   :db/cardinality :db.cardinality/one}
                                  {:db/ident secret
                                   :db/valueType :db.type/string
                                   :db/cardinality :db.cardinality/one}]})
      (d/transact conn {:tx-data [{:db/id -1 secret "bobs-data"}
                                  {:db/id -2 name* "ada" child -1}]})
      (let [parent (ffirst (d/q [:find '?e :where ['?e name* "ada"]] @conn))
            r      (<!! (authz/admit @conn (signed alice [[:db/retractEntity parent]])))]
        (is (false? (:ok? r))
            "retracting her OWN entity destroyed Bob's datom on another entity")
        (is (= :out-of-scope (:reason r)))
        (is (= [secret] (mapv :attr (:violations r)))
            "the refusal names Bob's attribute -- which appears nowhere in the
             submitted form, on no entity Alice mentioned")))))

(deftest stored-transaction-functions-are-currently-unreachable-in-datahike
  (testing "the bypass I expected to be the dangerous one, recorded as NOT
            reachable so nobody re-derives the threat model from the call site
            alone.

            `datahike.db.transaction` resolves `[:my/fn args]` by looking up
            `:db/fn` on the entity `:my/fn` names (transaction.cljc:1415), so
            the machinery reads as present. But `:db/fn` is defined in no
            schema anywhere in datahike -- it occurs at that call site and
            nowhere else -- and it cannot be added: under
            `:schema-flexibility :write` installing it fails with `Bad entity
            attribute :db/fn ... not defined in current schema`, and defining
            it fails with `Using namespace 'db' for attribute identifiers is
            not allowed`.

            So arbitrary tx-data expansion is not currently an attack surface
            here. If datahike ever completes the feature it becomes one
            immediately, and `admit` already covers it: the check reads
            produced datoms, which is what an expansion produces.

            An INLINE `[:db.fn/call (fn ...)]` is separately impossible over
            the wire -- the digest is `hasch/edn-hash` over the tx-data and a
            function object is not EDN, so such a transaction cannot be
            signed at all."
    (let [conn (schema-db)]
      (is (thrown? Exception
                   (d/transact conn {:tx-data [{:db/ident :db/fn
                                                :db/valueType :db.type/value
                                                :db/cardinality :db.cardinality/one}]}))
          "`:db/fn` cannot be defined: the `db` namespace is reserved")
      (is (thrown? Exception
                   (d/transact conn {:tx-data [{:db/ident :evil/forge
                                                :db/fn (fn [_db v] [v])}]}))
          "and cannot be used undefined under :schema-flexibility :write"))))

(deftest annotating-another-users-entity-is-allowed
  (testing "the deliberate consequence of scoping per ATTRIBUTE rather than
            per entity: an entity carries attributes from many keys, and no
            key owns the entity. Alice may add her own note to Bob's entity.

            Written down because it looks like a hole and is not one -- and
            because code that assumes entity ownership is assuming something
            this layer never promised."
    (let [conn  (fresh-db)
          alice (keypair)
          bob   (keypair)]
      (d/transact conn {:tx-data [{:db/id -1 (attr-of bob "first-name") "bob"}]})
      (let [e (ffirst (d/q [:find '?e :where ['?e (attr-of bob "first-name") "bob"]]
                           @conn))
            r (<!! (authz/admit @conn (signed alice [{:db/id e
                                                      (attr-of alice "note") "hi"}])))]
        (is (true? (:ok? r)))))))

;; ============================================================================
;; System attributes
;; ============================================================================

(deftest an-ordinary-key-cannot-write-system-attributes
  (testing "schema and ledger attributes are readable by everyone and writable
            only by a system writer -- which is how genesis installs schema
            without giving every user the same power."
    (let [conn  (fresh-db)
          alice (keypair)
          tx    [{:db/ident :some/attr :db/cardinality :db.cardinality/one}]
          r     (<!! (authz/admit @conn (signed alice tx)))]
      (is (false? (:ok? r)))
      (is (= :out-of-scope (:reason r)))
      (is (= #{:not-a-system-writer} (set (map :reason (:violations r))))))))

(deftest a-system-writer-may-install-schema
  (testing "the same transaction, admitted for the one key that is allowed it."
    (let [conn  (fresh-db)
          gen   (keypair)
          tx    [{:db/ident :some/attr :db/cardinality :db.cardinality/one}]
          r     (<!! (authz/admit @conn
                                  (assoc (signed gen tx)
                                         :system-writers
                                         #{(:ns gen)})))]
      (is (true? (:ok? r)) (pr-str (:violations r))))))

;; ============================================================================
;; One d/with
;; ============================================================================

(deftest the-price-and-the-decision-come-from-one-speculative-transaction
  (testing "the consolidation that makes this affordable: `admit` returns the
            same `:cost` / `:datoms` `skuld.ledger.cost/price` would, because it
            IS that call. Authorization does not add a second `d/with`."
    (let [conn (fresh-db)
          kp   (keypair)
          tx   [{:db/id -1 (attr-of kp "first-name") "ada"
                 (attr-of kp "last-name") "lovelace"}]
          r    (<!! (authz/admit @conn (signed kp tx)))
          p    (cost/price @conn tx)]
      (is (true? (:ok? r)))
      (is (= (:cost p) (:cost r)))
      (is (= (:datoms p) (:datoms r)))
      (is (some? (:report r)) "and the report is handed back, so the caller
                               need not recompute it to apply the transaction"))))

(deftest malformed-tx-data-is-refused-rather-than-thrown
  (testing "transactions arrive over the network, so garbage is an expected
            input. An exception escaping here would take the node down on a
            message anyone can send."
    (let [conn (fresh-db)
          kp   (keypair)
          r    (<!! (authz/admit @conn (signed kp [[:no-such-op 1 2 3]])))]
      (is (false? (:ok? r)))
      (is (= :malformed (:reason r)))
      (is (pos? (:cost r)) "charged the base fee, so malformed spam is not free"))))
