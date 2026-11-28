(ns skuld.block-test
  "The running system: several blocks, real transactions, persisted stake."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [urd.wire :as cbor]
            [skuld.wire :as wire]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ident :as ident]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.block :as block]))

(def ^:private chain :block-test)

(defn- kp [] (ident/identity!))
(defn- hex [k] (:ns k))

(defn- envelope [k nonce tx]
  (let [sig (<!! (sign/sign (:private k) (authz/tx-digest chain (hex k) nonce tx)))]
    {:chain chain :sender (hex k) :public-key (:public k)
     :signature (crypto/bytes->base64 sig) :nonce nonce :tx-data tx}))

(defn- node
  "A validator's database, funded and with one bonded validator."
  [alice bob]
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)]
    (d/transact c account/schema)
    (d/transact c block/schema)
    (d/transact c [{:db/ident (keyword (hex alice) "note")
                    :db/valueType :db.type/string :db/cardinality :db.cardinality/one}])
    (d/transact c [{account/key-attr (hex alice) :urd.account/genesis (pr-str (:genesis alice)) :urd.account/balance 10000000 :urd.account/nonce 0}
                   {account/key-attr (hex bob) :urd.account/genesis (pr-str (:genesis bob)) :urd.account/balance 10000000 :urd.account/nonce 0}])
    c))

(def ^:private policy {:chain chain})

(defn- genesis-stake
  "Bond one validator so blocks have a commit to be paid against."
  [conn v]
  (let [st (-> (stake/init)
               (stake/create-validator v (r/of 1 10))
               (stake/delegate :self v 5000000)
               stake/apply-set-changes)]
    (d/transact conn (block/save-stake-tx-data @conn st 0))
    st))

(deftest a-block-runs-end-to-end
  (testing "transactions land, fees are charged, and the stake state persists
            into the same database the app-hash covers."
    (let [alice (kp) bob (kp)
          c (node alice bob)
          _ (genesis-stake c :v)
          commit {:v {:power 5 :vote :commit}}
          r (block/apply-block c policy
                               {:height 1 :time 1000 :commit commit
                                :txs [(envelope alice 1 [{:db/id -1 (keyword (hex alice) "note") "hello"}])]})]
      (is (every? :ok? (:results r)) (pr-str (map (juxt :ok? :reason) (:results r))))
      (is (= #{["hello"]} (d/q [:find '?n :where ['?e (keyword (hex alice) "note") '?n]] @c))
          "the effect landed")
      (is (< (:balance (account/account @c (hex alice))) 10000000) "and was paid for")
      (is (= 1 (:nonce (account/account @c (hex alice)))))
      (testing "stake state survives a reload from the database"
        (is (= (:stake r) (block/load-stake @c stake/default-params)))))))

(deftest fees-reach-the-validator-one-block-later
  (testing "a commit for block N is only known at N+1, so fees are allocated
            against the commit we just saw -- as Cosmos does it."
    (let [alice (kp) bob (kp)
          c (node alice bob)
          _ (genesis-stake c :v)
          commit {:v {:power 5 :vote :commit}}
          r1 (block/apply-block c policy
                                {:height 1 :time 1000 :commit commit
                                 :txs [(envelope alice 1 [{:db/id -1 (keyword (hex alice) "note") "a"}])]})
          r2 (block/apply-block c policy {:height 2 :time 2000 :commit commit :txs []})]
      (is (zero? (get-in (:stake r1) [:validators :v :outstanding]))
          "block 1 had no prior fees to distribute")
      (is (pos? (get-in (:stake r2) [:validators :v :outstanding]))
          "block 2 distributed block 1's fees"))))

(deftest an-absent-validator-earns-nothing-across-a-real-block
  (let [alice (kp) bob (kp)
        c (node alice bob)
        st (-> (stake/init)
               (stake/create-validator :a (r/of 0 1)) (stake/delegate :s1 :a 5000000)
               (stake/create-validator :b (r/of 0 1)) (stake/delegate :s2 :b 5000000)
               stake/apply-set-changes)
        _ (d/transact c (block/save-stake-tx-data @c st 0))
        _ (block/apply-block c policy
                             {:height 1 :time 1000
                              :commit {:a {:power 5 :vote :commit} :b {:power 5 :vote :commit}}
                              :txs [(envelope alice 1 [{:db/id -1 (keyword (hex alice) "note") "x"}])]})
        r (block/apply-block c policy
                             {:height 2 :time 2000
                              :commit {:a {:power 5 :vote :commit} :b {:power 5 :vote :absent}}
                              :txs []})]
    (is (pos? (get-in (:stake r) [:validators :a :outstanding])) "the signer is paid")
    (is (zero? (get-in (:stake r) [:validators :b :outstanding])) "the absentee is not")
    (is (pos? (:community (:stake r))) "and its share went to the pool")))

(deftest validator-power-is-queryable-from-datalog
  (testing "the EDN blob is authoritative but opaque. The projection is what
            lets an invariant gate on whether the sender is a validator."
    (let [alice (kp) bob (kp)
          c (node alice bob)
          _ (genesis-stake c :v)]
      (block/apply-block c policy {:height 1 :time 1000
                                   :commit {:v {:power 5 :vote :commit}} :txs []})
      (is (= #{[":v" 5]}
             (d/q '[:find ?v ?p :where [?e :urd.stake/validator ?v] [?e :urd.stake/power ?p]] @c))))))

(deftest two-nodes-given-the-same-blocks-agree-exactly
  (testing "the property the whole design exists for. Two independent
            databases, the same blocks, byte-identical stake state and
            identical validator-set updates."
    (let [alice (kp) bob (kp)
          blocks (fn [c]
                   (genesis-stake c :v)
                   (let [commit {:v {:power 5 :vote :commit}}]
                     (mapv (fn [h]
                             (block/apply-block
                              c policy
                              {:height h :time (* h 1000) :commit commit
                               :txs [(envelope alice h [{:db/id -1
                                                         (keyword (hex alice) "note")
                                                         (str "block-" h)}])]}))
                           [1 2 3])))
          a (blocks (node alice bob))
          b (blocks (node alice bob))]
      (is (= (mapv :stake a) (mapv :stake b)) "stake state identical")
      (is (= (mapv :updates a) (mapv :updates b)) "and so are the set updates")
      (is (= (mapv #(mapv (juxt :ok? :reason :fee) (:results %)) a)
             (mapv #(mapv (juxt :ok? :reason :fee) (:results %)) b))
          "and every transaction was decided the same way"))))

(deftest a-storage-refusal-is-reported-as-a-refusal
  (testing "`apply-block`'s `:results` used to report `{:ok? true :fee <full
            price>}` for a transaction the storage post-condition had just
            rolled back: the branch transacted the refusal and then yielded the
            original admission anyway. Measured at a reported fee of 201,366
            against an actual charge of 1,164, with zero effects landed.

            Anything reconciling on these results -- an indexer, a client, a
            fee audit -- disagreed with the ledger and had no way to notice."
    (let [alice (kp) bob (kp)
          c (node alice bob)
          _ (genesis-stake c :v)
          big (mapv (fn [i] {:db/id (str "row-" i) (keyword (hex alice) "note") "hello"})
                    (range 4))
          before (:balance (account/account @c (hex alice)))
          r (block/apply-block c (assoc policy :storage-rate 1000000000)
                               {:height 1 :time 1000 :commit {:v {:power 5 :vote :commit}}
                                :txs [(envelope alice 1 big)]})
          result (first (:results r))
          after (:balance (account/account @c (hex alice)))]

      (testing "the effects did not land"
        (is (zero? (count (d/q [:find '?n :where ['?e (keyword (hex alice) "note") '?n]] @c)))))

      (testing "and the result says so"
        (is (false? (:ok? result)))
        (is (= :insufficient-storage (:reason result)))
        (is (seq (:shortfall result)) "naming who was short"))

      (testing "the reported fee is the one actually charged"
        (is (= (:fee result) (- before after))
            (str "reported " (:fee result) ", charged " (- before after))))

      (testing "and the nonce is still spent, or the refusal is a free retry"
        (is (= 1 (:nonce (account/account @c (hex alice)))))))))

(deftest signed-ordinary-operation-profile
  (let [alice (kp)
        c (node alice (kp))
        note (keyword (hex alice) "note")
        submit (fn [nonce ops]
                 (let [frame (cbor/signing-bytes (envelope alice nonce ops))]
                   (first (:results (block/apply-block c policy
                                                       {:height nonce :time nonce :commit {} :txs [frame]})))))
        find-note #(d/q [:find '?e '. :where ['?e note %]] @c)]
    (try
      (is (:ok? (submit 1 [{:db/id "a" note "first"}])))
      (let [e (find-note "first")]
        (doseq [[nonce op] [[2 [:db/add e note "second"]]
                            [3 [:db/retract e note "second"]]
                            [4 [:db/add e note "third"]]
                            [5 [:db.fn/retractAttribute e note]]
                            [6 [:db/add e note "fourth"]]
                            [7 [:db/retract e note]]
                            [8 [:db/add e note "fifth"]]
                            [9 [:db/retractEntity e]]]]
          (is (:ok? (submit nonce [op])) (str op)))
        (is (nil? (find-note "fifth"))))
      (is (:ok? (submit 10 [{:db/id "b" note "last"}])))
      (is (:ok? (submit 11 [[:db.fn/retractEntity (find-note "last")]])))
      (let [before (:balance (account/account @c (hex alice)))
            forms [[[:db.fn/cas 1 note "old" "new"]]
                   [{:db/id "x" :db/ensure :spec/sample}]
                   [{:db/id "x" note {:db/index true}}]
                   [[:db/add "x" :db/ident :sample/id]]
                   [[:sample/custom "x"]]
                   [[:db/add "x" note "extra" 10]]]
            receipts (mapv submit (range 12 18) forms)]
        (is (= (repeat 6 :unsupported-transaction) (map :reason receipts)))
        (is (= [17 (- before (reduce + (map :fee receipts)))]
               ((juxt :nonce :balance) (account/account @c (hex alice))))))
      (let [env (envelope alice 18 [{:db/id "c" note "accepted"}])
            ;; The signature covers a CBOR array in both cases.
            list-env (update env :tx-data #(apply list %))
            frames [(byte-array (inc wire/max-envelope-bytes)) (byte-array 0)
                    (byte-array [0 0]) (cbor/signing-bytes [])
                    (envelope alice 18 [(byte-array (- wire/max-envelope-bytes 16))])
                    list-env]
            results (:results (block/apply-block c policy
                                                 {:height 18 :time 18 :commit {} :txs frames}))]
        (is (= [:wire-limit :invalid-envelope :invalid-envelope :invalid-envelope :wire-limit nil]
               (mapv :reason results)))
        (is (every? zero? (map :fee (butlast results))))
        (is (some? (find-note "accepted"))))
      (finally (d/release c)))))

(deftest block-input-is-checked-before-mutation
  (let [alice (kp) c (node alice (kp))
        write (envelope alice 1 [{:db/id "a" (keyword (hex alice) "note") "hello"}])
        before @c
        apply! #(block/apply-block c policy {:height 1 :time 1 :commit {} :txs %})]
    (try
      (is (block/transactions-fit? (repeat block/max-envelopes write)))
      (is (block/transactions-fit? [(byte-array block/max-block-bytes)]))
      (doseq [[reason txs] [[:block-envelope-limit (repeat write)]
                            [:block-byte-limit [write (byte-array block/max-block-bytes)]]]]
        (is (false? (block/transactions-fit? txs)))
        (is (= reason (try (apply! txs) nil
                           (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))
        (is (= (:max-tx before) (:max-tx @c)))
        (is (= (vec (d/datoms before :eavt)) (vec (d/datoms @c :eavt)))))
      (finally (d/release c)))))

(deftest block-capacity-and-replay
  (let [alice (kp) bob (kp)
        env (fn [nonce text] (envelope alice nonce [{:db/id text (keyword (hex alice) "note") text}]))
        first-env (env 1 "first") next-env (env 2 "second")
        apply! (fn [conn h xs] (block/apply-block conn policy {:height h :time h :commit {} :txs xs}))
        baseline (node alice bob)]
    (try
      (let [first-block (apply! baseline 1 [first-env])
            {:keys [settlement-datoms preparation-units]} (:block-usage first-block)
            expected (select-keys (first (:results first-block)) [:fee :ok?])]
        (doseq [[cap reason] [[:work :block-preparation-limit] [:datoms :block-settlement-limit]]]
          (let [c (node alice bob)]
            (try
              (let [out (with-redefs [block/max-preparation-units (if (= cap :work) preparation-units
                                                                      block/max-preparation-units)
                                      block/max-settlement-datoms (if (= cap :datoms) settlement-datoms
                                                                      block/max-settlement-datoms)]
                          (apply! c 1 [first-env next-env]))
                    [accepted deferred] (:results out)]
                (is (= expected (select-keys accepted [:fee :ok?])))
                (is (= [false reason 0 []] ((juxt :ok? :reason :fee :apply) deferred)))
                (is (= settlement-datoms (get-in out [:block-usage :settlement-datoms])))
                (is (= 1 (:nonce (account/account @c (hex alice)))))
                (is (:ok? (first (:results (apply! c 2 [next-env])))))
                (is (= 2 (:nonce (account/account @c (hex alice))))))
              (finally (d/release c)))))
        (let [c (node alice bob)]
          (try
            (let [out (with-redefs [block/max-settlement-datoms (dec settlement-datoms)]
                        (apply! c 1 [first-env]))
                  receipt (first (:results out))]
              (is (= :settlement-limit (:reason receipt)))
              (is (pos? (:fee receipt)))
              (is (= 1 (:nonce (account/account @c (hex alice)))))
              (is (zero? (get-in out [:block-usage :settlement-datoms]))))
            (finally (d/release c)))))
      (finally (d/release baseline)))))
