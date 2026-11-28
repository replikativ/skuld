(ns skuld.change-guard-test
  (:require [clojure.core.async :refer [<!!]]
            [clojure.test :refer [deftest is]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.client :as client]
            [skuld.boundary :as boundary]
            [skuld.guard :as guard]
            [skuld.ident :as ident]
            [skuld.transaction :as transaction]
            [skuld.wire :as wire]
            [skuld.ledger.account :as account]
            [skuld.ledger.cost :as cost]
            [skuld.ledger.storage :as storage]
            [skuld.ledger.authz :as authz]
            [urd.crypto :as crypto]))

(deftest signed-guards-see-actual-changes-and-share-the-signed-budget
  (let [cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        c (d/connect cfg)
        replica-cfg (assoc cfg :store {:backend :memory :id (random-uuid)}
                           :index-config {:branching-factor 16 :diff-buf-size 0})
        _ (d/create-database replica-cfg)
        replica (d/connect replica-cfg)
        {:keys [genesis public private] sender :ns} (ident/identity!)
        a (keyword sender "a") b (keyword sender "b")
        chain :change-guard-test
        seal (fn [nonce payload bytes]
               (merge {:chain chain :sender sender :public-key public :nonce nonce
                       :signature (crypto/bytes->base64 (<!! (sign/sign private bytes)))} payload))
        register (fn [nonce attribute query reads]
                   (let [reg {:guards attribute :query query :reads reads}]
                     (seal nonce {:registration reg} (guard/registration-digest chain sender nonce reg))))
        tx (fn [nonce ops fuel]
             (seal nonce {:tx-data ops :fuel fuel} (authz/tx-digest chain sender nonce ops fuel)))
        submit-with (fn [h policy envs]
                      (let [apply! (fn [conn]
                                     (:results (block/apply-block conn (assoc policy :chain chain)
                                                                  {:height h :time h :commit {} :txs envs})))
                            result (apply! c)]
                        (is (= result (apply! replica)))
                        result))
        submit #(submit-with %1 {} %2)
        lock-old '[:find ?e :in $before $after $delta :where [$delta ?e _ ?v :retracted] [(= ?v 7)]]
        reject-negative (conj '[:find ?e :in $before $after $delta :where [$delta ?e _ _ :added]]
                              ['$after '?e b '?n] '[(< ?n 0)])]
    (try
      (doseq [conn [c replica]]
        (doseq [schema [account/schema block/schema guard/schema
                        (mapv #(hash-map :db/ident % :db/valueType :db.type/long
                                         :db/cardinality :db.cardinality/one) [a b])]]
          (d/transact conn schema))
        (d/transact conn [{account/key-attr sender :urd.account/genesis (pr-str genesis)
                           :urd.account/balance 1000000 :urd.account/nonce 0}]))
      (let [[invalid ra rb created]
            (submit 1 [(register 1 a lock-old [:urd.account/balance])
                       (register 2 a lock-old []) (register 3 b reject-negative [b])
                       (tx 4 [{:db/id "row" a 7 b 1}] 32)])
            eid (d/q [:find '?e '. :where ['?e a 7]] @c)]
        (is (= [:invalid-registration nil nil nil] (mapv :reason [invalid ra rb created])))
        (is (= #{a b} (set (map :attribute (:guards created)))))
        (is (= (:fuel created) (reduce + (:discovery-fuel created) (map :used (:guards created)))))
        (let [noop (tx 5 [[:db/add eid a 7]] 1)
              [tampered ok] (submit 2 [(assoc noop :fuel 2) noop])]
          (is (= [:bad-signature 0] ((juxt :reason :fee) tampered)))
          (is (:ok? ok))
          (is (empty? (:guards ok))))
        (let [[replace retract nested negative exhausted]
              (submit 3 [(tx 6 [{:db/id eid a 8}] 32)
                         (tx 7 [[:db/retract eid a 7]] 32)
                         (tx 8 [[:db/retractEntity eid]] 32)
                         (tx 9 [[:db/add eid b -1]] 32)
                         (tx 10 [{:db/id "fresh" a 1 b 2}] 2)])]
          (is (= (repeat 4 :invariant-violated) (map :reason [replace retract nested negative])))
          (is (= 5 (:fuel replace)))
          (is (= [:out-of-fuel 2 1002] ((juxt :reason :fuel :fee) exhausted)))
          (is (= [2 [0]] [(:discovery-fuel exhausted) (mapv :used (:guards exhausted))]))
          (is (= #{[7 1]} (d/q [:find '?x '?y :where ['?e a '?x] ['?e b '?y]] @c)))
          (is (= 10 (:nonce (account/account @c sender)))))
        (let [[too-many] (submit 4 [(tx 11 (mapv #(hash-map :db/id (str "more-" %) a %) (range 33)) 128)])
              owner (d/entity @c [:urd.account/key sender])
              rate (quot (- (:urd.account/balance owner) 3000) (:urd.account/storage-bytes owner))
              [storage] (submit-with 5 {:storage-rate rate}
                                     [(tx 12 [{:db/id "cannot-store" a 8}] 8)])]
          (is (= [:change-limit 1] ((juxt :reason :fuel) too-many)))
          (is (= [:insufficient-storage 2] ((juxt :reason :fuel) storage)))
          (is (= (+ 2 (:fee (account/settle @c {:sender sender :nonce 13 :tx-data []} {})))
                 (:fee storage)))
          (doseq [conn [c replica]]
            (is (= 12 (:nonce (account/account @conn sender))))
            (is (= #{[7]} (d/q [:find '?x :where ['?e a '?x]] @conn)))))
        (let [before (:balance (account/account @c sender))
              [refused] (with-redefs [cost/preparation-limit 16]
                          (submit 6 [(tx 13 (vec (repeat 32 [:db/add eid a 7])) 32)]))]
          (is (= :preparation-limit (:reason refused)))
          (is (= (:base cost/default-schedule) (:fee refused)))
          (is (empty? (:guards refused)))
          (doseq [conn [c replica]]
            (is (= [13 (- before (:fee refused))]
                   ((juxt :nonce :balance) (account/account @conn sender))))
            (is (= #{[7]} (d/q [:find '?x :where ['?e a '?x]] @conn))))))
      (finally
        (d/release replica) (d/delete-database replica-cfg)
        (d/release c) (d/delete-database cfg)))))

(deftest submitted-tree-limits-precede-authentication
  (let [admit #(-> (boundary/admit (atom nil) {:chain :test}
                                   {:chain :test :tx-data %}) :reason)
        nested #(nth (iterate vector 1) %)]
    (with-redefs [account/account (constantly nil)]
      (is (= :unknown-sender (admit (vec (repeat 65535 1)))))
      (is (= :input-limit (admit (vec (repeat 65536 1)))))
      (is (= :unknown-sender (admit (nested 64))))
      (is (= :input-limit (admit (nested 65))))
      (is (= :input-limit (admit [(zipmap (range 32768) (repeat 1))]))))))

(deftest wire-and-decoded-scalar-boundaries
  (let [n wire/max-envelope-bytes
        in #(java.io.ByteArrayInputStream. (byte-array %))]
    (is (= [{} nil] (wire/decode-envelope (byte-array [-96]))))
    (is (= [nil :invalid-envelope] (wire/decode-envelope (byte-array [-96 0]))))
    (is (= n (alength (wire/read-frame (in n) n))))
    (let [stream (in (+ n 8))]
      (is (thrown? clojure.lang.ExceptionInfo (wire/read-frame stream n)))
      (is (= 7 (.available stream))))
    (is (transaction/input-fits? [(byte-array n)]))
    (is (not (transaction/input-fits? [(byte-array (quot n 2)) (byte-array (inc (quot n 2)))])))
    (is (not (transaction/input-fits? [(.repeat "é" (inc (quot n 2)))])))))

(deftest ordinary-profile-forbids-administrative-operations
  (doseq [op [{:db/ident :sample/code :db/index true}
              [:db/add 1 :db/index true]
              [:db.fn/cas 1 :sample/value 1 2]
              [:db/purge 1 :sample/value 1]
              [:db.purge/entity 1]
              [:db.fn/call :sample/function 1]
              [:sample/function 1]]]
    (is (false? (transaction/ordinary-forms? [op])) (pr-str op))))

(deftest cross-account-capacity-and-owner-signed-revisions
  (let [agency (ident/identity!) theatre (ident/identity!)
        requested (keyword (:ns agency) "requested") capacity (keyword (:ns theatre) "capacity")
        cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        conn (d/connect cfg)
        chain :tickets
        sign-env (fn [{:keys [public private] sender :ns} nonce payload digest]
                   (merge payload {:chain chain :sender sender :public-key public :nonce nonce
                                   :signature (crypto/bytes->base64 (<!! (sign/sign private digest)))}))
        reg (fn [id n r] (sign-env id n {:registration r} (guard/registration-digest chain (:ns id) n r)))
        tx (fn [id n ops] (sign-env id n {:tx-data ops :fuel 32} (authz/tx-digest chain (:ns id) n ops 32)))
        submit (fn [h & envs] (:results (block/apply-block conn {:chain chain}
                                                           {:height h :time h :commit {} :txs envs})))
        rule {:guards requested :reads [capacity]
              :query (conj '[:find ?e :in $before $after $delta :where]
                           ['$delta '?e requested '?qty :added]
                           ['$after '?e capacity '?cap] '[(> ?qty ?cap)])}
        scalar {:guards requested :query (guard/predicate-query '<= 20)}]
    (try
      (doseq [schema [account/schema block/schema guard/schema
                      (mapv #(hash-map :db/ident % :db/valueType :db.type/long
                                       :db/cardinality :db.cardinality/one) [requested capacity])]]
        (d/transact conn schema))
      (doseq [{:keys [ns genesis]} [theatre agency]]
        (d/transact conn [{account/key-attr ns :urd.account/genesis (pr-str genesis)
                           :urd.account/balance 1000000 :urd.account/nonce 0}]))
      (let [[created missing undeclared installed]
            (submit 1 (tx theatre 1 [{:db/id "show" capacity 10}])
                    (reg agency 1 (assoc scalar :replaces "absent"))
                    (reg agency 2 (assoc rule :reads [])) (reg agency 3 rule))
            eid (d/q [:find '?e '. :where ['?e capacity 10]] @conn)
            h1 (:guard-digest installed)
            order (fn [n qty] (tx agency n [[:db/add eid requested qty]]))
            replacement (reg agency 7 (assoc scalar :replaces h1 :immutable? true))]
        (is (:ok? created))
        (is (= [:stale-guard :invalid-registration nil] (mapv :reason [missing undeclared installed])))
        (is (string? h1))
        (let [[ok excess lower forbidden foreign tampered changed accepted]
              (submit 2 (order 4 9) (order 5 11) (tx theatre 2 [[:db/add eid capacity 5]])
                      (tx agency 6 [[:db/add eid capacity 99]]) (reg theatre 3 (assoc scalar :replaces h1))
                      (assoc-in replacement [:registration :immutable?] false) replacement (order 8 15))
              h2 (:guard-digest changed)]
          (is (:ok? ok))
          (is (= h1 (get-in ok [:guards 0 :guard-digest])))
          (is (= :invariant-violated (:reason excess)))
          (is (:ok? lower))
          (is (empty? (:guards lower)))
          (is (false? (:ok? forbidden)))
          (is (= :may-not-guard-that-attribute (:reason foreign)))
          (is (= [:bad-signature 0] ((juxt :reason :fee) tampered)))
          (is (and (string? h2) (not= h1 h2)))
          (is (:ok? accepted))
          (let [[stale locked denied] (submit 3 (reg agency 9 (assoc rule :replaces h1))
                                              (reg agency 10 (assoc rule :replaces h2)) (order 11 21))]
            (is (= [:stale-guard :immutable-guard :invariant-violated] (mapv :reason [stale locked denied])))
            (is (every? pos? (map :fee [stale locked])))
            (is (= 11 (:nonce (account/account @conn (:ns agency))))))
          (is (= [h2 h1 true] ((juxt :invariant/guard-digest :invariant/previous-digest :invariant/immutable?)
                               (guard/binding-for @conn requested))))
          (is (string? (:invariant/change-query (d/entity @conn [:invariant/guard-digest h1]))))
          (is (= #{[5 15]} (d/q [:find '?c '?q :where ['?e capacity '?c] ['?e requested '?q]] @conn)))))
      (finally (d/release conn) (d/delete-database cfg)))))

(deftest confirmed-booking-price-uses-pre-state
  (let [id (client/signer (client/new-identity))
        price (keyword (:ns id) "price")
        status (keyword (:ns id) "status")
        cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        conn (d/connect cfg)
        submit (fn [h & envelopes]
                 (:results (block/apply-block conn {:chain :bookings}
                                              {:height h :time h :commit {} :txs envelopes})))
        write (fn [n ops] (client/sign-write id :bookings n ops 32))
        rule {:guards price :reads [status]
              :query (conj '[:find ?booking :in $before $after $delta
                             :where]
                           ['$delta '?booking price '_ :added]
                           ['$before '?booking status :confirmed])}]
    (try
      (doseq [schema [account/schema block/schema guard/schema
                      [{:db/ident price :db/valueType :db.type/long :db/cardinality :db.cardinality/one}
                       {:db/ident status :db/valueType :db.type/keyword :db/cardinality :db.cardinality/one}]]]
        (d/transact conn schema))
      (d/transact conn (account/credit-tx-data @conn (:ns id) 1000000 (:genesis id)))
      (let [[created installed] (submit 1 (write 1 [{:db/id "booking" price 10 status :confirmed}])
                                        (client/sign-guard id :bookings 2 rule))
            booking (d/q [:find '?e '. :where ['?e price 10]] @conn)
            [refused] (submit 2 (write 3 [{:db/id booking price 20 status :draft}]))]
        (is (every? :ok? [created installed]))
        (is (= :invariant-violated (:reason refused)))
        (is (pos? (:fuel refused)))
        (is (= [10 :confirmed] ((juxt price status) (d/entity @conn booking))))
        (let [[released repriced] (submit 3 (write 4 [[:db/add booking status :draft]])
                                         (write 5 [[:db/add booking price 20]]))]
          (is (every? :ok? [released repriced]))
          (is (= 20 (price (d/entity @conn booking))))))
      (finally (d/release conn) (d/delete-database cfg)))))

(deftest owner-pinned-contracts-and-envelope-dispatch
  (let [publisher (client/signer (client/new-identity))
        owner (client/signer (client/new-identity))
        attr #(keyword (:ns owner) %)
        a (attr "amount") b (attr "currency") c (attr "scope") hidden (attr "private")
        named #(keyword (:ns publisher) (str "rule-" %))
        cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        conn (d/connect cfg)
        chain :attachments
        height (atom 0)
        submit (fn [env]
                 (let [h (swap! height inc)]
                   (first (:results (block/apply-block conn {:chain chain}
                                                      {:height h :time h :commit {} :txs [(wire/encode-envelope env)]})))))
        nonce #(inc (:nonce (account/account @conn (:ns %))))
        reg (fn [id form] (submit (client/sign-guard id chain (nonce id) form)))
        query '[:find ?e :in $before $after $delta :where [$delta ?e _ 99 :added]]
        publish (fn [n] (reg publisher {:contract (named n) :reads [a b c] :query query}))
        attach (fn [id k digest] (reg id {:guards k :attach digest}))
        write (fn [m] (submit (client/sign-write owner chain (nonce owner) [m] 512)))]
    (try
      (doseq [schema [account/schema block/schema guard/schema
                      (mapv #(hash-map :db/ident % :db/valueType :db.type/long
                                       :db/cardinality :db.cardinality/one) [a b c hidden])]]
        (d/transact conn schema))
      (doseq [id [publisher owner]]
        (d/transact conn (account/credit-tx-data @conn (:ns id) 100000000 (:genesis id))))
      (let [published (mapv publish (range 9))
            digests (mapv :guard-digest published)
            first-rev (first digests)]
        (is (every? :ok? published))
        (is (pos? (:storage-bytes (client/account-state @conn (:ns publisher)))))
        (is (empty? (client/active-guards @conn a)))
        (is (= :may-not-guard-that-attribute (:reason (attach publisher a first-rev))))
        (is (= :undeclared-trigger (:reason (attach owner hidden first-rev))))
        (is (:ok? (attach owner a first-rev)))
        (is (:ok? (attach owner b first-rev)))
        (is (= :already-attached (:reason (attach owner a first-rev))))
        (is (= [first-rev] (mapv :invariant/guard-digest (client/active-guards @conn a))))
        (is (:ok? (write {:db/id "untriggered" c 99})))
        (is (= [:out-of-fuel 0]
               ((juxt :reason :fuel)
                (submit (client/sign-write owner chain (nonce owner) [{:db/id "zero" a 1}] 0)))))
        (is (= :dispatch-limit
               (with-redefs [guard/max-changed-attributes 1]
                 (:reason (write {:db/id "too-wide" a 1 b 2})))))
        (is (= :dispatch-limit
               (with-redefs [guard/max-report-rows 1]
                 (:reason (write {:db/id "too-large" a 1 b 2})))))
        (let [form {:db/id "ok" a 1 b 2 hidden 99}
              preview (client/preview-guards @conn (:ns owner) (nonce owner) [form] 512)
              ok (write form)
              denied (write {:db/id "bad" a 1 c 99})]
          (is (:ok? ok))
          (is (= (select-keys preview [:fee :fuel :guards]) (select-keys ok [:fee :fuel :guards])))
          (is (= [2 1 [a b]] [(:discovery-fuel ok) (count (:guards ok)) (get-in ok [:guards 0 :triggers])]))
          (is (= :invariant-violated (:reason denied))))
        (let [revised (reg publisher {:contract (named 0) :reads [a b c] :replaces first-rev
                                      :query '[:find ?e :in $before $after $delta :where [$delta ?e _ 42 :added]]})]
          (is (:ok? revised))
          (is (= first-rev (:invariant/guard-digest (first (client/active-guards @conn a)))))
          (is (= :invariant-violated (:reason (write {:db/id "still-pinned" a 99}))))
          (is (:ok? (reg owner {:guards b :detach first-rev}))))
        (doseq [digest (subvec digests 1 4)] (is (:ok? (attach owner a digest))))
        (is (= :attachment-limit (:reason (attach owner a (digests 4)))))
        (doseq [digest (subvec digests 4 8)] (is (:ok? (attach owner b digest))))
        (let [eight (write {:db/id "eight" a 1 b 2})]
          (is (:ok? eight))
          (is (= (sort (take 8 digests)) (map :guard-digest (:guards eight)))))
        (is (:ok? (attach owner c (digests 8))))
        (let [limit (write {:db/id "nine" a 1 b 2 c 3})]
          (is (= [:invocation-limit 9] ((juxt :reason :discovery-fuel) limit)))
          (is (empty? (:guards limit))))
        (is (empty? (storage/audit @conn (into {} (for [id [publisher owner]]
                                               [(:ns id) (storage/recorded @conn (:ns id))]))))))
      (finally (d/release conn) (d/delete-database cfg)))))
