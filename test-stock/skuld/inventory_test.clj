(ns skuld.inventory-test
  (:require [clojure.test :refer [deftest is]]
            [datahike.api :as d]
            [datahike.experimental.contract :as contract]
            [skuld.block :as block]
            [skuld.stock :as stock]
            [skuld.stock-devnet :as trial]
            [skuld.validator :as wallet]
            [urd.crypto :as crypto]))

(deftest stock-reserve-signature-and-storage-settlement
  (let [ids (zipmap [:publisher :owner :operator] (repeatedly 3 wallet/new-identity))
        genesis (update-vals ids :genesis)
        chain (random-uuid)
        c (trial/open-ledger genesis)
        [publish install [transfer]] (trial/trial ids chain)
        apply! (fn [height policy batch]
                 (:results (block/apply-block c (merge {:chain chain :admit-application stock/admit} policy)
                                              {:height height :time height :commit {}
                                               :txs (mapv #(update % :public-key crypto/base64->bytes) batch)})))]
    (try
      (apply! 1 {} publish)
      (apply! 2 {} install)
      (let [tampered (assoc-in transfer [:application :fuel] 10)
            [refusal] (apply! 3 {} [tampered])]
        (is (= [:bad-signature 0] ((juxt :reason :fee) refusal))))
      (let [operator (:ns (:operator ids))
            acct (fn [] (get-in (trial/snapshot c genesis) [:accounts :operator]))
            before (acct)
            [r] (apply! 4 {:storage-rate 10000000} [transfer])]
        (is (= [:insufficient-storage 6 1006] ((juxt :reason :fuel :fee) r)))
        (is (= (- (:balance before) 1006) (:balance (acct))))
        (is (= 1 (:nonce (acct))))
        (is (empty? (:journal (trial/snapshot c genesis))))
        (d/transact c [{:urd.account/key operator :urd.account/balance 1005}])
        (let [signed (trial/envelope (:operator ids) chain 2 (:application transfer))
              [r] (apply! 5 {} [signed])]
          (is (= [:insufficient-reserve 0] ((juxt :reason :fee) r)))
          (is (= {:nonce 1 :balance 1005} (acct)))))
      (finally (d/release c)))))

(deftest indexed-plan-agrees-with-datalog
  (let [cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}]
    (d/create-database cfg)
    (let [c (d/connect cfg)]
      (try
        (d/transact c [{:db/ident :invariant.stock/account-key :db/valueType :db.type/string
                        :db/unique :db.unique/identity :db/cardinality :db.cardinality/one}
                       {:db/ident :invariant.stock/account-commodity :db/valueType :db.type/keyword
                        :db/cardinality :db.cardinality/one}])
        (d/transact c [{:invariant.stock/account-key "typed" :invariant.stock/account-commodity :bolts}
                       {:invariant.stock/account-key "general"}])
        (let [rows [[0 "typed" :bolts] [1 "typed" :nuts] [2 "general" :nuts] [3 "unknown" :bolts]]
              db @c
              run (fn [ordered budget] (contract/execute stock/commodity-match-query stock/readable-stock-attrs 3 db ordered budget))
              ref-result (set (d/q stock/commodity-match-query db rows))]
          (is (= #{[1] [3]} ref-result))
          (doseq [ordered [rows (vec (reverse rows))]]
            (let [complete (run ordered 512)]
              (is (= ref-result (:rows complete)))
              (is (= 46 (:used complete))))
            (doseq [n (range 46)]
              (let [r (run ordered n)]
                (is (= [:out-of-fuel n n] [(:status r) (:used r) (reduce + (vals (:events r)))]))))))
        (finally (d/release c) (d/delete-database cfg))))))

(deftest inventory-input-boundaries
  (let [post {:op :post :fuel 256 :resource (apply str (repeat 64 "a"))
              :postings [["fasteners" :bolts]]}
        key-ok? (fn [s] (stock/valid-command? (assoc post :postings [[s :bolts]])))
        unicode-key (apply str (repeat 16 "🔑"))
        transfer {:op :transfer :resource (:resource post) :fuel 96
                  :legs (vec (repeat 32 [:bolts :source 1000000000]))}]
    (is (key-ok? unicode-key))
    (is (not (key-ok? (str unicode-key "a"))))
    (is (not (key-ok? (String. (char-array [(char 0xd800)])))))
    (is (stock/valid-command? (assoc post :postings (vec (repeat 32 [(apply str (repeat 64 "\\")) :bolts])))))
    (is (not (stock/valid-command? (assoc post :postings (vec (repeat 33 ["a" :bolts]))))))
    (is (not (stock/valid-command? (assoc post :fuel 513))))
    (is (not (stock/valid-command? (update post :resource str "f"))))
    (is (stock/valid-command? transfer))
    (is (not (stock/valid-command? (update transfer :legs conj [:bolts :source 1]))))))

(defn- snapshot-with-size [db target]
  ;; Each filler contributes one datom. Measure the per-transaction metadata
  ;; on this snapshot so that the last batch lands at exactly the requested size.
  (let [fill (fn [snapshot offset n]
               (d/db-with snapshot (mapv #(hash-map :invariant.stock/account-key (str "filler-" %))
                                          (range offset (+ offset n)))))
        overhead (- (count (fill db 0 1)) (count db) 1)]
    (loop [snapshot db offset 0]
      (let [left (- target (count snapshot))]
        (if (zero? left)
          snapshot
          (let [n (min 2048 (- left overhead))]
            (assert (pos? n))
            (recur (fill snapshot offset n) (+ offset n))))))))

(deftest full-posting-plan-at-snapshot-limit
  (let [ids (zipmap [:publisher :owner :operator] (repeatedly 3 wallet/new-identity))
        genesis (update-vals ids :genesis)
        chain (random-uuid)
        c (trial/open-ledger genesis)
        keys (mapv #(format "%064d" %) (range 32))
        cmd {:op :post :resource (:ns (:owner ids)) :fuel 448
             :postings (mapv #(vector % :bolts) keys)}
        sign (fn [limit] (-> (trial/envelope (:operator ids) chain 1 (assoc cmd :fuel limit))
                             (update :public-key crypto/base64->bytes)))]
    (try
      (doseq [[nonce digest program] [[1 stock/match-digest stock/match-program]
                                      [2 stock/digest stock/program]]
              [id command] [[(:publisher ids) {:op :publish :program program}]
                            [(:owner ids) {:op :install :digest digest
                                           :publisher (:ns (:publisher ids)) :operator (:ns (:operator ids))}]]]
        (let [env (update (trial/envelope id chain nonce command) :public-key crypto/base64->bytes)
              r (stock/admit @c {:chain chain} env)]
          (is (:ok? r))
          (d/transact c (:apply r))))
      (d/transact c (mapv #(hash-map :invariant.stock/account-key % :invariant.stock/account-commodity :bolts) keys))
      (let [at (snapshot-with-size @c stock/max-current-datoms)
            admit (fn [db fuel] (stock/admit db {:chain chain} (sign fuel)))
            legs (vec (mapcat identity (repeat 16 [[:bolts :source -1] [:bolts :transit 1]])))
            transfer (trial/envelope (:operator ids) chain 1
                                     {:op :transfer :resource (:resource cmd) :legs legs :fuel 96})
            move (stock/admit at {:chain chain} (update transfer :public-key crypto/base64->bytes))
            ok (admit at 448)
            exhausted (admit at 447)
            after (:db-after (d/with at (:apply ok)))
            above (d/db-with at [{:invariant.stock/account-key "one-past-the-limit"}])]
        (is (= stock/max-current-datoms (count at)))
        (is (= [true 1096 {:input 32 :project 32 :aggregate 32}]
               [(:ok? move) (:fee move) (select-keys (:events move) [:input :project :aggregate])]))
        (is (= [true 1448 {:input 32 :predicate 64 :cursor 96 :advance 160 :project 0 :aggregate 0 :branch 96}]
               ((juxt :ok? :fee :events) ok)))
        (is (= [:out-of-fuel 1447] ((juxt :reason :fee) exhausted)))
        (is (= (inc stock/max-current-datoms) (count above)))
        (doseq [db [above after]]
          (is (= {:ok? false :reason :inventory-capacity :fee 0 :apply []} (admit db 448)))))
      (finally (d/release c)))))

(deftest signed-user-defined-posting-guard
  (let [ids (zipmap [:publisher :owner :operator] (repeatedly 3 wallet/new-identity))
        chain (random-uuid)
        c (trial/open-ledger (update-vals ids :genesis))
        custom (assoc stock/match-program :reads []
                      :query '[:find ?leg :in $ $delta :where [$delta ?leg ?key ?commodity]
                               [(= ?commodity :nuts)]])
        id (stock/program-digest custom)
        submit (fn [role nonce command]
                 (let [env (update (trial/envelope (role ids) chain nonce command)
                                   :public-key crypto/base64->bytes)
                       r (stock/admit @c {:chain chain} env)]
                   (when (seq (:apply r)) (d/transact c (:apply r)))
                   r))]
    (try
      (is (:ok? (submit :publisher 1 {:op :publish :program custom})))
      (is (:ok? (submit :owner 1 {:op :install :publisher (:ns (:publisher ids))
                                  :digest id :operator (:ns (:operator ids))})))
      (let [post {:op :post :resource (:ns (:owner ids)) :fuel 20}
            allowed (submit :operator 1 (assoc post :postings [["general" :bolts]]))
            refused (submit :operator 2 (assoc post :postings [["general" :nuts]]))]
        (is (= [true id 1002] ((juxt :ok? :contract :fee) allowed)))
        (is (= [:invariant-violated id 1003] ((juxt :reason :contract :fee) refused)))
        (is (= 1 (count (d/datoms @c :aevt :invariant.stock/postings)))))
      (finally (d/release c)))))
