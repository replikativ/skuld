(ns skuld.inventory-test
  (:require [clojure.test :refer [deftest is]]
            [datahike.api :as d]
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
              ref-result (set (d/q stock/commodity-match-query db rows))]
          (is (= #{[1] [3]} ref-result))
          (doseq [ordered [rows (vec (reverse rows))]]
            (let [complete (stock/metered-commodity-query stock/commodity-match-query db ordered 18)]
              (is (= ref-result (:rows complete)))
              (is (= {:posting 4 :seek 7 :datom 5 :compare 2} (:events complete))))
            (doseq [n (range 18)]
              (let [r (stock/metered-commodity-query stock/commodity-match-query db ordered n)]
                (is (= [:out-of-fuel n n] [(:status r) (:used r) (reduce + (vals (:events r)))]))))))
        (finally (d/release c) (d/delete-database cfg))))))
