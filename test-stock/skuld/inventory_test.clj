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
