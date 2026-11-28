(ns skuld.kontor-transition-test
  (:require [clojure.core.async :refer [<!!]]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is]]
            [datahike.api :as d]
            [kontor.posting.build :as posting]
            [kontor.schema :as ks]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.deploy :as deploy]
            [skuld.ident :as ident]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [urd.crypto :as crypto]
            [skuld.wire :as wire]))

(deftest prepared-kontor-posting-on-the-signed-block-path
  (let [cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        c (d/connect cfg)
        {:keys [genesis public private] sender :ns} (ident/identity!)
        chain :kontor-transition
        valid-from (java.util.Date. 1000)
        forms (fn [external-id account-path]
                (posting/post-transaction-tx-data
                 {:transaction {:kontor.transaction/external-id external-id
                                :kontor.transaction/journal [:kontor.journal/code "SALES"]
                                :kontor.transaction/effective-date valid-from
                                :kontor.transaction/narration "Invoice"}
                  :postings (mapv (fn [path amount]
                                    {:kontor.posting/account [:kontor.account/path path]
                                     :kontor.posting/amount amount
                                     :kontor.posting/commodity [:kontor.commodity/symbol "EUR"]})
                                  [account-path "income"] [100.00M -100.00M])}
                 {:posted-at valid-from}))
        submit (fn [nonce ops]
                 (let [sig (<!! (sign/sign private (authz/tx-digest chain sender nonce ops)))
                       env {:chain chain :sender sender :public-key public :nonce nonce
                            :signature (crypto/bytes->base64 sig) :tx-data ops}]
                   (first (:results (block/apply-block c {:chain chain}
                                                       {:height nonce :time nonce :commit {} :txs [(wire/encode-envelope env)]})))))
        good (forms "INV-1" "active")
        attrs (into #{:kontor.account/path :kontor.account/active :kontor.commodity/symbol :kontor.journal/code}
                    (mapcat keys good))]
    (try
      (doseq [schema [account/schema block/schema deploy/schema (filterv #(attrs (:db/ident %)) ks/all)]]
        (d/transact c schema))
      (d/transact c [{account/key-attr sender :urd.account/genesis (pr-str genesis)
                      :urd.account/balance 1000000 :urd.account/nonce 0}
                     {:kontor.account/path "active" :kontor.account/active true}
                     {:kontor.account/path "income"}
                     {:kontor.account/path "inactive" :kontor.account/active false}
                     {:kontor.commodity/symbol "EUR"} {:kontor.journal/code "SALES"}])
      ;; Genesis installs the actual Kontor account-active invariant.
      (d/transact c [{:invariant/rule :kontor.posting/account
                      :invariant/query (slurp (io/resource "invariants/account_active.edn"))}])
      (let [accepted (submit 1 good)
            refused (submit 2 (forms "INV-2" "inactive"))
            amount-datoms (d/datoms @c :aevt :kontor.posting/amount)]
        (is (:ok? accepted) (pr-str accepted))
        (is (= [:invariant-violated [:kontor.posting/account]] ((juxt :reason :violations) refused)))
        (is (= #{100.00M -100.00M} (set (map :v amount-datoms))))
        (is (= 2 (count amount-datoms)))
        (let [tx (d/entity @c (:tx (first amount-datoms)))]
          (is (= valid-from (:db.valid/from tx)))
          (is (= (:db.valid/to (peek good)) (:db.valid/to tx)))
          (is (not= valid-from (:db/txInstant tx))))
        (is (nil? (d/entity @c [:kontor.transaction/external-id "INV-2"])))
        (is (= [2 (- 1000000 (:fee accepted) (:fee refused))]
               ((juxt :nonce :balance) (account/account @c sender)))))
      (finally (d/release c) (d/delete-database cfg)))))
