(ns tickets
  "Run clojure -M -m tickets from this directory."
  (:require [datahike.api :as d]
            [skuld.block :as block]
            [skuld.client :as client]
            [skuld.guard :as guard]
            [skuld.ledger.account :as account]
            [skuld.wire :as wire]))

(defn -main [& _]
  (let [theatre (client/signer (client/new-identity))
        agency (client/signer (client/new-identity))
        cap (keyword (:ns theatre) "capacity")
        requested (keyword (:ns agency) "requested")
        cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        conn (d/connect cfg)
        chain :tickets
        height (atom 0)
        ;; The example runs a single ledger locally. The certified devnet uses
        ;; the same signing helpers and verifies quorum signatures and replay.
        submit (fn [env]
                 (let [h (swap! height inc)]
                   (first (:results (block/apply-block conn {:chain chain}
                                                       {:height h :time h :commit {}
                                                        :txs [(wire/encode-envelope env)]})))))
        nonce (fn [id] (:next-nonce (client/account-state @conn (:ns id))))
        rule {:guards requested :reads [cap]
              :query (conj '[:find ?show :in $before $after $delta :where]
                           ['$delta '?show requested '?qty :added]
                           ['$after '?show cap '?capacity] '[(> ?qty ?capacity)])}]
    (try
      (doseq [schema [account/schema block/schema guard/schema
                      [{:db/ident :tickets/title :db/valueType :db.type/string :db/cardinality :db.cardinality/one}]
                      (mapv #(hash-map :db/ident % :db/valueType :db.type/long
                                       :db/cardinality :db.cardinality/one) [cap requested])]]
        (d/transact conn schema))
      (doseq [id [agency theatre]]
        (d/transact conn (account/credit-tx-data @conn (:ns id) 1000000 (:genesis id))))
      (assert (:ok? (submit (client/sign-write theatre chain (nonce theatre) [{:db/id "show" cap 10 :tickets/title "Evening performance"}]))))
      (let [show (d/q [:find '?e '. :where ['?e cap 10]] @conn)
            receipt (submit (client/sign-guard agency chain (nonce agency) rule))
            request #(submit (client/sign-write agency chain (nonce agency) [[:db/add show requested %]] 32))
            accepted (request 9)
            refused (request 11)
            frozen (submit (client/sign-guard agency chain (nonce agency)
                                              (assoc rule :replaces (:guard-digest receipt) :immutable? true)))]
        (assert (every? :ok? [receipt accepted frozen]))
        (assert (= :invariant-violated (:reason refused)))
        (assert (= (:guard-digest frozen) (:invariant/guard-digest (client/active-guard @conn requested))))
        (let [receiver (:eid (account/account @conn (:ns agency)))
              transfer (client/offer-transfer theatre chain (nonce theatre)
                                              [[:db/add show :urd/owner receiver]] 0 {(:ns agency) 100000})
              outcome (submit (client/accept-transfer agency transfer))]
          (assert (:ok? outcome))
          (assert (= receiver (:db/id (:urd/owner (d/entity @conn show))))))
        (println (mapv #(select-keys % [:ok? :reason :fee :fuel :guard-digest])
                       [receipt accepted refused frozen])))
      (finally (d/release conn) (d/delete-database cfg)))))
