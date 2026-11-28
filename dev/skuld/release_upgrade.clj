(ns skuld.release-upgrade
  (:require [clojure.edn :as edn] [datahike.api :as d]
            [skuld.guard-devnet :as dev] [skuld.guard :as guard]
            [skuld.ledger.authz :as authz] [skuld.validator :as wallet]))

(defn -main [phase dir]
  (let [seed? (= phase "seed")
        db-id #uuid "b84862bd-12b3-4b29-8133-f81a3fe83a6e"
        cfg {:store {:backend :file :path (str dir "/store") :id db-id}
             :schema-flexibility :write :keep-history? false}
        path (str dir "/checkpoint.edn")
        id (when seed? (wallet/new-identity))
        checkpoint (if seed?
                     (let [chain (random-uuid)]
                       {:genesis (:genesis id) :chain chain :txs (dev/envelopes id chain)})
                     (edn/read-string (slurp path)))
        {:keys [genesis chain txs]} checkpoint
        [registration valid invalid] txs
        sender (authz/namespace-for genesis)
        attr (keyword sender "level")
        apply! (fn [db height tx]
                 (first (dev/apply-value! db chain {:height height :batch (pr-str [tx])})))]
    (when seed? (d/create-database cfg))
    (let [db (d/connect cfg)]
      (try
        (if seed?
          (do
            (doseq [schema [skuld.ledger.account/schema skuld.block/schema guard/schema
                            [{:db/ident attr :db/valueType :db.type/long :db/cardinality :db.cardinality/one}]]]
              (d/transact db schema))
            (d/transact db [{:urd.account/key sender :urd.account/genesis (pr-str genesis)
                             :urd.account/balance 10000000 :urd.account/nonce 0}])
            (assert (:ok? (apply! db 0 registration)))
            (assert (:ok? (apply! db 1 valid)))
            (spit path (pr-str (assoc checkpoint :state (dev/state db genesis)
                                      :binding (guard/binding-for @db attr)))))
          (do
            (assert (= (:state checkpoint) (dev/state db genesis)))
            (assert (= (:binding checkpoint) (guard/binding-for @db attr)))
            (let [receipt (apply! db 2 invalid)
                  before (:state checkpoint) after (dev/state db genesis)]
              (assert (= :invariant-violated (:reason receipt)))
              (assert (= #{[7]} (:values before) (:values after)))
              (assert (= (inc (get-in before [:account :nonce])) (get-in after [:account :nonce])))
              (assert (= (:fee receipt) (- (get-in before [:account :balance]) (get-in after [:account :balance]))))
              (println :upgraded receipt after))))
        (finally (d/release db)))))
  (shutdown-agents)
  (System/exit 0))
