(ns skuld.value-guard-test
  (:require [clojure.core.async :refer [<!!]]
            [clojure.test :refer [deftest is]]
            [datahike.api :as d]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.guard :as guard]
            [skuld.ident :as ident]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [urd.crypto :as crypto]))

(deftest installed-guard-checks-every-asserted-value
  (let [{:keys [genesis public private] sender :ns} (ident/identity!)
        a (keyword sender "level")
        b (keyword sender "other")
        chain :value-guard-test
        cfg {:store {:backend :memory :id (random-uuid)} :schema-flexibility :write}
        _ (d/create-database cfg)
        c (d/connect cfg)
        reg (fn [attr op] {:guards attr :query (guard/predicate-query op 0)})
        sign-env (fn [nonce field value]
                   (let [digest (if (= field :registration) guard/registration-digest authz/tx-digest)]
                     {:chain chain :sender sender :nonce nonce field value :public-key public
                      :signature (crypto/bytes->base64 (<!! (sign/sign private (digest chain sender nonce value))))}))
        submit (fn [h envelopes]
                 (:results (block/apply-block c {:chain chain} {:height h :time h :commit {} :txs envelopes})))
        first-reg (sign-env 1 :registration (reg a '>))]
    (try
      (doseq [schema [account/schema block/schema guard/schema
                      (mapv #(hash-map :db/ident % :db/valueType :db.type/long
                                       :db/cardinality :db.cardinality/one) [a b])]]
        (d/transact c schema))
      (d/transact c [{account/key-attr sender :urd.account/genesis (pr-str genesis)
                      :urd.account/balance 1000000 :urd.account/nonce 0}])
      (let [batch [(assoc-in first-reg [:registration :extra] true)
                   first-reg
                   (sign-env 2 :registration (reg b '>))
                   (sign-env 3 :registration (reg a '<))
                   (sign-env 4 :tx-data [{:db/id "one" a 1} {:db/id "two" a -1}])
                   (sign-env 5 :tx-data [{:db/id "three" a 7 b 1}])
                   (assoc first-reg :tx-data [])
                   first-reg]
            results (submit 1 batch)]
        (is (= [false true true false false true false false] (mapv :ok? results)))
        (is (= [:bad-signature nil nil :already-guarded :invariant-violated nil :ambiguous-envelope :bad-nonce]
               (mapv :reason results)))
        (is (= #{[7]} (d/q [:find '?v :where ['?e a '?v]] @c)))
        (is (= {:balance (- 1000000 (reduce + (map :fee results))) :nonce 5}
               (select-keys (account/account @c sender) [:balance :nonce])))
        (let [eid (d/q [:find '?e '. :where ['?e a 7]] @c)
              result (submit 2 [(sign-env 6 :tx-data [[:db/retract eid a 7]])])]
          (is (:ok? (first result)))
          (is (empty? (d/q [:find '?v :where ['?e a '?v]] @c)))))
      (finally (d/release c) (d/delete-database cfg)))))

(deftest profile-accepts-only-its-documented-shape
  (let [reg {:guards :demo/level :query (guard/predicate-query '>= 1)}]
    (is (some? (guard/compile-registration reg)))
    (doseq [r [(assoc reg :rules []) (assoc reg :guards :unqualified)
               (assoc reg :query (guard/predicate-query 'count 1))
               (assoc reg :query (guard/predicate-query '>= 1.5))
               (update reg :query conj :extra)]]
      (is (nil? (guard/compile-registration r))))))

(deftest binding-survives-a-file-store-reopen
  (let [dir (.toFile (java.nio.file.Files/createTempDirectory
                      "skuld-value-guard-" (make-array java.nio.file.attribute.FileAttribute 0)))
        cfg {:store {:backend :file :path (.getPath (java.io.File. dir "db")) :id (random-uuid)}
             :schema-flexibility :write}
        attr :example/level]
    (try
      (d/create-database cfg)
      (let [db (d/connect cfg)]
        (try
          (d/transact db guard/schema)
          (d/transact db [{:db/ident attr :db/valueType :db.type/long
                           :db/cardinality :db.cardinality/one}])
          (let [reg {:guards attr :query (guard/predicate-query '>= 1)}]
            (d/transact db (:tx-data (guard/revision reg (guard/compile-registration reg)))))
          (finally (d/release db))))
      (let [db (d/connect cfg)]
        (try
          (let [report (d/with @db [{:db/id "entry" attr 0}])]
            (is (= [{:attribute attr}] (guard/violations @db (:tx-data report)))))
          (finally (d/release db))))
      (finally (d/delete-database cfg) (.delete dir)))))
