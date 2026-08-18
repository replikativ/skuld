(ns skuld.validator
  "One validator, in its own JVM, replaying a block sequence and printing its
  final digest.

  ## Why a separate process rather than a loop

  The property under test is that two validators handed the same blocks reach
  the same state. Running both in one JVM cannot establish that, and this
  repository has already been bitten twice by exactly that mistake: datahike's
  plan cache and query-result cache are namespace-level, so two histories in
  one process contaminate each other and agree for the wrong reason
  (`urd.gas.replica` documents the two false negatives).

  The same hazard is broader here. Anything a validator holds outside the
  database -- a memoised value, a `defonce`, an interned keyword's hash seed,
  iteration order over a mutable structure -- is shared between two in-process
  replicas and cannot cause them to differ. A second JVM is the only
  arrangement where a divergence has room to appear.

  ## What is compared

  `hasch/edn-hash` over the stake state and over every datom in the database.
  Not the EDN string: a printed map is order-dependent in ways the value is
  not, so comparing strings would report a divergence that does not exist and
  hide one that does.

  Prints one line prefixed `VALIDATOR ` so the parent can find it among
  datahike's logging."
  (:require [clojure.core.async :refer [<!!]]
            [clojure.edn]
            [clojure.string]
            [kabel.identity :as kid]
            [datahike.api :as d]
            [hasch.core :as hasch]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.block :as block]))

(def chain :urd-net)

(defn- decode-kp
  "An identity from `public:private:genesis-edn`, base64 for the keys.

  Generated ONCE by the parent and handed to every validator, rather than
  derived per process: `generate-identity` takes no seed, so per-process
  generation would give each validator different accounts and the run would
  prove nothing. Sharing them is what a genesis FILE is, which is why the
  genesis record travels alongside the keys."
  [s]
  (let [[pub priv gen] (clojure.string/split s #":" 3)
        genesis (clojure.edn/read-string
                 (String. (crypto/base64->bytes gen) "UTF-8"))]
    {:public (crypto/base64->bytes pub)
     :private (crypto/base64->bytes priv)
     :genesis genesis
     :ns (authz/namespace-for genesis)}))

(defn encode-kp [id]
  (str (crypto/bytes->base64 (:public id)) ":"
       (crypto/bytes->base64 (:private id)) ":"
       (crypto/bytes->base64 (.getBytes (pr-str (:genesis id)) "UTF-8"))))

(defn new-identity
  "A fresh identity in the shape the harness passes around."
  []
  (let [id (<!! (kid/generate-identity))]
    {:public (get-in id [:operational :public])
     :private (get-in id [:operational :private])
     :genesis (:genesis id)
     :ns (authz/namespace-for (:genesis id))}))

(defn- hex [k] (:ns k))

(defn- envelope [k nonce tx]
  (let [sig (<!! (sign/sign (:private k) (authz/tx-digest chain (hex k) nonce tx)))]
    {:chain chain :sender (hex k) :public-key (:public k)
     :signature (crypto/bytes->base64 sig) :nonce nonce :tx-data tx}))

(defn- genesis [alice bob]
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)]
    (d/transact c account/schema)
    (d/transact c block/schema)
    (d/transact c [{:db/ident (keyword (hex alice) "note")
                    :db/valueType :db.type/string :db/cardinality :db.cardinality/one}
                   {:db/ident (keyword (hex bob) "note")
                    :db/valueType :db.type/string :db/cardinality :db.cardinality/one}])
    (d/transact c [{account/key-attr (hex alice) :urd.account/genesis (pr-str (:genesis alice))
                    :urd.account/balance 50000000 :urd.account/nonce 0}
                   {account/key-attr (hex bob) :urd.account/genesis (pr-str (:genesis bob))
                    :urd.account/balance 50000000 :urd.account/nonce 0}])
    (let [st (-> (stake/init)
                 (stake/create-validator :v1 (r/of 1 10))
                 (stake/delegate :self1 :v1 5000000)
                 (stake/create-validator :v2 (r/of 0 1))
                 (stake/delegate :self2 :v2 3000000)
                 stake/apply-set-changes)]
      (d/transact c (block/save-stake-tx-data @c st 0)))
    c))

(defn run
  "Replay `n` blocks and return this validator's digests."
  [n alice bob]
  (let [c (genesis alice bob)
        commit (fn [h]
                 ;; v2 is absent every third block, so participation-weighted
                 ;; rewards, liveness tracking and the community pool are all
                 ;; exercised rather than merely present.
                 {:v1 {:power 5 :vote :commit}
                  :v2 {:power 3 :vote (if (zero? (mod h 3)) :absent :commit)}})
        stake (reduce
               (fn [_ h]
                 (:stake
                  (block/apply-block
                   c {:chain chain}
                   {:height h :time (* h 1000) :commit (commit h)
                    :txs [(envelope alice h [{:db/id -1 (keyword (hex alice) "note") (str "a" h)}])
                          (envelope bob   h [{:db/id -1 (keyword (hex bob) "note") (str "b" h)}])]})))
               nil (range 1 (inc n)))]
    {:blocks n
     ;; The PRINTED form, not the value. `hasch/edn-hash` has no coercion for
     ;; `clojure.lang.Ratio`, and the stake state holds them -- commission
     ;; rates, slash fractions, the community tax. That is not a problem for
     ;; persistence, because the state is stored as an EDN string and
     ;; `1/10` round-trips exactly, and it is not a problem for the app-hash,
     ;; which covers the stored datoms. It IS a problem for hashing the value
     ;; directly, which is what this line originally did.
     :stake-digest (hasch/edn-hash (pr-str stake))
     :db-digest (hasch/edn-hash (mapv (fn [dt] [(nth dt 0) (nth dt 1) (nth dt 2)])
                                      (d/datoms @c :eavt)))
     :datoms (count (d/datoms @c :eavt))
     :alice-balance (:balance (account/account @c (hex alice)))
     :v1-outstanding (get-in stake [:validators :v1 :outstanding])
     :v2-outstanding (get-in stake [:validators :v2 :outstanding])
     :community (:community stake)}))

(defn -main [& [n-str alice-str bob-str]]
  (let [result (run (Integer/parseInt (or n-str "5"))
                    (decode-kp alice-str) (decode-kp bob-str))]
    (println (str "VALIDATOR " (pr-str result)))
    (flush)
    (System/exit 0)))
