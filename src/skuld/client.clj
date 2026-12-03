(ns skuld.client
  "Client signing API. Envelopes can be submitted as maps or encoded with skuld.wire/encode-envelope."
  (:require [clojure.core.async :refer [<!!]]
            [netz.identity :as identity]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.block :as block]
            [skuld.guard :as guard]
            [skuld.staking :as staking]
            [skuld.validator-keys :as keys]
            [skuld.wire :as wire]
            [skuld.transaction :as transaction]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.account :as account]
            [skuld.ledger.storage :as storage]
            [urd.crypto :as crypto]))

(defn signer
  "Derive the hot signer from a Netz identity. Keep the full identity for offline recovery."
  [{:keys [operational genesis]}]
  (assoc (select-keys operational [:public :private])
         :genesis genesis :ns (authz/namespace-for genesis)))

(defn new-identity
  "Generate a complete Netz identity, including its cold recovery material."
  []
  (<!! (identity/generate-identity)))

(defn account-state
  "Read a funded account from a finalized database using the chain's storage rate."
  ([db owner] (account-state db owner storage/default-rate))
  ([db owner rate]
   (let [db (block/finalized-db db)]
     (when-let [acct (account/account db owner)]
       (assoc (select-keys acct [:balance :nonce])
              :next-nonce (inc (:nonce acct))
              :storage-bytes (storage/recorded db owner)
              :spendable (storage/spendable db owner rate))))))

(defn active-guard [db attribute]
  (guard/binding-for (block/finalized-db db) attribute))

(defn active-guards [db attribute]
  (mapv #(select-keys % [:invariant/guard-digest :invariant/guard-target])
        (guard/active-revisions (block/finalized-db db) attribute)))

(defn preview-guards
  "Preview ordinary write pricing and metered guards on a finalized snapshot before signing.
   Final admission also checks signatures, trusted invariants, collateral and block limits."
  ([db sender nonce forms fuel] (preview-guards db sender nonce forms fuel nil))
  ([db sender nonce forms fuel schedule]
   (cond
     (not (and (nat-int? fuel) (<= fuel guard/max-fuel))) {:ok? false :reason :invalid-fuel}
     (not (transaction/input-fits? forms)) {:ok? false :reason :input-limit}
     :else (dissoc (account/settle (block/finalized-db db)
                                   {:sender sender :nonce nonce :tx-data forms :fuel fuel}
                                   {:schedule schedule}) :apply))))

(defn- signed [id chain nonce fields digest]
  (assoc fields :chain chain :nonce nonce :sender (:ns id) :public-key (:public id)
         :signature (crypto/bytes->base64 (<!! (sign/sign (:private id) digest)))))

(defn sign-write
  "Sign ordinary Datahike forms. Include fuel when the write may trigger a change guard."
  ([id chain nonce forms]
   (signed id chain nonce {:tx-data forms} (authz/tx-digest chain (:ns id) nonce forms)))
  ([id chain nonce forms fuel]
   (signed id chain nonce {:tx-data forms :fuel fuel} (authz/tx-digest chain (:ns id) nonce forms fuel))))

(defn fund-account
  "Send existing liquid funds to a Netz identity and initialize its account on first receipt."
  [payer chain nonce genesis amount]
  (sign-write payer chain nonce
              [{:db/id "fund" :urd.stake.intent/op :fund-account :urd.stake.intent/amount amount
                :urd.stake.intent/recipient-genesis (crypto/bytes->base64 (wire/encode-envelope genesis))}]))

(defn register-validator-with-proof
  "Authorize public registration material produced by skuld.signer/provision!."
  [operator chain nonce {:keys [consensus-key key-proof]} commission-num commission-den]
  (sign-write operator chain nonce
              [{:db/id "register" :urd.stake.intent/op :create-validator :urd.stake.intent/validator (:ns operator)
                :urd.stake.intent/consensus-key consensus-key :urd.stake.intent/key-proof key-proof
                :urd.stake.intent/commission-num commission-num :urd.stake.intent/commission-den commission-den}]))

(defn register-validator
  "Sign a staking registration with the operator wallet and prove control of its vote and envelope keys."
  [operator chain nonce credentials commission-num commission-den]
  (let [key (crypto/bytes->base64 (:public credentials))
        proof (keys/prove (:private credentials) (staking/consensus-key-bytes chain (:ns operator) key))]
    (register-validator-with-proof operator chain nonce {:consensus-key key :key-proof (crypto/bytes->base64 proof)}
                                   commission-num commission-den)))

(defn sign-guard
  "Sign a complete registration. Set :replaces to the confirmed digest for replacement."
  [id chain nonce registration]
  (signed id chain nonce {:registration registration}
          (guard/registration-digest chain (:ns id) nonce registration)))

(defn offer-transfer
  "Sign an ordinary write and its map of recipient namespace to maximum
   additional liquid collateral. Each named recipient then calls accept-transfer."
  [id chain nonce forms fuel terms]
  (when-not (authz/valid-storage-terms? terms)
    (throw (ex-info "Invalid recipient collateral limits" {:reason :invalid-storage-terms})))
  (let [fields {:chain chain :sender (:ns id) :nonce nonce :tx-data forms :fuel fuel :storage-terms terms}]
    (signed id chain nonce fields (authz/offered-write-bytes fields))))

(defn accept-transfer
  "Countersign the exact offered write. The recipient's ordinary nonce is
   unaffected. Redelivery is bound to the original sender's chain and nonce."
  [id offer]
  (when-not (contains? (:storage-terms offer) (:ns id))
    (throw (ex-info "Signer is not a recipient of this offer" {:reason :not-a-recipient})))
  (assoc-in offer [:storage-signatures (:ns id)]
            {:public-key (:public id)
             :signature (crypto/bytes->base64 (<!! (sign/sign (:private id)
                                                              (authz/acceptance-bytes offer (:ns id)))))}))
