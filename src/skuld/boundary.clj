(ns skuld.boundary
  "The whole transaction boundary, in one place.

      signature -> nonce -> funds -> price and scope -> invariants -> charge

  ## Policy and envelope are separate arguments, deliberately

  `policy` is node configuration. `envelope` is whatever arrived on the wire.
  They are separate parameters because merging them was a vulnerability: an
  earlier version destructured `:system-writers` and `:schedule` from the same
  map that carried the signature, and the signature covers only
  `{:chain :sender :nonce :tx-data}`. A sender could therefore declare
  themselves a system writer, and supply a fee schedule that priced their own
  transaction at zero. Both were demonstrated.

  `:chain` is signed AND compared against the node's own configured chain
  here. Signing it is not enough on its own -- if the verifier takes the chain
  from the same envelope, an attacker simply signs for whatever chain they
  declare, and the domain separation `urd.consensus.auth` exists to provide
  evaporates.

  ## Why the order is what it is

  Each step is cheaper than the one after it, and each can refuse alone. A
  signature check is one Ed25519 operation against a key we hold; a nonce and
  a balance are lookups; `d/with` walks the database and allocates; invariants
  run Datalog someone else wrote. Doing the expensive half first is how a node
  is made to work hard for a message anyone can send.

  ## Transaction reports

  Settlement prices and authorizes the stamped user operations. For an
  accepted candidate, the boundary prepares a report over the complete
  settlement, including the fee and nonce. Guard dispatch and evaluation
  share that report. Storage accounting and commit happen in block/apply-block.

  ## A refused transaction still transacts

  It applies the fee and the nonce bump without the sender's effects. A
  refusal that wrote nothing would leave the nonce unspent, and a transaction
  that can be retried for free after being refused is a free retry loop."
  (:require [clojure.core.async :refer [<!!]]
            [datahike.api :as d]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.cost :as cost]
            [skuld.guard :as guard]
            [skuld.invariant :as inv]
            [skuld.transaction :as transaction]))

(defn admit-prepared
  "Admit an ordinary envelope against the current connection. On success,
  ::report is the speculative settlement shared with block storage checks.
  The block owns the optional single-threaded remaining-unit counter."
  [conn {:keys [chain schedule] :or {schedule cost/default-schedule} :as policy}
   {:keys [sender public-key] :as envelope} remaining]
  (let [db (deref conn)]
    (cond
      ;; The chain the sender signed for must be the chain we are. Compared
      ;; against node config, never against the envelope's own claim.
      (not= chain (:chain envelope))
      {:ok? false :reason :wrong-chain :fee 0 :apply []}

      (and (contains? envelope :fuel)
           (not (and (nat-int? (:fuel envelope)) (<= (:fuel envelope) guard/max-fuel))))
      {:ok? false :reason :invalid-fuel :fee 0 :apply []}

      (not (transaction/input-fits? (:tx-data envelope)))
      {:ok? false :reason :input-limit :fee 0 :apply []}

      ;; The genesis is read from the ACCOUNT, not from the envelope: it is
      ;; ~320 bytes against a 32-byte key, it changes only on rotation, and
      ;; holding it on-chain is what lets the operational key rotate without
      ;; the namespace moving.
      ;; No genesis registered for this namespace: nothing can authorise a key
      ;; for it, so the sender is unknown to us rather than lying. Distinct
      ;; from the mismatch below because the fix is different -- one is
      ;; "register your identity", the other is "you signed with the wrong
      ;; key" -- and a caller that cannot tell them apart cannot say which.
      (nil? (:genesis (account/account db sender)))
      {:ok? false :reason :unknown-sender :fee 0 :apply []}

      ;; The sender is a genesis, and the key must be one the genesis
      ;; authorises. Taking `:sender` on trust -- which an earlier version did,
      ;; because nothing composed `authz` into this path -- let anyone spend
      ;; anyone's balance.
      (not (authz/authorised? (:genesis (account/account db sender))
                              public-key sender))
      {:ok? false :reason :sender-key-mismatch :fee 0 :apply []}

      :else
      (let [{:keys [payload reason]} (<!! (authz/verify-payload envelope))]
        (cond
          reason {:ok? false :reason reason :fee 0 :apply []}
          (and (contains? envelope :storage-terms)
               (not (<!! (authz/valid-acceptances? envelope #(:genesis (account/account db %))))))
          {:ok? false :reason :invalid-storage-acceptance :fee 0 :apply []}
          :else (let [settled (account/settle db payload (assoc policy :preparation-remaining remaining))]
            (if-not (:ok? settled)
              settled
              (let [forms (:apply settled)
                    [report violations reason]
                    (try
                      (let [report (if remaining
                                     (cost/prepare db forms Long/MAX_VALUE remaining)
                                     (d/with db forms))]
                        [report (inv/violations report forms) nil])
                      (catch Throwable e
                        (if (= :block-preparation-limit (:error (ex-data e)))
                          [nil nil :block-preparation-limit]
                          [nil [{:attribute :invariant/threw}] nil])))]
                (cond
                  reason {:ok? false :reason reason :fee 0 :apply []}
                  (seq violations)
                  (assoc (account/refusal-settlement db envelope schedule settled)
                         :ok? false :reason :invariant-violated
                         :violations (mapv :attribute violations))
                  :else (assoc settled ::report report))))))))))

(defn admit
  "Decide, price, and produce the transaction to apply.

  `policy` is node configuration: `{:chain c :schedule s}`.
  `envelope` is wire data: `{:sender hex :public-key bytes :signature s
                             :nonce n :tx-data [...]}`.

  Returns `{:ok? bool :reason kw :fee n :apply [...] :violations [...]}`."
  [conn policy envelope]
  (dissoc (admit-prepared conn policy envelope nil) ::report))
