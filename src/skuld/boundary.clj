(ns skuld.boundary
  "The whole transaction boundary, in one place.

      signature -> nonce -> funds -> ONE d/with -> scope -> invariants -> charge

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

  ## One d/with, four answers

  The speculative transaction is run ONCE and gives us the price, the scope
  check, the invariant dispatch, and the effects to apply.

  Computing any of these from the SUBMITTED tx-data instead is the single
  mistake this codebase has made three times -- in attribute scoping, in row
  ownership through the `:db/isComponent` cascade, and in invariant dispatch.
  Submitted forms do not name what a transaction touches.

  ## A refused transaction still transacts

  It applies the fee and the nonce bump without the sender's effects. A
  refusal that wrote nothing would leave the nonce unspent, and a transaction
  that can be retried for free after being refused is a free retry loop."
  (:require [clojure.core.async :refer [<!!]]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.cost :as cost]
            [skuld.invariant :as inv]))

(defn admit
  "Decide, price, and produce the transaction to apply.

  `policy` is node configuration: `{:chain c :schedule s}`.
  `envelope` is wire data: `{:sender hex :public-key bytes :signature s
                             :nonce n :tx-data [...]}`.

  Returns `{:ok? bool :reason kw :fee n :apply [...] :violations [...]}`."
  [conn {:keys [chain schedule] :or {schedule cost/default-schedule} :as _policy}
   {:keys [sender public-key signature nonce tx-data] :as envelope}]
  (let [db (deref conn)]
    (cond
      ;; The chain the sender signed for must be the chain we are. Compared
      ;; against node config, never against the envelope's own claim.
      (not= chain (:chain envelope))
      {:ok? false :reason :wrong-chain :fee 0 :apply []}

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

      ;; Charged nothing: a bad signature names no account we can debit, so a
      ;; fee would be taken from whoever the forger claimed to be.
      (not (<!! (authz/verified-author?
                 {:chain chain :sender sender :public-key public-key
                  :signature signature :nonce nonce :tx-data tx-data})))
      {:ok? false :reason :bad-signature :fee 0 :apply []}

      :else
      (let [settled (account/settle db {:sender sender :nonce nonce :tx-data tx-data}
                                    {:schedule schedule})]
        (if-not (:ok? settled)
          settled
          ;; `(:report priced)`, not `priced`. The price map has a `:tx-data`
          ;; key only via its report, so passing the map yields an EMPTY
          ;; attribute set and every invariant silently fails to fire.
          (let [priced (cost/price schedule db (:apply settled))
                vs (try
                     (inv/violations conn (:report priced) (:apply settled) (:schema db))
                     ;; A guard that throws is a guard that failed, not a
                     ;; transaction that passed. An invariant query is
                     ;; attacker-supplied, so a malformed one escaping here
                     ;; would take the node down on a transaction consensus
                     ;; has already ordered.
                     (catch Throwable _ [{:attribute :invariant/threw}]))]
            (if (seq vs)
              (let [refused (account/settle db {:sender sender :nonce nonce :tx-data []}
                                            {:schedule schedule})]
                {:ok? false :reason :invariant-violated
                 :violations (mapv :attribute vs)
                 ;; The fee ACTUALLY debited, not the base fee. Reporting the
                 ;; base while applying the priced refusal left any consumer
                 ;; reconciling on `:fee` off by a per-transaction constant.
                 :fee (:fee refused)
                 :apply (:apply refused)})
              settled)))))))
