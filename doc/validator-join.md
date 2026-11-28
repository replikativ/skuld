# Joining a Tendermint chain

A holder can pay any Netz identity from spendable liquid funds. The recipient can register a validator and bond stake through the same signed transaction interface as any other wallet. Neither the payer nor a seed peer has authority to assign voting power.

## Wallet operations

The operator keeps its Netz recovery material offline and gives the validator process an Ed25519 voting key. In this example `payer` is an existing funded signer and `payer-nonce` is its next unsigned nonce. The receiving account starts at nonce 1.

```clojure
(require '[clojure.core.async :refer [<!!]]
         '[skuld.client :as client]
         '[skuld.wire :as wire]
         '[urd.consensus.attest :as attest])

(def identity-record (client/new-identity))
(def operator (client/signer identity-record))
(def vote-key (<!! (attest/generate-keypair)))

;; Send this signed CBOR frame to a transaction ingress.
(def payment (wire/encode-envelope
               (client/fund-account payer chain payer-nonce (:genesis operator) 6000000)))

;; After funding finalizes, submit these in nonce order.
(def registration (client/register-validator operator chain 1 vote-key 0 1))
(def delegation
  (client/sign-write operator chain 2
    [{:db/id "bond" :urd.stake.intent/op :delegate
      :urd.stake.intent/validator (:ns operator)
      :urd.stake.intent/amount 3000000}]))
```

Check the finalized staking intent result as well as the envelope receipt. A previously funded recipient can receive another payment. The account signature authorizes registration and the vote key signs a separate proof bound to the chain and operator namespace. The registered key is immutable in this profile. Anyone with spendable funds can delegate. At an epoch boundary the ledger ranks eligible validators by stake under the chain's power reduction and committee cap. The incumbents certify the next proposal carrying that change. The new power applies at the following height. Have the candidate ready to sync and vote before activation, particularly if its weight is needed for quorum.

## Starting the replica

1. Obtain the chain's genesis ledger, policies and initial powers independently. Configure a unique chain ID, `:require-consensus-key? true`, and each genesis validator's public `:consensus-key` in its stake record. Keep the online vote secret and its signing WAL together across restarts.
2. Initialize a fresh ledger from that genesis. Pass the driver atom, genesis powers, operator namespace, vote secret, and application's payload check to `skuld.join/node-options`. Proposals use a zero-based `:height` and a vector of canonical base64url signed CBOR frames in `:txs`. Use `skuld.join/proposal-frames` in the finalization handler.
3. Obtain a recent trusted checkpoint `{:cursor n :digest hex}` independently of the archive. A continuously following replica computes the digest by folding `skuld.join/history-digest` over finalized proposals in order, starting with nil. The checkpoint commits to the ordered history up to and excluding consensus height n. When old staking keys may have changed hands, verifying historical signatures alone cannot establish which chain the community currently follows.
4. Call `(join/bootstrap! driver wal options checkpoint (join/http-history archive-url) apply-finalized!)` in fresh staging stores. The archive can be a static HTTP server serving one archival CBOR map `{:proposal p :certificate c}` per numeric height. Verification uses each historical committee's own keys and quorum. On failure discard the staging stores. A returning signer must recover its existing WAL to preserve double-sign protection.
5. Start Urd's `validator/start-validator!` with the verified WAL, the same options and finalization handler, and a reachable Kabel seed. Every replica derives transport and vote verification keys from its own finalized staking state. A seed provides connectivity. Authorization comes from stake and verified keys.

## Running the example

`bin/check-validator-join` runs five replicas in one JVM with separate Datahike databases and WALs, real WebSocket consensus, and a loopback HTTP transaction and history endpoint. Four validators start with power one each. The fifth identity is generated after the first commit. It receives funds, registers, bonds three units of power, verifies four historical certificates, and signs at height 4. The committee's seven units of power require five for a commit, so the original four alone cannot pass the check.

The HTTP gateway and proposer in the drill are test fixtures. Operating a public deployment also requires persistent ingress and history availability, checkpoint distribution, and durable signer provisioning. The drill supplies deterministic block times and an empty rewards/liveness commit input.
