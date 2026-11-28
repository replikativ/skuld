# Transactions

A transaction is ordinary datahike transaction data, signed.

```clojure
{:chain      :urd-net
 :sender     "<64 hex chars — the hash of your genesis record>"
 :nonce      7
 :tx-data    [{:db/id "note" :<your-namespace>/text "hello"}]
 :public-key <32 bytes>
 :signature  "<base64url Ed25519>"}
```

The sender signs canonical CBOR of `{:chain :sender :nonce :tx-data}`.
When the envelope includes `:fuel`, the signed map includes its exact value,
including an explicit zero. The verifier checks the public key against the
account's registered genesis. See the [wire format](interop/README.md).

## The admission pipeline

```
chain          match the configured chain
input          validate fuel and the submitted transaction tree
known sender   find the genesis registered for this namespace
key authorised verify the sender and the key against the genesis
signature      verify the signed payload
nonce          require the next account nonce
funds          reserve the base fee
prepare        apply the stamped forms under the expansion limit
scope          check ownership of the resulting datoms
price          check balance against the price and signed guard allowance
guards         evaluate registered change guards on the candidate report
settlement     add fee and nonce entries and run trusted invariants
storage        check storage balances before committing
```

The genesis is read from the **account**, not the envelope. It is ~320 bytes
against a 32-byte key and changes only on rotation, so holding it on chain is
what lets an operational key rotate without the namespace moving.

### What the candidate report supplies

Pricing, ownership checks and change guards share the speculative transaction
report. For example, `:db/retractEntity` names only the entity in the
submitted form. Its report identifies each removed attribute, including facts
removed from a component. Settlement then prepares the effects with their
accounting entries for trusted invariants and storage checks.

## Every refusal, and what it costs

| reason | what happened | fee |
|---|---|---|
| `:wrong-chain` | signed for another chain | 0 |
| `:invalid-fuel` | signed guard allowance outside its permitted range | 0 |
| `:input-limit` | input tree exceeds the node or depth limit | 0 |
| `:unknown-sender` | no genesis registered for that namespace | 0 |
| `:sender-key-mismatch` | genesis does not hash to `:sender`, or does not authorise this key | 0 |
| `:bad-signature` | Ed25519 verification failed | 0 |
| `:bad-nonce` | not exactly one more than stored; carries `:expected`/`:got` | 0 |
| `:cannot-pay-base-fee` | balance below the base fee | 0 |
| `:preparation-limit` | the pricing pass exhausted its logical expansion allowance | base |
| `:malformed` | the `d/with` threw; carries an `:error` keyword | base |
| `:out-of-scope` | wrote something not yours; carries `[{:attr :reason}]` | base |
| `:insufficient-funds` | priced cost exceeds balance; carries `:needed`/`:balance` | base |
| `:invariant-violated` | a guard refused; carries the attributes | base plus consumed guard fuel |
| `:insufficient-storage` | the block's storage post-condition rolled it back | base plus consumed guard fuel |

The two tiers are deliberate. **A refusal that names no authenticated payer
costs nothing** — charging a bad signature would take a fee from whoever the
forger claimed to be. Charging starts once the nonce and base-fee checks succeed.

Measured on a fresh account with the default schedule:

```clojure
{:ok? true                                          :fee 1371}
{:ok? false :reason :bad-nonce  :expected 2 :got 7  :fee 0}
{:ok? false :reason :out-of-scope                   :fee 1000
 :violations [{:attr :<bob>/note :reason :other-users-namespace}]}
{:ok? false :reason :insufficient-funds :needed 2001366 :fee 1000}
{:ok? false :reason :invariant-violated :violations [:<alice>/note] :fee 1164}
```

## A refused transaction still transacts

It applies the fee and the nonce bump without the sender's effects. A refusal
that wrote nothing would leave the nonce unspent, and a transaction that can be
retried for free after being refused is a free retry loop.

`:invariant-violated` is charged the price of the **refusal** rather than the
base fee, because reporting the base while applying a priced refusal left any
consumer reconciling on `:fee` off by a per-transaction constant.

## Storage is a post-condition

After a transaction is admitted, the block applies it speculatively and checks
that every affected account can still cover its residency. If not, the whole
transaction is rolled back and the fee applied.

It is a post-condition rather than a per-datom check because a transaction that
grows and shrinks internally is legitimate, and rather than an escrow because a
refund is a payment — and a transaction that pays its own sender is a minting
attack waiting to be found.

> **Known gap.** The check is per *transaction*, against the account's full
> balance, and no cumulative usage counter is persisted. Split the same writes
> across N transactions and the bound is evaded; the only real limit on state
> growth today is the gas fee.

## What is not checked here

`:db/fn` — datahike resolves it, but it is definable in no schema, cannot be
installed under `:schema-flexibility :write`, and could not survive CBOR
anyway, since a function object has no encoding. Recorded because reading the
call site alone suggests the opposite.

## See also

[Identity](identity.md) for how a sender is authenticated ·
[Ownership](ownership.md) for what "yours to write" means ·
[Invariants](invariants.md) for the guards ·
[Economics](economics.md) for the fee schedule

## Transaction preparation limit

Before signature verification or ownership stamping, the ordinary-write admission
path accepts at most 65,536 input nodes and 64 nesting levels. The outer
transaction collection is one node at depth zero. Each collection, scalar, map
key and map value is visited once per occurrence. Exceeding either limit gives
`:input-limit`, with zero fee and the nonce still available. These are structural
limits on decoded data. A long string or byte array is one scalar.

The ledger gives Datahike 65,536 logical expansion units to prepare one
ordinary signed write for pricing. Each form dispatched by the transactor
costs one, including generated operations and redundant assertions. A
retraction spends one more for each index lookup and each matching datom.
Removing a component tree can therefore reach the limit with a single
submitted form. Ownership stamps and transaction metadata are included.

If preparation exceeds the limit, the receipt records `:preparation-limit`.
Only the base fee and nonce advance. Guard evaluation starts after successful
preparation and draws from the separately signed `:fuel` allowance. The
expansion limit leaves successful transaction fees unchanged. It covers the
pricing pass. Decoding, ownership stamping, schema and index maintenance, and
preparing the final transaction with its accounting entries have work outside
this counter.
