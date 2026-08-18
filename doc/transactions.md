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

The signature covers **canonical CBOR of `{:chain :sender :nonce :tx-data}`** and
nothing else — see [wire format](interop/README.md). `:public-key` is not
signed over, because it is checked against the genesis rather than trusted.

## The admission pipeline

Every step is cheaper than the one after it, and every step can refuse alone.
That ordering is the point: a signature check is one Ed25519 operation, a nonce
and a balance are lookups, `d/with` walks the database and allocates, and
invariants run Datalog somebody else wrote. Doing the expensive half first is
how a node is made to work hard for a message anyone can send.

```
chain          the chain you signed for is the chain we are
known sender   a genesis is registered for this namespace
key authorised the genesis hashes to :sender AND authorises this key
signature      one Ed25519 verification
nonce          exactly one more than the stored one
funds          balance covers at least the base fee
── one d/with ──
scope          the produced datoms are yours to write
price           the full cost, against the balance
invariants     every guard on a touched attribute holds
charge
```

`:chain` is compared against **node configuration**, never against the
envelope's own claim. Signing it is not enough on its own: if the verifier took
the chain from the same envelope, an attacker would sign for whatever chain
they declared and the domain separation would evaporate.

The genesis is read from the **account**, not the envelope. It is ~320 bytes
against a 32-byte key and changes only on rotation, so holding it on chain is
what lets an operational key rotate without the namespace moving.

### One `d/with`, four answers

The speculative transaction is run once and yields the price, the scope check,
the invariant dispatch, and the effects to apply.

Computing any of those from the **submitted** tx-data instead is the single
mistake this codebase has made three times — in attribute scoping, in row
ownership through the `:db/isComponent` cascade, and in invariant dispatch.
Submitted forms do not name what a transaction touches. A `:db/retractEntity`
mentions no attribute at all.

## Every refusal, and what it costs

| reason | what happened | fee |
|---|---|---|
| `:wrong-chain` | signed for another chain | 0 |
| `:unknown-sender` | no genesis registered for that namespace | 0 |
| `:sender-key-mismatch` | genesis does not hash to `:sender`, or does not authorise this key | 0 |
| `:bad-signature` | Ed25519 verification failed | 0 |
| `:bad-nonce` | not exactly one more than stored; carries `:expected`/`:got` | 0 |
| `:cannot-pay-base-fee` | balance below the base fee | 0 |
| `:malformed` | the `d/with` threw; carries an `:error` keyword | base |
| `:out-of-scope` | wrote something not yours; carries `[{:attr :reason}]` | base |
| `:insufficient-funds` | priced cost exceeds balance; carries `:needed`/`:balance` | base |
| `:invariant-violated` | a guard refused; carries the attributes | the refusal's own price |
| `:insufficient-storage` | the block's storage post-condition rolled it back | base |

The two tiers are deliberate. **A refusal that names no authenticated payer
costs nothing** — charging a bad signature would take a fee from whoever the
forger claimed to be. Everything past the signature has an authenticated sender
and is charged.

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
