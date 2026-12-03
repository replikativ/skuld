# skuld

<p align="center">
<a href="https://clojurians.slack.com/archives/CB7GJAN0L"><img alt="Clojurians Slack" src="https://badgen.net/badge/-/slack?icon=slack&label"/></a>
<a href="https://clojars.org/org.replikativ/skuld"><img alt="Latest Clojars release" src="https://img.shields.io/clojars/v/org.replikativ/skuld.svg"/></a>
<a href="https://circleci.com/gh/replikativ/skuld"><img alt="CircleCI build" src="https://circleci.com/gh/replikativ/skuld.svg?style=shield"/></a>
<a href="https://github.com/replikativ/skuld/tree/main"><img alt="Last commit on main" src="https://img.shields.io/github/last-commit/replikativ/skuld/main"/></a>
</p>

A permissionless ledger on [urd](https://github.com/replikativ/urd), where the
database is [datahike](https://github.com/replikativ/datahike) and the smart
contracts are Datalog.

*Skuld is the third Norn, sister to Urðr. The name means **debt** — from Old
Norse `skulu`, and sharing its root with English **should**. Urd decides what
has become; skuld is what is owed. Both meanings are the subject matter: a
ledger is obligations, and its contracts are invariants — statements of what
should hold.*

> **Status** — Skuld is an experimental, unaudited library. There is no public network. See [known limitations](#known-incomplete).

## Validator transport and vote keys

For a public WSS listener, terminate TLS at Nginx and proxy WebSocket upgrades
to the private Kabel/http-kit endpoint. Check that the actual public client
negotiates TLS 1.3 with `X25519MLKEM768` if you require hybrid key exchange.
Keep the backend port unpublished and reachable only by the proxy. See
[Kabel's proxy configuration](https://github.com/replikativ/kabel#wss-behind-nginx)
and [Urd's deployment guidance](https://github.com/replikativ/urd/blob/main/doc/security.md#wss-deployment).

Skuld validators use an independent Ed25519 envelope key and a mandatory
RFC 10073 ML-DSA-65 + Ed25519 vote key. The validator registration binds
both public keys with proofs of possession. Start a fresh testnet with
new validator credentials. `bin/check-guard-devnet` runs four validators
and uses an independent client to verify the resulting hybrid certificates.
`bin/check-validator-join` exercises registration, bootstrap, and voting with
fresh credentials. The join drill gives Datahike a 65,536-character string cap
so it can persist block checkpoints containing the registration proof.

To run the guard devnet through Nginx, configure the proxy upstream for the
chosen local port and point the three follower validators at its WSS URL:

```sh
SKULD_DEVNET_PORT=48080 SKULD_DEVNET_WSS_URL=wss://validator.example.org/kabel \
  bin/check-guard-devnet
```

All followers must trust the certificate for that URL. The default command
uses local WebSockets.

## Install

Add the [Clojars release](https://clojars.org/org.replikativ/skuld) to your application’s `deps.edn`:

```clojure
{:deps {org.replikativ/skuld {:mvn/version "0.1.19"}}}
```

Start `clojure -M` in your application and create a signer:

```clojure
(require '[skuld.client :as client])

(def identity-record (client/new-identity))
(def signer (client/signer identity-record))
(:ns signer) ; the account namespace
```

## What it is

A sender signs a vector of Datahike entity maps and write operations.

```clojure
{:chain :urd-net
 :sender  "<hex of your genesis hash>"
 :nonce   7
 :tx-data [{:db/id "note" :<your-namespace>/text "hello"}]
 :public-key <32 bytes>
 :signature  "<base64url Ed25519>"}
```

Validators apply an ordinary signed write in this order.

```
bounded envelope → chain and input checks → authorised signing key → signature
  → nonce and funds → permitted operations → bounded transaction preparation
  → ownership and price → change guards → settlement and storage → commit
```

A single entity retraction can remove an entire component tree. Datahike
accounts for rows visited during preparation, and Skuld checks ownership and
guards against the resulting changes. The transaction specification lists
the supported forms, limits, fees and refusal reasons. [Ordinary signed writes](doc/transactions.md#ordinary-signed-writes)

### Identity is a genesis hash, not a public key

Your account namespace is the hash of a genesis record. That indirection is
what lets an operational key rotate without your identity moving — the
difference between this and the `did:key` / SSB model, where the key *is* the
name and rotation means becoming somebody else.

### Ownership is per row, and the protocol's rows are nobody's

A hex namespace belongs to the key that owns it. Everything under `db`,
`invariant`, `urd.account`, `urd.stake` and `rules` is protocol state that no
sender may write. The one exception is `urd.stake.intent`, a **request**
channel: writing one moves nothing, and the protocol re-validates every intent
at the end of the block against state the sender does not control before any
value moves.

### Staking is an ordinary transaction

```clojure
[{:db/id "intent"
  :urd.stake.intent/op :delegate
  :urd.stake.intent/validator "<validator namespace>"
  :urd.stake.intent/amount 3000000}]
```

No second envelope kind, no separate signing scheme. Solana is the precedent:
its Stake Program was a builtin inside the validator and is now an ordinary
program, so the runtime *reads* staking state rather than owning it.

Rewards are F1 (O(1) in delegators), slashing is share-dilution, and validator
set changes reach consensus at epoch boundaries — except jailing, which does
not wait, because a jailed validator held in the set keeps taking proposer
turns it will not answer.

### Conservation laws are checked every block

`skuld.conservation` states five properties over the stake projection and
**halts the node** when one is false, the way Cosmos's crisis module does.
They run against the candidate final state before the ledger publishes the completed height. Recovery preserves the already settled envelope prefix.

Each corresponds to a bug this codebase actually shipped and fixed.

## Guides

- [Transactions](doc/transactions.md) — the envelope, the admission pipeline,
  every refusal reason and what it costs
- [Identity](doc/identity.md) — why a namespace is a genesis hash rather than a
  public key, and what rotation does and does not do yet
- [Ownership](doc/ownership.md) — row ownership, protocol state, and the
  request namespace that lets you ask the protocol for something
- [Staking](doc/staking.md) — validators, shares, F1 rewards, slashing,
  jailing, epochs, and the datom projection
- [Invariants](doc/invariants.md) — Datalog guards, dispatch on produced
  datoms, and what registration has to check before it is safe
- [Economics](doc/economics.md) — gas versus storage, the fee schedule, who
  pays for a byte, issuance
- [Conservation laws](doc/conservation.md) — the five properties checked every
  block, and why a violation halts the node
- [Writing a client](doc/interop/README.md) — in Python, sharing no code

## Signing a contract

With the signer above and a funded account, read the next nonce from the finalized ledger before signing a guard.

```clojure
;; After genesis funds this identity and installs the business attributes:
(def nonce (:next-nonce (client/account-state db (:ns signer))))
(def deployment (client/sign-guard signer chain nonce registration))
;; Submit deployment to the validator transport. Use :guard-digest from the
;; confirmed result as :replaces when signing a later guard revision.
```

The [ticketing example](examples/tickets) funds two accounts, installs and replaces a guard, verifies acceptance and refusal, and transfers a shared row with the recipient’s countersignature.

The signer contains the operational key. Keep the identity's rotation key and
revocation secret offline. The local devnet below demonstrates transport and
certificate verification.

## Run the examples

The ticket example uses the released library. Copy [tickets.clj](examples/tickets/tickets.clj) into your application's `src` directory and run:

```sh
clojure -M -m tickets
```

For development against a Skuld checkout, run `clojure -M:dev -m tickets` from `examples/tickets`. The `:dev` alias selects the repository sources.

### Try a signed contract over WebSockets

Run `bin/check-guard-devnet` from the Skuld repository root. A client JVM creates a signing
identity, funds its account at local genesis, and submits a signed deployment,
two assertions, a retraction and a replay. Four Tendermint validators execute the batch on
independent databases. The client verifies the quorum certificate for every
height from genesis and replays the history to check the receipts and balance.
The drill uses a private temporary directory for client submission and
localhost WebSockets between validators. [Contract syntax and semantics](doc/invariants.md)

The [metered inventory experiment](doc/inventory-fuel.md) shows how to publish a signed Datalog invariant, limit its fuel, and replay the ledger using the pinned Datahike dependency.

## Running the tests

```
clj -M:test
```

The suite exercises two integration scenarios:

- **four validators over websockets** — each with its own file-backed datahike
  database, speaking Tendermint through Kabel with Ed25519 envelope identities,
  hybrid vote signatures, and wall-clock timers. Nothing coordinates the four databases; if they agree it
  is because consensus made them agree. Order is asserted, not just content.
- **three separate JVMs** replaying the same blocks and comparing their
  databases datom for datom, because determinism is what the whole thing rests
  on and two replicas in one process share caches that make them agree for the
  wrong reason.

Both are tagged `^:integration` because they bind ports and assert progress
against a wall clock, but `clj -M:test` does **not** exclude them. A consensus
ledger whose socket path is optional in CI is one whose socket path rots.

## Consensus support

| Urd algorithm | What Skuld exercises |
| --- | --- |
| Tendermint | Certified contract deployment and replay, four-validator transport, stake-driven committee changes, recovery drills |
| Round-robin | Stake updates and jailing in simulation |
| Raft | Decided log entries driving the Datahike ledger |
| Nakamoto | Real fork selection and reorganization of a Datahike ledger |

Tendermint is the proposed public-network profile. Switching the underlying
algorithm changes what a client can accept as final and how membership and
operator incentives work. Skuld has no live consensus-switch operation.

## Tendermint integration

The validator-join workflow landed on `main` after the 0.1.19 release.
A new operator can fund a fresh identity, register its own consensus key, and
enter the Tendermint committee through stake. Run `bin/check-validator-join`
to see four incumbents admit a fifth validator whose vote is required for the
next commit. The joining node checks certified history from genesis against an
independent checkpoint. [SDK and operator workflow](doc/validator-join.md)

The four-validator socket demo uses a fixed committee. Each validator signs
Tendermint votes as well as network envelopes, verifies the content ID and
schema of every proposed demo transaction, and stores consensus history in a
Konserve WAL beside its Datahike database. Datahike's committed vertex marks
supply the delivery cursor on restart. The socket test takes a client offline,
lets the other three commit new transactions, and reopens both stores. It checks
the recovered commit certificate and compares the transaction order across all
four databases.

Run `clojure -M:test -n skuld.ledger.cluster-test` to exercise the cluster.
The demo keeps validator keys and the roster in the running harness. Restarting the
whole deployment requires durable identity provisioning. Its one-fact schema
is for the demo; signed ledger admission, fees and staking are exercised in
separate Skuld tests. The Tendermint set-change simulation applies blocks to
independent Skuld databases, derives a jailed validator’s removal from stake,
then checks that the remaining validators activate the new powers and continue
committing. Compute each proposal’s content ID after attaching these updates.
For a stake-backed validator, use `skuld.join/node-options` with the local
driver atom, trusted genesis powers, operator namespace, private validator
credential, and application's payload validator. It configures hybrid vote
signing and verification, Ed25519 envelope authentication, and proposal
validation at the consensus height. See the [validator join guide](doc/validator-join.md)
for provisioning, bootstrap, and startup. The validator compares updates with
its own applied ledger at the consensus height, including during catch-up.
The stake projection stores the expected updates in the same
transaction as the block's final stake state, so reopening the driver preserves
an outstanding change. All validators must upgrade together because this adds
data to the application state. A non-genesis legacy stake database without a
recorded update boundary requires replay from verified history before voting.

Run `bin/check-tendermint-restore` to exercise offline state transfer. It
starts three fresh JVMs and uses temporary file stores and per-validator
envelope identities and composite vote keys. The returning peer stops at cursor 3. The surviving
quorum changes voting power and reaches cursor 12 with a three-height
decision window. After the donor stops, stage its database image and compare
the application digest and cursor with an independently trusted consensus
boundary (committee, powers, priorities, and last decided height). Retain
the returning peer's signing state and replay registers in its own WAL. The
drill checks stale/mismatched pairs before activating the staged copy, then
checks agreement and a fresh certificate through cursor 15. The copied
Datahike image retains its store ID; the donor stays offline in the final
phase. The drill pins its manifest in a trusted temporary directory. Production
distribution needs an authenticated manifest and an atomic, restartable
switch of the application and consensus stores.

Reopening a linear Datahike history scans its ordered vertex metadata and
commit boundaries. Histories with merges, rewinds or nonstandard metadata
use the historical recovery path. This bounds repeated enumeration on the
normal path; the database still opens its historical commit objects.

## Known incomplete

Not "untested" — *not built yet*, and the chain would behave wrongly if used:

- The block pays matured unbonding principal and allocates fees. Validator commission and delegator rewards are withdrawable. Operators can reconcile a finalized snapshot against the opening supply with `skuld.block/reconcile-supply`.
- Public-network genesis allocations, validator incentives, governance and collateral rate changes need an agreed policy. [Economics](doc/economics.md)
- On-chain guard deployment supports metered queries over resolved assertions and retractions, as well as integer value predicates. A guard may read declared attributes of other accounts. Only the attribute owner can attach a revision to that attribute. An attribute can have four guards. Within an envelope each distinct triggered revision executes once and sees resolved changes on its readable attributes. Named contract revisions can be published independently, replaced by digest or frozen. The four-source
  guard and rule-program registration API is limited to trusted local installation.
- Authenticated equivocation evidence still needs a block entry point:
  `stake/handle-equivocation` has no live block caller, so slashing
  for a double-sign is state-level machinery with nothing driving it.

There is more, with measurements, in the internal backlog.

## Layout

```
src/skuld/            the chain: boundary, block, staking, invariant, conservation
src/skuld/ledger/     the substrate: accounts, authz, ownership, cost, stake
doc/interop/          a client in Python, sharing no code with skuld
```

## License

Copyright © 2026 Christian Weilbach. Distributed under the [Apache License, Version 2.0](LICENSE).
