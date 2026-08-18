# Ledger boundary — backlog

Findings from REPL exploration, to become tests in `test-ledger/` once the
design settles. Each entry says what was *observed*, not what is feared.

## Confirmed by experiment

- **A user cannot write kontor data.** Every `:kontor.*` attribute is a system
  attribute under attribute-namespace ownership, so an ordinary key posting a
  journal entry is refused `:not-a-system-writer`. Attribute-namespace
  ownership fits user-owned documents, not shared schema. This is the open
  design fork.
- **`:db/isComponent` cascade destroys other users' data.** Alice retracting
  her own entity produced `[:<bob>/secret "bobs-data" false]` on an entity she
  never named. Covered by `authz-test`.
- **`:db/retractEntity` names no attribute** yet retracts every attribute of
  the entity, including other users'. Covered by `authz-test`.
- **Stored transaction functions are unreachable in datahike.** `:db/fn` is
  resolved at `transaction.cljc:1415` but defined in no schema, cannot be
  installed under `:schema-flexibility :write`, and cannot be defined at all
  (`db` is a reserved namespace). Recorded in `authz-test`. Possible datahike
  issue.
- **Truncated key namespaces are grindable.** 10 hex chars = 40 bits ~ hours
  of targeted compute. Full 32-byte hex namespaces verified working in
  datahike (read, print, round-trip, install, transact, query).
- **Row-level ownership works.** A prototype `:urd/owner` check against
  `:db-before` admits a user's own new kontor posting and refuses overwriting
  another user's.

## Row-ownership prototype — 8/8 scenarios pass

Rule: sender's own namespace allowed anywhere (annotation); another user's
namespace refused; system attribute requires owning the row, where owned-in-
`db-before` must equal sender, a NEW row must declare `:urd/owner` = sender,
and an existing row with no owner is refused.

Verified: own-posting-with-owner ok; own-posting-without-owner refused;
overwrite-another's refused; legacy-unowned refused; transfer ok;
create-owned-by-someone-else refused; annotate-another's-row ok;
retractEntity-another's refused.

Two things fall out rather than being built: **transfer** (`:urd/owner` is
itself a system attribute, so only the current owner may change it) and the
**cascade defence** (the check reads produced datoms).

Still open:

- Ownership costs a lookup per touched entity, unlike namespace ownership
  which is self-evident from the attribute. Pricing impact unmeasured.
- Interaction with kontor's own gate/invariants unexplored: kontor already
  refuses unbalanced postings, so there are now two authorities.

## Scenario results (REPL, kontor + local datahike)

The deps.edn note saying kontor's Maven datahike pin conflicts with urd's
local worktrees is **resolved**: an explicit `:local/root` datahike in the
alias overrides kontor's transitive Maven pin, and both load.

### End-to-end: a real double-entry posting

`kontor.book/entry-tx-data` produces 4 entities / 20 datoms. Unmodified, ALL
20 are refused `:new-row-must-declare-owner` -- a client would have to stamp
every entity itself, which is invasive.

**The boundary should stamp ownership, not the client.** `stamp-owners` adds
`:urd/owner` to every new entity in the transaction, deterministically, so an
unmodified kontor builder passes: 24 datoms, zero violations. The signature
covers the client's original tx-data; every validator applies the same
transform.

Two details found by doing it:

- `:urd/owner` must be declared in schema -- kontor runs
  `:schema-flexibility :write`, so genesis installs it.
- kontor's builder emits a `"datomic.tx"` metadata entity, which the naive
  stamp also claims ownership of. Exclude it.

### Ownership costs, and why owner should be a REF

Per-entity ownership overhead on the posting above:

    owner as string (64-char hex)   +492   (~164/entity)
    owner as ref to a key entity    +309   (~103/entity)

Interning the key cuts ownership overhead by ~37%.

### Key rotation: O(1) vs O(n) vs migration

Rotating a key that owns 300 rows:

    owner as ref      3 datoms, cost 1,415     -- independent of rows owned
    owner as string   601 datoms, cost 84,537  -- O(rows)

Attribute-namespace ownership is worse than either: the attribute KEYWORD
encodes the key, so rotation rewrites every datom under a new attribute and
breaks every external reference to `:<oldkey>/foo`. Rotation is a full
migration, not a transaction.

**This is the strongest argument for owner-as-ref**, and against putting the
key in the attribute namespace at all.

### Griefing: price does not track work

Cost per nanosecond of `d/with` time -- what an attacker pays per unit of
validator work. Single noisy measurements, so read the ORDER, not the
magnitudes:

    big-string (100KB)     84x OVERpriced vs baseline
    one-small-datom        baseline
    card-many-200          ~2x cheap
    many-unique-lookups    ~3x cheap
    retract-wide-entity    2-5x cheap   <- best attacker value

**The `:datom-retracted 50` discount IS the attacker advantage.** Pricing
retraction equal to addition moves `retract-wide-entity` from 2.13x to 1.07x
-- essentially fair. The schedule assumes retraction is cheaper than
addition; for `:db/retractEntity` it is not, because finding the entity's
datoms is index work the datom count does not see.

Caveat: `d/with` measures transaction PREPARATION only, not commit or index
persistence. The big-string overpricing may well be justified by storage cost
this measurement cannot see -- which is the storage-rent question, not a
pricing bug.

## The datopia model: attribute + invariant installed together

The intended design is that installing an attribute installs the Datalog
invariant guarding it, so anyone may write anyone's attribute and the
invariant decides legality. Capability-by-CONSTRAINT rather than
capability-by-ownership, and strictly more expressive: `:urd/owner` is itself
just one invariant you could write.

Sound in principle. It rests entirely on the guard firing for every write,
and measured against `kontor.invariant`, it does not.

`(defmethod get-attribute :db/retractEntity [_] nil)` — a destructive form
names no attribute, so dispatch gets `nil`. Measured, with a deny-all
invariant on `:guarded/value`:

    write :guarded/value             BLOCKED   (correct)
    retract :guarded/value           BLOCKED   (correct)
    retractEntity a guarded entity   BLOCKED
    retractEntity an UNRELATED one   BLOCKED   <-- wrong
    write an unrelated attribute     allowed   (correct)

The `nil` binds as UNBOUND in the invariant lookup query, so it matches every
registered rule. The failure is therefore fail-CLOSED, which is the lucky
direction, but it is wrong twice over:

- **Correctness.** An unrelated invariant blocks unrelated deletions. Once
  any invariant exists that does not hold for the retractEntity shape, no
  entity can be retracted.
- **Cost.** Every `retractEntity` evaluates EVERY invariant in the database.
  That is O(N) amplification an attacker triggers with a three-token
  transaction — and in this model N grows with adoption, because invariants
  ARE the contracts.

### The fix is the one we already made twice

Dispatch invariants on PRODUCED datoms, not submitted forms:

    submitted:  retractEntity guarded -> nil    | unrelated -> nil
    produced:   -> #{:guarded/value}            | -> #{:unrelated/thing}

Exactly right in both cases, and it reuses the `d/with` that pricing and
authorization already run. **Three problems, one root cause**: submitted
forms do not name what a transaction touches. It broke attribute scoping, it
broke row ownership through the component cascade, and it breaks invariant
dispatch.

### Remaining soundness questions for the model

- **Who may change a guard?** If `:invariant/query` can be rewritten by
  whoever can write it, the guard is worthless. Needs invariants immutable
  after install, or a meta-invariant guarding the invariant attributes. Not
  designed.
- **Involuntary invariant execution.** A component cascade can make a
  transaction touch an attribute the sender never named, and so pay for a
  guard they did not choose to invoke.
- **Bounding before running.** An unbounded guard is an unbounded cost on
  every write to its attribute. `urd.gas.bound` is the tool; registration is
  where it must be enforced.

## Deposit-refund storage pricing (prototyped, not landed)

Bytes as a refundable DEPOSIT rather than a spent fee: charge per byte added,
refund per byte retracted. Fee = compute + deposit - refund, which prices NET
storage growth instead of gross writes.

Store 100KB then retract it:

    spend model     101,204 + 101,203 = 202,407
    deposit model   101,204 +  -98,803 =   2,401   (compute only)

**Under the current model, deleting your own data costs as much as creating
it.** That is not merely mispriced — it is a standing disincentive to clean
up, which is one reason state grows monotonically.

Two findings that keep these separate:

- The deposit model does NOT fix griefing. `retract-wide` moved only
  21,594 -> 20,606, because that entity's values are small. Equalising the
  COMPUTE term is what closed the griefing gap; the deposit fixes storage.
  Two problems, two mechanisms; neither substitutes for the other.
- **A refund can make a transaction's fee negative** (-98,803 above). Paying
  the sender is a minting attack unless the refund is bounded by what that
  owner actually deposited. So deposits must be tracked as per-owner STATE;
  they cannot be derived from the transaction alone. This is the open design
  question before the model can land.

Also unresolved: deposits must be refunded at the price they were taken at,
or a schedule change becomes an arbitrage.

## Schema installation for user namespaces

Under `:schema-flexibility :write` a key cannot write `:<its-hex>/anything`
without that attribute being declared first, so "your namespace is yours" is
not free. Permitting a key to install schema for its OWN namespace is the
obvious rule and is not built. Found while writing `ownership-test`.

## EACL (../eacl) as the general form

ReBAC/SpiceDB-style, EPL-2.0, and it already ships an `eacl-datahike`
module — so row ownership is just one relation in a model that also
expresses roles, groups, delegation and hierarchy.

Assessed as promising, with three things to settle before committing:

- **Determinism looks addressable.** The permission-path cache is keyed
  `[(cache-stamp backend) resource-type permission-name]` and `cache-stamp`
  is caller-injectable, so urd can derive it from the database. That is
  exactly the data component datahike's plan cache lacks (datahike#963).
- **Metering is the hard one.** Traversal is 5-30ms at ~800k resources and
  its cost depends on permission-graph shape. `urd.gas.bound` gets a sound
  upper bound from exact per-pattern cardinalities; an unbounded graph walk
  has no equivalent, and an underpriced walk every validator agrees on is
  the dangerous case.
- **Version pinning.** eacl targets datahike 0.8.1759 and uses
  `:attribute-refs?` composite tuples (replikativ/datahike#921); urd's
  ledger alias points at a local datahike checkout.

## Not yet built

- Per-account nonce tracking. `tx-digest` covers a nonce; `admit` is stateless
  by design, so replay rejection has no home yet.
- Fee accounts, balances, debiting. Nothing is actually charged.
- Mempool, per-block gas limit.
- `price` charges nothing for invariants — the dominant term for a
  contract-heavy workload.
- Invariant *deployment* is unpriced, and is a permanent externality: ~10ms on
  every future transaction touching the attribute.
- Anchoring check at invariant registration (decided: refuse, not price).
- Bounds: max tx-data size, max attributes per tx, max patterns per invariant
  query, max invariants per attribute.
- Key rotation. A namespace IS a public key, so rotating a key strands every
  datom written under the old one. No migration path designed.
- Storage rent. A one-time fee buys permanent storage — the classic
  blockchain mispricing.


# Economic model — research conclusions

Sources read at file:line: Cosmos SDK (`../cosmos-sdk`, main @2e0da7e), Sui
(`../sui` @d630b44), nearcore (`../nearcore` @3de61ef). Full agent reports are
not reproduced here; only conclusions that changed a decision.

## Corrections to earlier positions in this document

**1. The consensus fast path — my recommendation was wrong.**

I proposed a Sui-style consensus bypass for single-writer transactions. Sui
has REMOVED it. `disable_preconsensus_locking` is set unconditionally on all
chains at protocol v105; the pre-consensus lock manager is a documented no-op;
`acquire_transaction_locks` has zero call sites.

The safety argument (quorum intersection) was sound. The LIVENESS cost was
not: an owner signing two conflicting transactions could split validator
reservations such that neither reaches quorum, bricking that object **until
the next epoch**. The RPC layer computes this condition explicitly and renders
it as "equivocated until the next epoch". It is triggered as easily by a
buggy client -- two wallets, a retry with a different gas coin -- as by an
attacker.

Post-consensus locking replaced it: one code path, one total order,
deterministic drops, and the loser gets a terminal error instead of the honest
owner getting a dead object. Sui now also DEFERS the winner of a double-spend
race by a round, penalising the equivocator rather than the victim.

What the owned/shared split still buys, without a second protocol: immunity
from congestion control (an owned-only transaction can never be deferred or
cancelled), no serial version chain so disjoint writes schedule in parallel,
and free replay protection.

**2. Exact rationals for the cumulative reward ratio -- also wrong, measured.**

The Cosmos SDK carries a 3-ulp margin-of-error hack whose comment says the
problem would vanish "if we had arbitrary-precision rationals". Clojure has
them, so this looked like free correctness.

Measured denominator growth of an accumulated rational ratio: 294 bits at 10
periods, 2,748 at 100, 10,363 at 400 -- linear, ~26 bits per period, so
multi-megabyte after a million blocks, hashed into the app-hash every block.
Fixed-point is load-bearing, not a Go limitation.

Rationals are kept for BOUNDED, non-accumulated quantities: commission rates,
slash fractions, tax rates. See `urd.ledger.rational`.

## What was adopted, and why

- **Fees accrue, never transfer per transaction.** Cosmos keeps no per-tx
  attribution at all -- fees land in one module account and BeginBlock splits
  the balance by the PREVIOUS commit's power. Sui has no fee-recipient concept
  anywhere; rewards exist only at epoch end. Recording the fee on the
  transaction entity is a superset of Cosmos and preserves the two properties
  that matter: settle in bulk at a block boundary, and split by the power of a
  specific commit rather than by who included or proposed.
- **Shares.** A delegation stores shares, never tokens, so a slash is one
  write instead of a loop. Verified: a 50% slash moved validator tokens
  2M -> 1M and every delegation's worth halved without being touched.
- **Retroactive slashability.** An unbonding entry created at or after the
  infraction height is slashable; a matured one is not. Hence
  `max-evidence-age <= unbonding-time`, which Cosmos matches by convention and
  validates nowhere -- `validate-params` refuses it here.
- **Entry caps.** `max-entries` is what bounds the slashing loop; unbounded
  entries make slashing an unbounded iteration.
- **Effective vs nominal slash fraction.** The fraction handed to the reward
  maths is recomputed from what was actually burned, since amount derives from
  historical power while the burn is capped by current tokens.
- **Dust is routed, not discarded**, so solvency is an equality.
- **Storage as an invariant, not an escrow** (NEAR): `balance >= usage x rate`,
  no deposit ledger, no refund receipt. Freeing bytes lowers the requirement.
  This dissolves the negative-fee/minting problem entirely.
- **Storage priced at a protocol constant, not the fee market** (Sui): storage
  is market-independent while computation is not.

## Not adopted, deliberately

- **Voter/governance rewards** (datopia 2018, 1/3 of fees). The transcript
  itself flags the failure mode ("earnlisk", mob rule); DPoS chains lived it.
- **Proposer premium.** Cosmos deprecated base/bonus proposer rewards to zero.
- **Per-transaction validator crediting.** Serialises everything.
- **Slash-reason differentiation.** Cosmos discards the reason; the TOMBSTONE,
  not the fraction, is what makes equivocation permanent. Upstream notes that
  premeditation handling is "still ongoing discussion", and `TotalVotingPower`
  is discarded so there is no basis for scaling by attack size. No proven
  design exists to copy.

## Commit certificates are real

`test-attestations` -- a hash of the voter and the payload, labelled NOT
CRYPTOGRAPHY in all three algorithms -- now has a real counterpart:
`urd.consensus.attest/attestations`, Ed25519 over canonical CBOR, a drop-in for
the `{:sign-vote :verify-vote}` seam `round-robin/init` has always refused to
start without.

Two things came out of building it.

**Round-robin's votes were not height-bound.** It signed a bare `proposal-id`,
which is safe only while an id never repeats -- and `urd.types` says a
`snapshot-id` is a "UUID or content-hash". Under the content-hash reading,
proposing the same value at two heights yields the same id, so one saved
attestation is a valid vote at every later height that value recurs at.
Tendermint's `vote-payload` has made this argument since it was ported;
round-robin now signs `[height proposal-id]` through `rr/vote-payload`.
Bullshark needed no change: `header-id` already digests author and round.

**A certificate carries no `:height` field.** The obvious shape is
`{:chain :height :payload :votes}` and it is wrong -- only `:payload` is
signed, so a `:height` beside it is a number an attacker rewrites freely, and a
verifier returning `:valid? true` next to it is worse than one that never
mentions the height. The height lives inside the payload, where the validators
signed it.

The seam is synchronous and ClojureScript has no synchronous Ed25519, so
`attestations` is JVM-only and says so by throwing. `verify-certificate` is
asynchronous, portable, and tested under both runners -- which is the half a
light client actually needs. On the JVM, `now!` uses `poll!` rather than `<!!`:
geheimnis resolves eagerly there, but a blocking take inside a go block would
starve core.async's dispatch pool, so a nil poll throws instead of deadlocking a
consensus round.

`doc/interop/verify_certificate.py` is a light client in one screen: it
verifies `doc/interop/certificate.json` -- a real certificate urd produced --
and rejects it replayed one height later, claimed for another chain, and with a
tampered payload. `urd.consensus.attest-interop-test` checks the same file from
the Clojure side, so the fixture is pinned from both directions.

Open here: a synchronous Ed25519 verify for ClojureScript, which `@noble/ed25519`
can do when handed a synchronous SHA-512. That is an upstream change to
geheimnis and would make the vote seam portable.

`urd.log`'s vote and certificate machinery is GONE -- `add-vote!`,
`has-quorum?`, `build-certificate`, `get-certified-proposals`. It counted named
signers without verifying a signature, so a peer that could write an entry could
name any validator it liked and manufacture a quorum out of empty strings. It
was never reachable, but an unverified quorum check in a namespace advertising
2f+1 certificates is a trap for whoever wires it up next. What remains is a
durable proposal log: propose, look up, advance state, finalize, and the
indices over those. `create-consensus-log` still takes a validator set, now
unread; the signature is kept because `validator.clj` passes one.

## Stake state is datoms, and its laws are checked every block

The stake model was ONE EDN blob under `:urd.stake/state`, rewritten whole on
every block, and opaque to Datalog. It is now an entity per validator, per
delegation and per unbonding pair, with the fields an invariant reads as real
attributes. Measured, at 20 validators and 2,000 delegations:

| | blob | projection |
|---|---|---|
| a block changing nothing | 231 KB rewritten | **2 datoms** |
| a block changing one delegation | 231 KB rewritten | **12 datoms** |

datahike writes no datom for an unchanged value, so persistence became
proportional to CHANGE. What stays in a blob is bounded by construction: a
validator's reward internals and signing window, a delegation's period
snapshot, an unbonding pair's entries. Ids travel as `pr-str`/`read-string`
rather than `str`/`keyword`, because production ids are namespace STRINGS and
most tests use KEYWORDS -- `(str :v1)` loses the difference, which would work
everywhere it was tested and merge two validators in production.

`urd.mvp.conservation` is option B, in the form that turned out to fit.

The strong form does not work and it is worth writing down why. urd's
invariants VALIDATE and never COMPUTE -- `invariant/violations` calls `holds?`,
a predicate, and no invariant can produce a datom. For staking to be a contract
in that model the delegator would have to submit the post-state and have it
checked, which breaks on F1: it is a shared accumulator, so two delegators in
one block each compute against a pre-state the other has changed. That would
serialise delegation to one per validator per block and push retry logic onto
every client. Solana's Stake Program COMPUTES; it does not validate a user's
proposed arithmetic, so the BPF-program analogy does not carry.

The form that fits is Cosmos's: module invariants as ASSERTIONS. Cosmos
registers four for staking -- `delegator-shares`, `nonnegative-power`,
`positive-delegation`, `module-accounts` -- in a crisis module that HALTS THE
CHAIN when one is proven false. urd now has five, run at the end of every block
over the projection, throwing rather than refusing: these run after the block,
so a violation is damage already done and refusing the current transaction
undoes nothing.

Each corresponds to a bug this repo actually shipped: unvalidated undelegate
shares minting tokens (`delegator-shares`), a fully-slashed validator keeping
shares against zero tokens (`no-zombie-shares`), a negative remainder matching
neither branch (`nonnegative-power`), and this session's staking double-spend
(`nonnegative-balances`). A test catches one case once; a check catches the
class every block.

One port was deliberately NOT made: Cosmos's `PositiveDelegationInvariant`
forbids zero shares. Here a zero-share row is a legitimate tombstone left by a
complete undelegation, so porting it would halt the chain on the first one.

## Staking is an ordinary transaction

A sender writes an INTENT and the protocol reads it:

    [{:db/id "intent"
      :urd.stake.intent/op :delegate
      :urd.stake.intent/validator "<validator namespace>"
      :urd.stake.intent/amount 3000000}]

That is ordinary tx-data through the ordinary boundary -- same signature,
nonce, pricing, ownership and storage rules. urd already had two envelope
kinds, `:tx-data` and `:registration`, each with its own digest and its own
admission function; a third would have made that a pattern, and the pattern is
bad -- every kind is another shape a client must implement. Solana is the
precedent: its Stake Program was a builtin inside the validator and has since
been converted to an ordinary BPF program, so the runtime READS staking state
rather than owning it.

`authz/intent-namespace` is the new attribute class. Everything else divides
into hex namespaces (owned by a key) and protocol state (refused to senders),
which left no way to ASK the protocol for anything. An intent is INERT: writing
one moves nothing, and `staking/apply-intents` re-validates every one at the
end of the block against state the sender does not control before any value
moves. The ACTOR is never read from the datoms -- `block/apply-block` pairs
each intent with the sender the boundary authenticated.

Delegator identity is the ACCOUNT NAMESPACE. You need an account to hold the
tokens you are delegating, so keying by it is free and gives every delegation
an owner the protocol can already authenticate.

Intents must carry an explicit `:db/id`. `ownership/stamp` only stamps entities
it can see, and a map without a `:db/id` is invisible to it, so the row arrives
unowned and is refused. Requiring the tempid keeps intents ordinary owned rows
rather than carving them an exemption -- storage accounting and row ownership
then work on them unchanged. Auto-assigning one was considered and rejected: a
map with no `:db/id` may still UPSERT onto an existing entity through a
`:db/unique` attribute, and stamping that would claim ownership of a row the
sender does not own.

## Epochs

`block/default-epoch-length` holds stake-driven set changes to a boundary;
jailing is not held. Both directions are real and ADR-039 argues both.

FOR holding: round-robin's proposer is `(mod height (count validators))` over
sorted ids, so every set change reindexes the rotation -- and once staking is
reachable from a transaction, that index is something an attacker can churn on
demand. ADR-039 wants epochs for threshold cryptography (a DKG cannot outlive
its validator set) and light-client proof size; Solana bounds the same thing
with a ~9%-per-epoch rate limit.

AGAINST: ADR-039 names the cost, and jailing is where it bites -- a jailed
validator held in the set keeps taking proposer turns it will not answer. So
economic churn waits for the boundary and provable absence does not. The
griefing vector ADR-039 mentions, a validator timing an infraction to remove
itself from proposer duty, is the price.

`:epoch-length 1` is exactly the old behaviour, which is ADR-039's own framing:
immediate execution is the special case where an epoch is one block.

## Validator set changes reach consensus

`urd.mvp.consensus` is the seam. `apply-block` computed `:updates` and returned
them to a caller that dropped them; `round-robin/activate-updates` and
`tendermint/activate-updates` read `:validator-updates` off a finalized
proposal and reindex the set. Nothing carried the first to the second, so a
validator could be jailed by the ledger and go on proposing forever.

Trigger and activation stay separate, which is Cosmos's design and the reason
the namespace is more than one function:

    block N applied  ->  updates produced   (TRIGGER)
    value proposed   ->  updates ride along
    value decided    ->  updates activated  (ACTIVATION)

`:pending` is carried per node, never sent. Every node applies every decided
block and computes the updates itself; the proposed value is evidence of what
the proposer's ledger computed, which every other node then checks by computing
the same thing. Taking a proposer's word for the set would make it something a
proposer asserts rather than something the chain computes, and
`round-robin/activate-updates` explains why nodes disagreeing about the set at
a height breaks its safety argument outright.

`urd.mvp.set-change-test` drives it end to end through the simulator with real
datahike: `:v3` stops voting, every node's ledger jails it, the update rides on
a proposal, all three consensus sets converge to `{:v1 :v2}`, and the cluster
keeps deciding at the reduced set. Two seconds, and it FAILS on exactly the
right assertion when the wire is cut (verified with `with-redefs`: the ledger
assertions still pass and the consensus set still contains `:v3`, which is
precisely the bug that existed).

The trigger is liveness because it is the only one a running chain has -- see
the staking-transaction item above.

## A WebSocket client needs no Clojure

Verified against a live peer, not inferred. `doc/interop/ws_client.py`
subscribes to a topic on a running urd node and publishes onto it, and the
node's handler receives `{:kind :vote, :voter "python", :proposal-id "p-42",
:att #object["[B" ...]}` -- keywords and byte arrays intact.

The whole client surface:

| layer | what it is |
|---|---|
| transport | a plain WebSocket |
| framing | 4-byte big-endian codec id, then the payload (`kabel.binary`) |
| codec | `14` = CBOR, RFC 8949 (`kabel.binary.table`) |
| keywords | CBOR tag 39 around the printed form, colon included |
| protocol | the message maps in `kabel.pubsub.protocol` |

One caveat that the demo makes explicit rather than hides: it publishes an
UNSIGNED message and the peer takes it, because the transport is open. Auth is
a layer above in `urd.consensus.runtime` (`seal` outbound, `unseal` inbound),
which this script bypasses by talking to the network directly. A validator
running `Ed25519Auth` drops an unsigned envelope silently.

## Still open

- **Participation semantics.** Cosmos counts a NIL vote as signed (only
  `BlockIDFlagAbsent` is a miss), and `AllocateTokens` ignores the flag
  entirely -- absent validators collect full rewards, with a live upstream
  TODO. Liveness should measure participation, not agreement, or honest
  validators are punished during a fork. urd must decide this explicitly.
- **Storage deposit griefing.** Full refundability lets a sponsor be drained:
  fund an account, delete, pocket the refund. NEAR's counter is a
  non-refundable creation charge now 7x the refundable stake.
- Issuance/inflation, jailing and tombstoning, the validator active-set
  computation (`ApplyAndReturnValidatorSetUpdates` equivalent), and wiring
  power into the existing consensus validator-set machinery.

# The running system

`urd.mvp.block/apply-block` is the per-block application:

    mint -> allocate -> liveness -> transactions -> set changes -> persist

Order taken from Cosmos (`mint -> distribution -> slashing -> evidence ->
staking-EndBlock`). Distribution must precede slashing so rewards are never
allocated against stake that no longer exists; liveness precedes transactions
so a validator jailed this block is not then paid for it.

Fees are allocated ONE BLOCK LATE, against the commit just seen -- a commit for
block N is only known at N+1.

Stake state persists into the same database the app-hash covers, twice:
`:urd.stake/state` (EDN, authoritative, replayable) and `:urd.stake/power`
(one datom per validator, redundant but QUERYABLE, so an invariant can gate on
validator membership). Both namespaces are refused to senders by
`ownership/protocol-attribute?`.

## Verified across process boundaries

`urd.mvp.network-test`: three validators, three JVMs at 256MB, five blocks
from a shared genesis, one validator absent every third block. Identical
database digests and identical stake digests.

The process boundary is not ceremony. In one JVM anything held outside the
database -- memoised values, `defonce`, datahike's namespace-level plan and
query-result caches -- is SHARED between replicas and cannot make them differ.
`urd.gas.replica` documents two false negatives from exactly that.

On its first run this test found a real constraint: `hasch/edn-hash` has no
coercion for `clojure.lang.Ratio`, and the stake state holds several
(commission, slash fractions, community tax). Persistence is unaffected --
`1/10` round-trips exactly -- and so is the app-hash, which sees the stored
string. But a Ratio must never reach a digest directly. Documented in
`urd.ledger.rational`.

Worth noting against the wire work below: canonical CBOR does not share this
gap. `boring` encodes a Ratio as CBOR tag 30 (`1/3` is `30([1, 3])`), so the
constraint is specific to `hasch` and to urd's content-addressing, not to
anything a signature covers.

## The wire is a published standard

A signature covers `(boring/encode payload {:profile :canonical})` -- RFC 8949
canonical CBOR -- and not `hasch/edn-hash`. `urd.wire` argues the case; the
short version is that `edn-hash` is reachable only from Clojure, so every
non-Clojure client had to reimplement replikativ's value model correctly before
it could sign anything.

Demonstrated rather than asserted. `doc/interop/client.py` is a complete client
in Python (`cbor2` + `cryptography`, no urd code), and its output is pinned in
two places:

- `urd.wire-test` is `.cljc` and runs under BOTH runners, so the JVM encoder,
  the ClojureScript encoder and Python's `cbor2` are checked to agree
  byte-for-byte on the same payload.
- `urd.ledger.interop-test` verifies Python's Ed25519 signature through
  `geheimnis`, and checks it against a changed chain and a changed nonce so the
  fixture cannot pass vacuously.

Keywords ride as CBOR tag 39 (`:chain` is `39(":chain")`), which is what kabel's
own wire already does. The one trap for client authors is that `canonical` is
ambiguous: RFC 8949 sorts map keys bytewise on the encoded key, RFC 7049 sorted
length-first, and older `cbor2` releases did the latter.

kabel's peers now carry `kabel.middleware.cbor/cbor` rather than the `identity`
placeholder. With no serialization middleware kabel falls back to
`(.getBytes (pr-str m))` under codec id `:pr-str` (`binary.clj:15-18`), so every
urd frame was EDN text that only a Clojure reader could parse.

## Commit certificates are real

`test-attestations` -- a hash of the voter and the payload, labelled NOT
CRYPTOGRAPHY in all three algorithms -- now has a real counterpart:
`urd.consensus.attest/attestations`, Ed25519 over canonical CBOR, a drop-in for
the `{:sign-vote :verify-vote}` seam `round-robin/init` has always refused to
start without.

Two things came out of building it.

**Round-robin's votes were not height-bound.** It signed a bare `proposal-id`,
which is safe only while an id never repeats -- and `urd.types` says a
`snapshot-id` is a "UUID or content-hash". Under the content-hash reading,
proposing the same value at two heights yields the same id, so one saved
attestation is a valid vote at every later height that value recurs at.
Tendermint's `vote-payload` has made this argument since it was ported;
round-robin now signs `[height proposal-id]` through `rr/vote-payload`.
Bullshark needed no change: `header-id` already digests author and round.

**A certificate carries no `:height` field.** The obvious shape is
`{:chain :height :payload :votes}` and it is wrong -- only `:payload` is
signed, so a `:height` beside it is a number an attacker rewrites freely, and a
verifier returning `:valid? true` next to it is worse than one that never
mentions the height. The height lives inside the payload, where the validators
signed it.

The seam is synchronous and ClojureScript has no synchronous Ed25519, so
`attestations` is JVM-only and says so by throwing. `verify-certificate` is
asynchronous, portable, and tested under both runners -- which is the half a
light client actually needs. On the JVM, `now!` uses `poll!` rather than `<!!`:
geheimnis resolves eagerly there, but a blocking take inside a go block would
starve core.async's dispatch pool, so a nil poll throws instead of deadlocking a
consensus round.

`doc/interop/verify_certificate.py` is a light client in one screen: it
verifies `doc/interop/certificate.json` -- a real certificate urd produced --
and rejects it replayed one height later, claimed for another chain, and with a
tampered payload. `urd.consensus.attest-interop-test` checks the same file from
the Clojure side, so the fixture is pinned from both directions.

Open here: a synchronous Ed25519 verify for ClojureScript, which `@noble/ed25519`
can do when handed a synchronous SHA-512. That is an upstream change to
geheimnis and would make the vote seam portable.

`urd.log`'s vote and certificate machinery is GONE -- `add-vote!`,
`has-quorum?`, `build-certificate`, `get-certified-proposals`. It counted named
signers without verifying a signature, so a peer that could write an entry could
name any validator it liked and manufacture a quorum out of empty strings. It
was never reachable, but an unverified quorum check in a namespace advertising
2f+1 certificates is a trap for whoever wires it up next. What remains is a
durable proposal log: propose, look up, advance state, finalize, and the
indices over those. `create-consensus-log` still takes a validator set, now
unread; the signature is kept because `validator.clj` passes one.

## Stake state is datoms, and its laws are checked every block

The stake model was ONE EDN blob under `:urd.stake/state`, rewritten whole on
every block, and opaque to Datalog. It is now an entity per validator, per
delegation and per unbonding pair, with the fields an invariant reads as real
attributes. Measured, at 20 validators and 2,000 delegations:

| | blob | projection |
|---|---|---|
| a block changing nothing | 231 KB rewritten | **2 datoms** |
| a block changing one delegation | 231 KB rewritten | **12 datoms** |

datahike writes no datom for an unchanged value, so persistence became
proportional to CHANGE. What stays in a blob is bounded by construction: a
validator's reward internals and signing window, a delegation's period
snapshot, an unbonding pair's entries. Ids travel as `pr-str`/`read-string`
rather than `str`/`keyword`, because production ids are namespace STRINGS and
most tests use KEYWORDS -- `(str :v1)` loses the difference, which would work
everywhere it was tested and merge two validators in production.

`urd.mvp.conservation` is option B, in the form that turned out to fit.

The strong form does not work and it is worth writing down why. urd's
invariants VALIDATE and never COMPUTE -- `invariant/violations` calls `holds?`,
a predicate, and no invariant can produce a datom. For staking to be a contract
in that model the delegator would have to submit the post-state and have it
checked, which breaks on F1: it is a shared accumulator, so two delegators in
one block each compute against a pre-state the other has changed. That would
serialise delegation to one per validator per block and push retry logic onto
every client. Solana's Stake Program COMPUTES; it does not validate a user's
proposed arithmetic, so the BPF-program analogy does not carry.

The form that fits is Cosmos's: module invariants as ASSERTIONS. Cosmos
registers four for staking -- `delegator-shares`, `nonnegative-power`,
`positive-delegation`, `module-accounts` -- in a crisis module that HALTS THE
CHAIN when one is proven false. urd now has five, run at the end of every block
over the projection, throwing rather than refusing: these run after the block,
so a violation is damage already done and refusing the current transaction
undoes nothing.

Each corresponds to a bug this repo actually shipped: unvalidated undelegate
shares minting tokens (`delegator-shares`), a fully-slashed validator keeping
shares against zero tokens (`no-zombie-shares`), a negative remainder matching
neither branch (`nonnegative-power`), and this session's staking double-spend
(`nonnegative-balances`). A test catches one case once; a check catches the
class every block.

One port was deliberately NOT made: Cosmos's `PositiveDelegationInvariant`
forbids zero shares. Here a zero-share row is a legitimate tombstone left by a
complete undelegation, so porting it would halt the chain on the first one.

## Staking is an ordinary transaction

A sender writes an INTENT and the protocol reads it:

    [{:db/id "intent"
      :urd.stake.intent/op :delegate
      :urd.stake.intent/validator "<validator namespace>"
      :urd.stake.intent/amount 3000000}]

That is ordinary tx-data through the ordinary boundary -- same signature,
nonce, pricing, ownership and storage rules. urd already had two envelope
kinds, `:tx-data` and `:registration`, each with its own digest and its own
admission function; a third would have made that a pattern, and the pattern is
bad -- every kind is another shape a client must implement. Solana is the
precedent: its Stake Program was a builtin inside the validator and has since
been converted to an ordinary BPF program, so the runtime READS staking state
rather than owning it.

`authz/intent-namespace` is the new attribute class. Everything else divides
into hex namespaces (owned by a key) and protocol state (refused to senders),
which left no way to ASK the protocol for anything. An intent is INERT: writing
one moves nothing, and `staking/apply-intents` re-validates every one at the
end of the block against state the sender does not control before any value
moves. The ACTOR is never read from the datoms -- `block/apply-block` pairs
each intent with the sender the boundary authenticated.

Delegator identity is the ACCOUNT NAMESPACE. You need an account to hold the
tokens you are delegating, so keying by it is free and gives every delegation
an owner the protocol can already authenticate.

Intents must carry an explicit `:db/id`. `ownership/stamp` only stamps entities
it can see, and a map without a `:db/id` is invisible to it, so the row arrives
unowned and is refused. Requiring the tempid keeps intents ordinary owned rows
rather than carving them an exemption -- storage accounting and row ownership
then work on them unchanged. Auto-assigning one was considered and rejected: a
map with no `:db/id` may still UPSERT onto an existing entity through a
`:db/unique` attribute, and stamping that would claim ownership of a row the
sender does not own.

## Epochs

`block/default-epoch-length` holds stake-driven set changes to a boundary;
jailing is not held. Both directions are real and ADR-039 argues both.

FOR holding: round-robin's proposer is `(mod height (count validators))` over
sorted ids, so every set change reindexes the rotation -- and once staking is
reachable from a transaction, that index is something an attacker can churn on
demand. ADR-039 wants epochs for threshold cryptography (a DKG cannot outlive
its validator set) and light-client proof size; Solana bounds the same thing
with a ~9%-per-epoch rate limit.

AGAINST: ADR-039 names the cost, and jailing is where it bites -- a jailed
validator held in the set keeps taking proposer turns it will not answer. So
economic churn waits for the boundary and provable absence does not. The
griefing vector ADR-039 mentions, a validator timing an infraction to remove
itself from proposer duty, is the price.

`:epoch-length 1` is exactly the old behaviour, which is ADR-039's own framing:
immediate execution is the special case where an epoch is one block.

## Validator set changes reach consensus

`urd.mvp.consensus` is the seam. `apply-block` computed `:updates` and returned
them to a caller that dropped them; `round-robin/activate-updates` and
`tendermint/activate-updates` read `:validator-updates` off a finalized
proposal and reindex the set. Nothing carried the first to the second, so a
validator could be jailed by the ledger and go on proposing forever.

Trigger and activation stay separate, which is Cosmos's design and the reason
the namespace is more than one function:

    block N applied  ->  updates produced   (TRIGGER)
    value proposed   ->  updates ride along
    value decided    ->  updates activated  (ACTIVATION)

`:pending` is carried per node, never sent. Every node applies every decided
block and computes the updates itself; the proposed value is evidence of what
the proposer's ledger computed, which every other node then checks by computing
the same thing. Taking a proposer's word for the set would make it something a
proposer asserts rather than something the chain computes, and
`round-robin/activate-updates` explains why nodes disagreeing about the set at
a height breaks its safety argument outright.

`urd.mvp.set-change-test` drives it end to end through the simulator with real
datahike: `:v3` stops voting, every node's ledger jails it, the update rides on
a proposal, all three consensus sets converge to `{:v1 :v2}`, and the cluster
keeps deciding at the reduced set. Two seconds, and it FAILS on exactly the
right assertion when the wire is cut (verified with `with-redefs`: the ledger
assertions still pass and the consensus set still contains `:v3`, which is
precisely the bug that existed).

The trigger is liveness because it is the only one a running chain has -- see
the staking-transaction item above.

## A WebSocket client needs no Clojure

Verified against a live peer, not inferred. `doc/interop/ws_client.py`
subscribes to a topic on a running urd node and publishes onto it, and the
node's handler receives `{:kind :vote, :voter "python", :proposal-id "p-42",
:att #object["[B" ...]}` -- keywords and byte arrays intact.

The whole client surface:

| layer | what it is |
|---|---|
| transport | a plain WebSocket |
| framing | 4-byte big-endian codec id, then the payload (`kabel.binary`) |
| codec | `14` = CBOR, RFC 8949 (`kabel.binary.table`) |
| keywords | CBOR tag 39 around the printed form, colon included |
| protocol | the message maps in `kabel.pubsub.protocol` |

One caveat that the demo makes explicit rather than hides: it publishes an
UNSIGNED message and the peer takes it, because the transport is open. Auth is
a layer above in `urd.consensus.runtime` (`seal` outbound, `unseal` inbound),
which this script bypasses by talking to the network directly. A validator
running `Ed25519Auth` drops an unsigned envelope silently.

## Still open

- Wire `apply-block` into `urd.ledger.datahike`'s `on-finalize` seam. (The
  `:validator-updates` half of this is DONE -- see below.)
- Retract fully-unbonded delegations. `save-stake-tx-data` writes no
  retractions, so a delegation unbonded to zero leaves its row behind; the
  model round-trips because `load-stake` drops zero-share rows, but the datoms
  accumulate. Cosmos deletes the record. Doing the same needs a diff against
  the previous state and wants its own test.
- A churn RATE LIMIT to go with epochs, Solana-style (~9% of active stake per
  epoch). Epochs bound WHEN the set changes; they do not bound HOW MUCH.
- `:redelegate`. Deliberately absent: Cosmos pays for it with transitive
  redelegation rules that stop hopping, and undelegate-then-delegate is the
  same thing at the cost of an unbonding period.
- Genesis as data: validator set, initial balances, parameters.
- Mempool and per-block gas limit.
- Invariant execution is still unpriced -- the dominant term for a
  contract-heavy workload.
- Invariant REGISTRATION is unpriced and is the real externality: a guard on a
  hot attribute taxes every future transaction touching it.
- `urd.mvp.invariant` reaches a private var in kontor (`invariant-holds?`).
  The dispatch fix belongs upstream; it is a bug there too, since a retention
  sweep or legal-hold release that retracts an entity hits the same wall.
