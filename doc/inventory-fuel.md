# Metered inventory transfers

Run `bin/check-stock-fuel` with the Datahike experiment in a sibling checkout
named `datahike-stock-fuel` (commit `40d2c9a3`, based on Datahike 0.8.1784).
The runner overlays the matching Datahike source on the released JVM classes.
The experiment lives on the development classpath. Normal Skuld consumers
continue to resolve the release in deps.edn.

## What is signed

Every envelope signs the chain, identity namespace, nonce and entire command.
A publisher installs immutable code under its own `stock-transfer` name.
A separate resource owner imports the publication by name and digest and
appoints an operator. A transfer names the resource and its signed fuel limit.
The ledger loads the installed code, checks its digest and admits movements
only from the appointed operator. Stock and registry attributes are in the
ledger's protected invariant namespace.

## What is metered

The contract executes this Datahike query over its candidate stock movements:

```clojure
[:find ?commodity (sum ?quantity)
 :with ?leg
 :in $delta
 :where [$delta ?leg ?commodity ?location ?quantity]]
```

Each input row has a distinct leg index. Including it in `:with` keeps two
identical postings distinct when Datalog deduplicates projected tuples. Every
commodity sum must equal zero. The application also enforces nonnegative
balances at the source, in transit and at the destination. In this bounded
experiment the contract accepts two commodities, three locations and up to
32 postings per transfer.

The JVM reference executor spends one unit before examining a delta row,
one before projecting a tuple, and one per value consumed by the aggregate.
The measured work for this shape is three units per leg on a complete run.
A five-unit budget on two legs stops before consuming the second aggregate
input. Each authenticated execution charges 1,000 plus fuel actually used.
The account must cover 1,000 plus the signed limit before execution begins.
A failed guard or exhausted budget spends the nonce and pays for work.
Successful stock writes and the movement journal are atomic with settlement.

The fee schedule covers this query shape. Registry reads, signature checks,
balance lookups and ledger writes use the base fee. The engine reads an
in-memory delta relation, bypasses the result cache and disables adaptive
planning for metered execution. Persistent index scans, joins, recursion,
planning work and allocation budgets need their own accounting before
admitting more query shapes. This experiment targets the release Skuld
uses; porting the counter to the newer Datahike planner is separate work.

## What the runner verifies

Four equal-weight Tendermint validators in one JVM execute decisions over
independent databases. The publisher's request to install on somebody else's
resource fails. The actual owner installs the digest. The operator dispatches
ten bolts into transit, attempts an invalid cross-commodity transfer, runs
out of fuel receiving the bolts, and retries successfully with six units.
Only the two successful moves create journal entries.

The client replays after priming query parsing and lookup paths; a fresh
third JVM repeats the replay without priming. Each checks Ed25519 quorum
certificates from genesis against the local committee, re-executes the exact
signed commands, and compares all receipts, account reads, stock and journals.
Every comparison uses the same activated digest and per-stage fuel counts.
The committee and genesis are trusted via a private local directory.
