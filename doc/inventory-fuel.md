# Metered inventory transfers

Run `bin/check-stock-fuel` with the Datahike experiment in a sibling checkout
named `datahike-fuel-1958` (commit `422b3aa4`, based on Datahike 0.8.1958).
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
planning for metered execution. General index scans, arbitrary joins, recursion and allocation have no
consensus fee schedule in this experiment.

## Beta execution limits

The inventory application accepts a current snapshot of at most **65,536
datoms**. This counts all current EAVT entries, including schema and transaction
metadata. Each command checks its own pre-state. A command at the ceiling may
settle and take the ledger above it. Subsequent inventory commands receive
`:inventory-capacity` with zero fee, zero nonce consumption and no writes.
Other block operations keep their own admission rules. Operators should plan
for the experiment to stop accepting inventory as its journal grows.

| Signed input | Limit |
| --- | --- |
| Stock transfer | 2–32 legs, two commodities, three locations, absolute quantity up to 1,000,000,000 per leg |
| Commodity check | 1–32 postings, up to 64 metered index probes |
| Signed budget | 0–256 units per command |
| Account lookup key | 1–64 UTF-8 bytes, well-formed Unicode |
| Owner, publisher and operator identity references | 64 lowercase hex characters |
| Program digest on install | 128 lowercase hex characters |
| Stored movement or posting journal | 8,192 UTF-8 bytes of printed EDN |
| Devnet submission | Up to eight envelopes and 32,768 UTF-8 bytes of EDN |

At maximum input, a transfer consumes 96 units. A commodity check with 32 typed
hits consumes 192 units (32 postings, 64 seeks, 64 matched datoms and 32
comparisons). Each also pays the 1,000-unit base fee. Registry reads, signature
verification and settlement remain covered by that base fee. The byte limits
apply to inventory data. Other writers and the physical storage format can
affect node size, so these rules alone give no chain-wide disk or memory bound.

## Checking a posting against its account

A second publication, `commodity-match`, binds an operator to the resource by
the same owner-authorized import mechanism. Its Datalog query returns the IDs
of violating legs. The signed postings supply the outer relation. For each
posting, the executor looks up the account key in AVET. A missing account
violates the guard. For a known account, it probes EAVT for the optional
commodity. An untyped account accepts any admitted commodity. A typed
account requires equality. Skuld implements the predicate and posting loop. Its focused test compares
the result with ordinary Datalog evaluation. Datahike supplies the metered
lookup operations for unique AVET keys and cardinality-one EAVT attributes.

Each posting, point lookup, matched datom and commodity comparison costs one
unit. The unit counts logical work independently of storage pages and cache
state. The signed order fixes the point where the budget runs out.

| Request | Postings | Lookups | Matched datoms | Comparisons | Fee |
| --- | ---: | ---: | ---: | ---: | ---: |
| Matching typed and untyped accounts | 2 | 4 | 3 | 1 | 1,010 |
| Wrong commodity | 1 | 2 | 2 | 1 | 1,006 |
| Five-unit budget | 1 | 2 | 2 | 0 | 1,005 |
| Unknown account | 1 | 1 | 0 | 0 | 1,002 |

Only the accepted request writes a posting journal entry.

## Storage work per point lookup

From this checkout run the following twice, first with 512 and then with 16
as the branching factor. Each size gets a fresh file store. Each probe starts
on a reopened connection and immediately repeats against the same database.

```sh
clojure -Sdeps '{:paths ["src" "dev" "../datahike-fuel-1958/src"]}' \
  -M -m skuld.point-cost 512 64 2048 32768
```

The table counts persistent-set storage cache misses that fetched an index
node during the probe. Each cell gives reads for a unique-key lookup (AVET)
and an entity/attribute lookup (EAVT). Hits and interior misses gave the same
read counts for each index. Each immediate repeat fetched zero nodes.

| Entities | Branching factor 512 (AVET / EAVT) | Branching factor 16 (AVET / EAVT) |
| ---: | ---: | ---: |
| 64 | 1 / 1 | 2 / 3 |
| 2,048 | 2 / 2 | 4 / 4 |
| 32,768 | 2 / 2 | 5 / 5 |

The receipt always charged one unit for a miss and two for a hit. A deeper
tree can therefore increase storage work at the same fee. The fixture uses
short fixed-width keys, current snapshots and unbuffered persistent sets.
Node fetches exclude connection startup and do not measure bytes, physical
disk reads, or elapsed time. Treat the counts as observations for these
fixtures. A physical-work guarantee needs explicit limits on state and
encoded node size as well as a per-command probe limit.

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

## Reopening an older ledger

Run `bin/check-release-upgrade` to seed a file store with Datahike 0.8.1784
and reopen it in a fresh JVM with the project's released dependency. The
drill checks the account, installed guard and stored value, then submits a
signed write that the persisted guard must refuse and charge. An older store
can report incomplete index counts on reopen, making planner range estimates
more expensive. The drill leaves those counts as found.
