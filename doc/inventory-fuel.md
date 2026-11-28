# Metered inventory transfers

Run `bin/check-stock-fuel` with the Datahike experiment in a sibling checkout
named `datahike-fuel-1958` at commit `ec81c7b0` (includes Datahike #1199).
The runner overlays the matching Datahike source on the released JVM classes.
The experiment lives on the development classpath. Normal Skuld consumers
continue to resolve the release in deps.edn.

Run the focused admission and capacity tests from the same checkout:

```sh
clojure -Sdeps '{:paths ["src" "dev" "test-stock" "../datahike-fuel-1958/src"]}' \
  -M:test -d test-stock -n skuld.inventory-test
```

## Which Datalog can a publisher deploy?

| Registration | Query and result | Evaluation context |
| --- | --- | --- |
| Signed value guard v1 | A scalar find on `?value` with one of `< <= = >= >` and one signed integer bound | Newly asserted values of the guarded attribute. The host stores the operator and bound. |
| Stock transfer v2 | The fixed grouped sum shown below, with one conserved total per commodity | Four columns per proposed leg. The host checks conservation and resulting balances. |
| Posting guard v2 | A publisher-supplied relation query under the signed contract-v1 or contract-v2 meter. Any result row refuses the posting. | Three columns per posting: leg index, account key and posted commodity. Reads must be declared and are limited to account key and account commodity. |
| Trusted genesis invariant | Kontor-compatible four-source transition query | Genesis configuration supplies the code. This evaluator has a separate trust and accounting model. |

The experimental posting guard is the extensible metered entry point.
Set `:meter :datahike/contract-v2` to export bindings from an `or-join`
or bind a fresh variable with checked `inc` or `dec`. The event receipt
counts function calls and branch result candidates, including duplicates.
Both the published digest and the signature cover the selected meter.
Publishers may use indexed joins, comparisons, local negation, disjunction
and grouped projection within the declared read set. The host supplies
the signed input relation and applies the result. Publishing a guard does
not grant read access to arbitrary ledger attributes. See the
[Datahike grammar and event schedule](https://github.com/replikativ/datahike/blob/ec81c7b0/doc/contract-datalog.md)
and [Skuld value-guard registration](invariants.md).

## What is signed

Every envelope signs the chain, identity namespace, nonce and entire command.
A publisher stores immutable code under its identity namespace and program digest.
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
 :in $ $delta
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
in-memory delta relation in signed order using its fixed operator plan. The posting profile below also supports bound index joins and inclusive integer ranges.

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
| Commodity check | 1–32 postings, cursor and traversal work limited by signed fuel |
| Signed budget | 0–512 units per command |
| Account lookup key | 1–64 UTF-8 bytes, well-formed Unicode |
| Owner, publisher and operator identity references | 64 lowercase hex characters |
| Program digest on install | 128 lowercase hex characters |
| Stored movement or posting journal | 8,192 UTF-8 bytes of printed EDN |
| Devnet submission | Up to eight envelopes and 32,768 UTF-8 bytes of EDN |

At maximum input, a transfer consumes 96 units. A commodity check with 32 typed
matching typed accounts under the supplied commodity guard consumes 448 units. Each also pays the 1,000-unit base fee. Registry reads, signature
verification and settlement remain covered by that base fee. The byte limits
apply to inventory data. Other writers and the physical storage format can
affect node size, so these rules alone give no chain-wide disk or memory bound.

## Publishing a posting invariant

A publisher signs the language version, meter version, readable attributes,
Datalog query and acceptance condition as one program. Owners install the
digest and authorize an operator. Each posting contributes one input row
`[leg-index account-key commodity]`. A nonempty result refuses the write.
An execution limit or type error also refuses the write. Successful and
refused executions settle the actual fuel and consume the authenticated nonce.

For example, a publisher can forbid nuts without reading any ledger attribute:

```clojure
{:language :skuld/posting-guard-v2
 :meter :datahike/contract-v1
 :reads []
 :query '[:find ?leg :in $ $delta
          :where [$delta ?leg ?key ?commodity] [(= ?commodity :nuts)]]
 :accept :no-violations}
```

Skuld grants read access to the account-key and account-commodity attributes;
each publication declares the subset it needs. Admission parses the form,
validates its index requirements, and lowers each clause to a metered
operator. An authenticated publication with an unsupported clause pays the
base fee and returns an invalid-program receipt. A clause rejected during
operator selection is included in that receipt. The existing transfer
command retains its fixed conservation policy and uses the same executor
for grouped sums. The Datahike draft documents the full experimental
grammar, event schedule and memory bounds.

The supplied commodity guard refuses an unknown account or a posting that
disagrees with a typed account. An untyped account accepts either commodity.
The signed program implements those decisions with correlated disjunction,
negation and indexed joins. The validator drill obtains these receipts:

| Request | Fuel | Fee |
| --- | ---: | ---: |
| Matching typed and untyped accounts | 26 | 1,026 |
| Wrong commodity | 13 | 1,013 |
| Five-unit budget | 5 | 1,005 |
| Unknown account | 7 | 1,007 |

A second publisher-defined query reads 40 account candidates, projects one
violating leg, and consumes 212 units. This v2 fixture computes two
neighboring leg numbers in separate branches and selects the greater one.
Its receipt includes two branch, two function and two union events. Repeating it with 100 units stops
during the join. Both refusals preserve the journal. Four validators and
independent warm and cold replays check the receipts and final ledger state.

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

The single-lookup query consumed three units for a miss and five for a hit,
including the input row, cursor opening, advances and any projected result. A deeper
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

The client replays from memory after priming query and lookup paths. Fresh
JVMs repeat the same certified history in cold memory and on two file stores.
Each file store is seeded at genesis, closed and reopened before replay. The
runner checks that both EAVT and AVET use the requested branching factor
(512 or 16). These fixtures use unbuffered persistent sets on the JVM.

Every replay checks Ed25519 quorum
certificates from genesis against the local committee, re-executes the exact
signed commands, and compares all receipts, account reads, stock and journals.
Every comparison uses the same activated digest and per-stage fuel counts.
The committee and genesis are trusted via a private local directory.
