# Invariants

A guard is a Datalog query attached to an attribute. When a transaction touches
that attribute, the query runs; if it is false, the transaction is refused.

This is datopia's model: you install an attribute, and you install the invariant
that guards it.

## Signed deployment through a block

For a new chain, pin the guard-capable Skuld version on every validator
and install `skuld.guard/schema` at genesis. The guarded long attribute
must also exist before its owner registers the predicate.

An existing chain needs a coordinated application upgrade. This version
dispatches registration envelopes directly in block execution and has no
activation-height switch. Adding the registry schema alone does not preserve
historical envelope handling. Before deploying on a running chain, define a
common activation height, preserve the old block rules below it and verify
replay across the boundary. The Datahike file-store upgrade drill exercises
storage compatibility using the same Skuld rules in both processes.
An account may bind one immutable predicate to an existing `:db.type/long`
attribute in its own identity namespace. For example, given the funded
account namespace `sender`, build the registration as follows.

```clojure
{:guards (keyword sender "level")
 :query  '[:find ?value . :in ?value :where [(> ?value 0)]]}
```

Sign `(skuld.guard/registration-digest chain sender nonce registration)`
and put the registration in the envelope's `:registration` field.
Ordinary signed transactions use `:tx-data`. Block order determines when a
guard takes effect, including later writes in the same block. A successful
installation costs 10,000 units. An authenticated duplicate at the next nonce
costs the base fee and leaves the original binding intact.

The v1 grammar admits one comparison of `?value` against a signed 64-bit
integer literal. Operators are `<`, `<=`, `=`, `>=` and `>`.
Each asserted value in the produced transaction datoms must satisfy the
predicate. If any fails, the entire user write is refused with the ordinary
refusal fee and nonce change. Retractions are permitted. Existing values
are grandfathered. Installation time is independent of the attribute's
existing data. Evaluation walks the produced datoms, sorts the distinct
attributes for stable receipt ordering, and looks up each binding by its indexed attribute.

The devnet runs a fixed equal-weight committee in one JVM. The client pins
the public roster supplied by the local launcher, verifies Ed25519 precommits
on each proposal and re-executes every block in its own JVM. Account and
storage state are disposable. The demo assumes an empty rewards commit map
and a fixed logical time per block; it does not exercise staking economics.
Run it with `bin/check-guard-devnet`. To inspect the requests and receipts
yourself, start each role in its own terminal with the same fresh private
directory. In the first terminal:

```sh
dir=$(mktemp -d)
echo "$dir"
clojure -M:guard-devnet validators "$dir"
```

In the second terminal, substitute the printed directory:

```sh
clojure -M:guard-devnet client /path/to/private-directory
```

The client waits for deployment finality before submitting the writes.
`receipt-1` and `receipt-2` are EDN files containing the certified proposals
from height zero, transaction outcomes and the account read. Only public
key material is exchanged. A REPL client can use `publish!` to submit
successive `request-N` files and `receive!` to read their receipts; the
validator process exits on `stop` or after 90 seconds of inactivity. The
socket demo accepts the funded account's registrations and writes to its
`level` attribute. General ledger applications supply their own admission
schema. The local directory acts as the trusted channel for the initial roster.

## Trusted four-source guards

The remaining sections describe the earlier Kontor-compatible guard format.
Trusted genesis code can install those guards directly. Their deployment
helper and experimental rule-program metadata stay outside signed block
registration. The live legacy evaluator reads the query and the four sources;
it does not resolve stored rule programs as a fifth argument.

### Four sources

A guard is evaluated against four databases at once:

| | |
|---|---|
| `$before` | the database as it is |
| `$after` | the database with the transaction applied |
| `$empty+datoms` | an empty database containing only this transaction's datoms |
| `$datoms` | the raw transaction operations |

That is what lets a guard express a *transition* rather than a state — a
zero-sum transfer needs before and after, and needs the delta separately to
know what moved.

## Dispatch is on produced datoms

Which guards run is decided by the attributes a transaction **produces**, not
the ones it mentions.

The distinction is not academic. kontor schedules invariants by asking which
attributes a transaction mentions, and for a destructive form the answer is
nobody:

```clojure
(defmethod get-attribute :db/retractEntity [_] nil)
```

Its reasoning is sound for kontor's use — "none asserts a new attribute value,
so per-attribute invariants have nothing to schedule against". It is exactly
wrong when the invariant **is** the access control, which is this model: a
guard on an attribute must fire when that attribute's data is destroyed, or
deletion is the way around every guard.

What actually happened was stranger than not firing. `nil` binds as **unbound**
in the lookup query, so it matched every registered rule. Measured with a
deny-all invariant on `:guarded/value`:

| | |
|---|---|
| write `:guarded/value` | BLOCKED — correct |
| `retractEntity` a guarded entity | BLOCKED |
| `retractEntity` an **unrelated** one | BLOCKED — **wrong** |
| write an unrelated attribute | allowed — correct |

Fail-closed, which is the lucky direction, and wrong twice: an unrelated
invariant blocked unrelated deletions, and *every* `retractEntity` evaluated
*every* invariant in the database — O(N) amplification from a three-token
transaction, in a model where N grows with adoption because invariants are the
contracts.

> Same root cause, third occurrence. Submitted forms do not name what a
> transaction touches — it broke attribute scoping, it broke row ownership
> through the `:db/isComponent` cascade, and it broke invariant dispatch.

A guard that **throws** is a guard that failed, not one that passed. Treating a
throw as a pass would make a malformed query the way past every invariant.

## Registration

Registration was closed for a long time, because it is remote code execution if
done naively: `:invariant/query` is `read-string`-ed and handed to `d/q`, which
resolves namespaced function symbols.

Reopening it needs four checks:

**PARSE** — the query must parse under the real datalog parser, not a regex.

**SOURCES** — exactly the four inputs above, in order.

**FUNCTIONS** — every called function must be in datahike's built-ins. The
allowlist is that narrow deliberately: datahike's `filter-by-pred` falls through
built-ins, then *all of `clojure.core` except `eval`*, then `resolve`, then Java
method resolution. **A bare `spit` resolves.**

Two independent passes find the calls — one semantic over the parse tree, one
structural over the raw form — and their union is used. Deliberately
over-broad; the syntax check is what stops it flagging every legitimate `or`.

**SIZE** — 4 KB of query, 8 KB of rules, 64 clauses, 8 rule sets.

The same validation re-runs on any query a transaction registers, which closes
the hole that fixing the dispatch opened.

## Content addressing

A guard is addressed by a hash over its **read form**, so whitespace and
formatting do not fork the address, and two people registering the same guard
get one row.

Rule sets are addressed the same way and are **immutable**. That is the supply
chain argument: if a guard declares it uses rule set `<digest>` and somebody
could edit that rule set, they could silently change what the guard means. They
cannot change a hash.

Rule names are namespaced, so `(alice/reach ?x)` and `(bob/reach ?x)` coexist.

## Pricing

A recursive guard is not statically boundable — transitive closure over a graph
grows from 45 pairs at 9 edges to 3,160 at 79. And charging measured *time*
would fork the chain, because a warm cache measures near zero and a cold one
does not.

So: a flat, high fee for recursion, and a base plus per-byte fee otherwise.

```
base       10,000
per byte        2
recursive  500,000
```

You may guard attributes in your own namespace freely. Anything else is
governance.

## See also

[Transactions](transactions.md) for where guards run in admission ·
[Ownership](ownership.md) for what "your own namespace" means
