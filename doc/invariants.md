# Invariants

A guard is a Datalog query attached to an attribute. When a transaction touches
that attribute, the query runs; if it is false, the transaction is refused.

This is datopia's model: you install an attribute, and you install the invariant
that guards it.

## Four sources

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

## Not wired

**`admit-registration` has no caller.** It validates, prices and produces the
installation transaction, and nothing in the block pipeline routes a
registration envelope to it. A guard can only reach the database today by a
direct `d/transact` at genesis — which is what every test does.

## See also

[Transactions](transactions.md) for where guards run in admission ·
[Ownership](ownership.md) for what "your own namespace" means
