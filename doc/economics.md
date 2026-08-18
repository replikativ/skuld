# Economics

Two meters, three orders of magnitude apart.

**Gas** prices *work*. It is burnt, and it is what stops a transaction doing
unbounded computation for a bounded fee.

**Storage** prices *residency*. It is never spent — it is a balance you must
keep while your data exists.

On NEAR, at 100 KB, the ratio between them is about **3000:1**. That gap is
what makes cleaning up rational rather than sentimental.

## The fee schedule

```
base              1000
datom added        100
datom retracted    100
byte                 1
```

A retraction costs the same as an addition, and that is a change from an
earlier schedule that discounted it. The discount gave a measured **2.13×**
advantage to churning data over adding it; parity brings that to **1.07×**.

A deferred refund on deletion is a reasonable idea and is not this — that is a
*deposit*, not a discount, and deposits are a different mechanism with different
failure modes.

Pricing is measured on the transaction's **produced datoms**, not estimated from
its text. `[[:db/retractEntity 42]]` is 23 characters and produced four datoms.

The accounting datoms — the fee and the nonce bump — are not themselves priced.
Charging for the charge is circular: the fee would change the datoms that carry
it. The consequence is that an applied transaction contains a few more datoms
than were paid for, which is a constant per transaction and not a lever anyone
can pull.

## Fees are recorded, never transferred

A fee is written onto the **transaction entity** as `:urd/fee`. Nothing is
credited to a validator at transaction time.

The reason is concurrency, not accounting. Crediting a validator per
transaction makes every transaction write shared state, so nothing is ever
single-writer and the consensus fast path is unreachable. Sui settles at epoch
end and Cosmos accumulates a fee pool for the same reason.

Collection walks datoms and requires that a fee sits on **its own** transaction
entity. The naive query — join `:urd/fee` against anything — credited a planted
fee of 999,999,999 against a real fee of 1,375.

Distribution is by integer division against voting power, and the **remainder is
deliberately left undistributed** rather than handed to the first validator by
map iteration order, which differs between nodes.

Fees are distributed **one block late**: the fees a block's transactions
recorded are paid against the power in the commit that block saw, because the
commit for block N is only known at N+1. That is exactly how Cosmos does it.

> **Not wired.** `distribute-tx-data` has no caller in the block pipeline.
> Collected fees accumulate and are never paid out.

## Storage as a post-condition

The invariant is `balance ≥ bytes-used × rate`, checked after a transaction is
applied speculatively, over every account it affected.

**Not an escrow**, and not a deposit-and-refund. A refund is a payment, and a
transaction that pays its own sender is a minting attack waiting to be found.

**Bonded stake counts** toward covering residency, following NEAR: staking must
not cost you your data.

Overhead is 64 bytes per datom, modelled on NEAR's `num_extra_bytes_record`
of 40.

### Who pays for a byte

NEAR's trie is account-partitioned, so bytes are charged to the **contract**,
not the writer. A fungible-token contract therefore pays for every user's
balance row, and NEP-145 exists to work around that at the application layer.

Datoms carry provenance, so skuld does better:

- a datom whose attribute is in a key's namespace counts against **that key**,
  wherever the row sits;
- a shared-schema datom counts against the **row's owner**;
- and if neither resolves, against the **sender** — returning nobody charged
  nobody, which is unbounded free state growth.

> **Not enforced across transactions.** The check runs per transaction against
> the full balance, and no cumulative usage counter is persisted. Split the same
> writes over N transactions and the bound is evaded. The balances fed to the
> check are also read *pre-charge*, so they overstate what the sender will hold.
>
> `recompute` and `audit` exist for exactly this and have no caller outside
> tests. NEAR needed four protocol upgrades plus a hard-coded per-account
> correction table to fix the equivalent drift.

## The community pool

Fed from three places: the community tax (2% by default), an absent validator's
forfeited share, and truncation dust.

Rounding is **always down**. A fraction too much is a solvency hole; a fraction
too little is dust, and dust has somewhere to go.

## Issuance

Default is `{:mode :none}` — fee-only, which is the right starting point for a
consortium launch.

It is **data, not a function**. A closure could not be serialised into the
app-hash or replayed, and a chain whose issuance schedule cannot be replayed
cannot be audited. `:fixed` and `:decaying` (Sui's shape) are the other modes.

Issuance and fees are one stream: both land in the same allocation step, so a
validator's income has one code path rather than two that must agree.

## The gas prototype

`src-gas/` prices datahike queries by their planned work. It is on its own
alias and its own datahike branch, deliberately off the default paths, and it
already documents three things that break determinism: the query result cache,
a plan cache keyed without a data component, and plan estimates that are
deterministic but not upper bounds.

## See also

[Transactions](transactions.md) for what each refusal costs ·
[Staking](staking.md) for rewards and the community pool ·
[Conservation](conservation.md) for the checks that catch drift
