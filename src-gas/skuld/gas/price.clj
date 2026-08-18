(ns skuld.gas.price
  "What a transaction costs, computed so that two replicas agree.

  ## The property that matters more than the number

  A cost model that is merely *plausible* is useless here. Every validator must
  compute the SAME number for the same transaction against the same data, or
  the fee is not a fee -- it is a source of divergence. That is a stronger
  requirement than accuracy, and it is the one that constrains the design.

  Three things have already been found to break it, and each was invisible
  until looked for:

    QUERY RESULT CACHE   a warm node skips execution entirely, so any measure
                         of ACTUAL work is ~0 there and full elsewhere. This is
                         why cost is derived, never measured.

    PLAN CACHE           keyed without a data component, so a plan built when a
                         relation held 5 datoms is reused at 60,005
                         (datahike#963). Two nodes that first saw a query at
                         different sizes hold different plans indefinitely.
                         Requires `*plan-cache?*` false.

    PLAN ESTIMATES       the planner samples (64 datoms, extrapolated) and uses
                         flat selectivity constants. Deterministic, but not an
                         upper bound -- so a query can be priced far below what
                         it costs, and every node agrees on the wrong number.
                         This is why cardinalities are read exactly rather than
                         estimated.

  ## What is charged

    :base      a constant per transaction, covering the pricing work itself.
               Bounded: planning is exact DP to 16 groups and greedy beyond,
               and this namespace reads O(log n) per pattern.

    :datoms    what the transaction actually produces, from `d/with`. Text
               size is not a proxy -- `[[:db/retractEntity 42]]` is 23
               characters and produces one datom per attribute the entity
               has, so the gap between what a fee could be pinned to and what
               the work is is unbounded. See `skuld.ledger.cost`.

  Deliberately NOT charged yet: invariant queries. They are the dominant term
  for a contract-heavy workload and they need the anchoring analysis first --
  an invariant that scans `$before` unanchored is a permanent tax on every
  transaction touching its attribute, and nothing currently forbids one."
  (:require [datahike.api :as d]
            [datahike.query :as dq]
            [skuld.gas.bound :as bound]))

(def base-cost
  "Charged once per transaction, for the pricing itself.

  A placeholder pending measurement -- the point of the harness is to find the
  real number, not to guess it convincingly."
  100)

(defn price
  "What `tx-data` costs against `db`.

  Returns data rather than a number, so a divergence between replicas can be
  attributed rather than merely detected. A single integer would tell us THAT
  two nodes disagreed and nothing about which term did it."
  [db tx-data]
  (let [{:keys [tx-data] :as report} (d/with db tx-data)]
    {:base base-cost
     :datoms (count tx-data)
     :total (+ base-cost (count tx-data))}))

(defn price-query
  "What reading `query` costs against `db`.

  Separate from `price` because reads and writes are bounded differently: a
  write is bounded by what it produces, a read by what it must traverse."
  [db query]
  (let [b (bound/bound db query)]
    {:base base-cost
     :scan (:scan b)
     :join (:join b)
     :unbounded? (:unbounded? b)
     :total (+ base-cost (:bound b))}))

(defmacro with-deterministic-planning
  "Run `body` with every source of plan non-determinism disabled.

  Both caches, because they break the property in different ways -- see the
  namespace docstring. A deployment that priced transactions without this would
  produce fees that depend on each node's query history."
  [& body]
  `(binding [dq/*plan-cache?* false
             dq/*query-result-cache?* false]
     ~@body))
