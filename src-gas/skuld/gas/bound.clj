(ns skuld.gas.bound
  "A SOUND upper bound on the work a query can do, computed before running it.

  ## Why not just use the planner's estimate

  datahike's planner already estimates cardinality, and reaching for it is the
  obvious move. It is the wrong tool here, for a reason worth stating precisely
  because the two properties are easy to conflate:

    DETERMINISTIC   yes. `sample-distinct-v-count` takes the FIRST 64 datoms of
                    a slice -- prefix sampling, not random -- so every node
                    computes the same number from the same database.

    UPPER BOUND     no. That sample is EXTRAPOLATED, and
                    `estimate-predicate-selectivity-heuristic` returns flat
                    constants (0.1 for =, 0.33 for comparisons, 0.5 otherwise).
                    Both can land below the truth.

  Deterministic-but-low is the dangerous combination. Every validator agrees on
  a price that is too small, so an attacker crafts a query whose estimate is
  tiny and whose execution is enormous, and consensus cheerfully under-charges
  it. For a planner, being wrong costs performance. For a meter, being wrong
  costs safety.

  ## What we use instead

  The exact counts UNDER the estimator. `-count-slice` returns the true number
  of datoms in a slice in O(log n), given an index carrying subtree counts.
  Per-pattern cardinality is therefore exact and cheap, and a bound built from
  exact inputs is sound whatever the estimator does with them.

  The planner and the meter can share the machinery without sharing the
  conclusion: the planner wants a TIGHT estimate to pick a join order, the
  meter wants a SOUND one to price the work.

  ## The deployment requirement this creates

  `-has-subtree-counts?` false means `count-slice` degrades to O(n) -- so
  computing the bound would cost as much as the scan it is meant to price, and
  the metering step becomes the attack surface. `assert-meterable!` refuses
  such a database, at startup, where an operator can read it."
  (:require [datahike.db.interface :as dbi]
            [datahike.index.interface :as di]
            [datahike.datom :refer [datom]]
            [datahike.constants :refer [e0 tx0 emax txmax]]
            [datahike.query.analyze :as analyze]
            [datahike.query.estimate :as est]
            [datalog.parser.impl :as dpi]))

(def ^:const max-bound
  "Ceiling for a bound, past which we stop multiplying and call it unaffordable.

  A product of cardinalities overflows long arithmetic quickly -- five patterns
  of ten thousand datoms is 10^20 -- and an overflowed bound is worse than no
  bound because it can wrap NEGATIVE and read as cheap. Saturating here keeps
  the arithmetic total, and anything at the ceiling is refused rather than
  priced, which is the correct answer for a query nobody can afford anyway.

  Below 2^53 so the same number is exact under ClojureScript, should this ever
  need to run there."
  1000000000000)

(defn meterable?
  "Can this database be priced in O(log n) per pattern?

  False when the index carries no subtree counts, in which case `-count-slice`
  degrades to a full scan."
  [db]
  (boolean (di/-has-subtree-counts? (:eavt db))))

(defn assert-meterable!
  "Refuse a database that cannot be metered cheaply.

  At startup, where an operator can read it -- the rule `node/validator-set`
  already follows for an empty or duplicated validator list. A deployment that
  discovered this under load would find its pricing step had become the
  cheapest way to attack it."
  [db]
  (when-not (meterable? db)
    (throw (ex-info (str "this database cannot be metered: its index carries no "
                         "subtree counts, so counting a slice is O(n) and "
                         "pricing a query costs as much as running it")
                    {:index :eavt})))
  db)

(defn- ground? [x]
  (and (some? x) (not (symbol? x)) (not= '_ x)))

(defn pattern-cardinality
  "The EXACT number of datoms that could match `pattern` -- an upper bound on
  what scanning it can yield, and a tight one.

  Counts on the most selective index the ground components allow. Free
  positions widen the slice rather than being guessed at, which is what keeps
  this an upper bound: a free `?v` means every value, not a sampled estimate of
  how many distinct ones there are.

  Returns nil when the pattern names no ground attribute -- `[?e ?a ?v]` can
  match the whole database, and saying so is more useful than returning its
  size."
  [db pattern]
  (let [{:keys [e a v]} pattern
        resolved-a (when (ground? a)
                     (if (and (:attribute-refs? (dbi/-config db)) (keyword? a))
                       (dbi/-ref-for db a)
                       a))]
    ;; datahike's own partial comparators, not hand-rolled ones. A comparator
    ;; that does not match the index's sort order silently counts ZERO rather
    ;; than failing -- which is exactly what my first version did, and a bound
    ;; of zero is the most dangerous wrong answer available here.
    (cond
      ;; Fully ground entity: everything about one entity.
      (ground? e)
      (di/-count-slice (:eavt db)
                       (datom e nil nil tx0) (datom e nil nil txmax)
                       est/cmp-entity-only)

      ;; Ground attribute: every datom of that attribute.
      (some? resolved-a)
      (di/-count-slice (:aevt db)
                       (datom e0 resolved-a nil tx0)
                       (datom emax resolved-a nil txmax)
                       est/cmp-attr-only)

      :else nil)))

(defn- patterns-of
  "The pattern clauses of a query's :where, classified."
  [where]
  (->> where
       (keep (fn [clause]
               (let [c (analyze/classify-clause clause)]
                 (when (= :pattern (:type c)) c))))
       vec))

(defn- saturating* [a b]
  (let [p (*' a b)]
    (if (> p max-bound) max-bound (long p))))

(defn- shared-entity-var
  "The variable every pattern binds in its ENTITY position, if there is one.

  A star join. `nil` when the patterns do not all share one entity variable, in
  which case none of the tightening below applies."
  [ps]
  (let [es (map :e ps)]
    (when (and (seq es) (every? symbol? es) (apply = es))
      (first es))))

(defn- card-one-star?
  "Is this a star join whose every attribute is cardinality-ONE?

  The condition that makes the join output small, and the one piece of
  information the raw cardinalities do not carry. With card-one attributes each
  entity contributes at most one datom per pattern, so the number of output
  tuples cannot exceed the number of entities -- and that is bounded by the
  smallest pattern.

  Without it the product really is the honest worst case: AGM says so. Two
  patterns each with their own free variable have no fractional edge cover
  cheaper than 1+1, and a database where `:name` and `:age` were card-many with
  many values each would genuinely produce |R1|x|R2| tuples. The product is not
  a lazy bound; it is tight for the shape it describes. Card-one is what
  changes the shape."
  [db ps]
  (and (shared-entity-var ps)
       (every? (fn [p]
                 (let [si (analyze/pattern-schema-info db p)]
                   (and si (:card-one? si))))
               ps)))

(defn join-bound
  "An upper bound on the join OUTPUT, tighter than the product where it can be.

  Two cases, and the split is the whole value of this function:

    card-one star   min of the cardinalities. Each entity yields at most one
                    datom per pattern, so the output cannot exceed the smallest
                    pattern. Measured on a 200-entity database, this is 200
                    against the product's 8,000,000 at three patterns.

    anything else   the product. Sound, and genuinely tight for the shape --
                    see `card-one-star?`.

  This is the one place a bound can be made wrong in the dangerous direction,
  so the condition is deliberately narrow: ONE shared entity variable, EVERY
  attribute ground, EVERY attribute cardinality-one. Anything else falls back."
  [db ps cards]
  (if (and (seq cards) (card-one-star? db ps))
    (apply min cards)
    (if (seq cards) (reduce saturating* 1 cards) 0)))

(defn bound
  "A sound upper bound on the datoms a query can touch, and the parts it is
  made of.

  Returns:
    :scan     sum of per-pattern cardinalities -- what a scan of every pattern
              costs. Tight, and a LOWER bound on the work.
    :join     product of the same -- the crude worst-case join output. Sound
              and, for multi-pattern queries, extremely loose. See below.
    :bound    what to reserve: `:scan` plus `:join`.
    :patterns per-pattern detail, for diagnosing a bad bound.
    :unbounded? true when some pattern names no ground attribute, in which case
              nothing here is trustworthy and the query should be refused.

  ## The product is loose on purpose, and may be too loose to use

  A hash join does O(sum of inputs + output) work, so the honest bound is
  `scan + output`, and the product is a sound-but-terrible stand-in for
  `output`. Five patterns of a thousand datoms gives 10^15 against real work
  nearer 5000.

  Whether that matters is an empirical question, not a theoretical one --
  reservations are refunded, so a loose bound costs throughput rather than
  money. `skuld.gas.measure` exists to answer it on real transactions before
  anyone reaches for the AGM/fractional-edge-cover machinery that would tighten
  it."
  [db query]
  ;; Vector form has no `:where` key -- `(:where '[:find ?e :where ...])` is
  ;; nil, and a query with no patterns bounds to ZERO, which is the most
  ;; dangerous wrong answer this namespace can produce: free. Normalise first.
  (let [query (if (sequential? query) (dpi/query->map query) query)
        ps (patterns-of (:where query))
        cards (mapv (fn [p] {:clause (:clause p)
                             :cardinality (pattern-cardinality db p)})
                    ps)
        known (keep :cardinality cards)]
    {:patterns cards
     :unbounded? (boolean (some (comp nil? :cardinality) cards))
     :scan (reduce + 0 known)
     :join (join-bound db ps known)
     :product (if (seq known) (reduce saturating* 1 known) 0)
     :card-one-star? (boolean (card-one-star? db ps))
     :bound (min max-bound (+ (reduce + 0 known) (join-bound db ps known)))}))
