(ns skuld.ledger.rational
  "Exact rationals, for the quantities where they are safe.

  ## Where they are safe, and where they are not

  Clojure has exact rationals natively, and the Cosmos SDK carries a
  documented 3-ulp margin-of-error hack whose comment says outright that the
  problem would vanish given arbitrary-precision rationals. That makes exact
  arithmetic look like free correctness.

  It is free only for BOUNDED, NON-ACCUMULATED quantities. Adding rationals
  multiplies denominators, so anything summed over time grows without bound.
  Measured on a cumulative reward ratio, the reduced denominator grew linearly
  at roughly 26 bits per period:

      10 periods       294 bits
     100 periods     2,748 bits
     400 periods    10,363 bits

  which is a multi-megabyte integer after a million blocks, stored, hashed
  into the app-hash and compared every block.

  So: commission rates, slash fractions and tax rates -- fixed, small, never
  accumulated -- are exact rationals here. The cumulative reward ratio is
  fixed-point in `skuld.ledger.stake`, and that is a deliberate choice rather
  than an inherited limitation.

  ## They cannot be hashed directly

  `hasch/edn-hash` has no `PHashCoercion` for `clojure.lang.Ratio`, so any
  value containing one raises rather than hashing. That does not affect
  persistence -- `1/10` prints and reads back exactly -- nor the app-hash,
  which covers stored datoms and sees the printed string. It does mean a
  Ratio must never reach a digest directly, which is a real constraint on
  where these values may travel, discovered by a three-JVM determinism run
  that could not hash its own state."
  (:refer-clojure :exclude [zero?]))

(defn of
  "An exact rational `n/d`."
  [n d]
  (/ (bigint n) (bigint d)))

(defn add [a b] (+ a b))
(defn sub [a b] (- a b))
(defn div [a b] (/ a b))

(defn mul-int
  "`r * n`, exactly. The result is still rational."
  [r n]
  (* r (bigint n)))

(defn floor
  "Truncate DOWN to a long.

  Always down, everywhere, because these values are paid out: a fraction too
  much is a solvency hole, a fraction too little is dust the caller routes to
  the community pool."
  [r]
  (long (bigint (if (ratio? r)
                  (quot (numerator r) (denominator r))
                  (bigint r)))))

(defn zero? [r] (clojure.core/zero? r))

(defn in-unit-interval?
  "Is `r` in [0,1]? Commission and slash fractions must be."
  [r]
  (and (>= r 0) (<= r 1)))
