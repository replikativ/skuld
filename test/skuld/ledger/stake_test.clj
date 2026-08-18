(ns skuld.ledger.stake-test
  "The economic model: F1 rewards, shares, unbonding, slashing, solvency."
  (:require [clojure.test :refer [deftest testing is]]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as s]))

(defn- chain [& {:keys [commission] :or {commission (r/of 0 1)}}]
  (-> (s/init) (s/create-validator :v commission)))

(defn- bonded [st] (assoc-in st [:validators :v :status] :bonded))
(defn- bonded-a [st] (assoc-in st [:validators :a :status] :bonded))

;; ============================================================================
;; F1 rewards
;; ============================================================================

(deftest rewards-follow-stake
  (testing "equal stake splits evenly; 3:1 stake splits 3:1"
    (let [st (-> (chain) (s/delegate :a :v 1000000) (s/delegate :b :v 1000000)
                 (s/allocate :v 1000))
          [st ra] (s/withdraw-rewards st :a :v)
          [_ rb]  (s/withdraw-rewards st :b :v)]
      (is (= 500 ra)) (is (= 500 rb)))
    (let [st (-> (chain) (s/delegate :a :v 3000000) (s/delegate :b :v 1000000)
                 (s/allocate :v 4000))
          [st ra] (s/withdraw-rewards st :a :v)
          [_ rb]  (s/withdraw-rewards st :b :v)]
      (is (= 3000 ra)) (is (= 1000 rb)))))

(deftest a-delegator-does-not-earn-rewards-from-before-it-joined
  (testing "THE F1 property, and the reason periods exist at all. Alice is
            alone for the first allocation, so she takes all of it; Bob joins
            and they split the second. Without period tracking Bob would be
            paid for work he was not present for -- which is the bug that a
            naive `rewards / total-stake` split has."
    (let [st (-> (chain) (s/delegate :a :v 1000000)
                 (s/allocate :v 1000)
                 (s/delegate :b :v 1000000)
                 (s/allocate :v 1000))
          [st ra] (s/withdraw-rewards st :a :v)
          [_ rb]  (s/withdraw-rewards st :b :v)]
      (is (= 1500 ra) "all of round one, half of round two")
      (is (= 500 rb) "half of round two only"))))

(deftest commission-is-taken-before-the-delegator-split
  (let [st (-> (chain :commission (r/of 1 10)) (s/delegate :a :v 1000000)
               (s/allocate :v 1000))
        [st ra] (s/withdraw-rewards st :a :v)]
    (is (= 900 ra))
    (is (= 100 (get-in st [:validators :v :commission-pool])))))

(deftest paying-a-validator-does-not-touch-any-delegation
  (testing "the cost model that makes F1 worth the complexity: crediting a
            validator is O(1) in delegators, so a validator with a million
            delegators costs the same per block as one with a single one."
    (let [st (reduce (fn [s i] (s/delegate s (keyword (str "d" i)) :v 1000000))
                     (chain) (range 50))
          before (get st :delegations)
          st' (s/allocate st :v 5000)]
      (is (= before (:delegations st'))
          "no delegation was read or written while allocating"))))

;; ============================================================================
;; Shares
;; ============================================================================

(deftest a-slash-dilutes-every-delegation-with-one-write
  (testing "the entire reason delegations store shares rather than tokens."
    (let [st (-> (chain) (s/delegate :a :v 1000000) (s/delegate :b :v 1000000) bonded)
          st' (s/slash st :v 0 2 (r/of 1 2))]
      (is (= 1000000 (get-in st' [:validators :v :tokens])) "one write")
      (is (= 500000 (s/tokens-for (get-in st' [:validators :v])
                                  (get-in st' [:delegations [:a :v] :shares])))
          "and each delegation is worth half, untouched"))))

(deftest shares-round-down-so-a-delegator-never-outruns-the-validator
  (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
               (s/slash :v 0 1 (r/of 1 3)))
        v (get-in st [:validators :v])
        total (reduce + 0 (for [[[_ vv] d] (:delegations st) :when (= vv :v)]
                            (s/tokens-for v (:shares d))))]
    (is (<= total (:tokens v))
        "the sum of what every delegation is worth never exceeds what is held")))

;; ============================================================================
;; Unbonding and retroactive slashability
;; ============================================================================

(deftest unbonding-after-an-offence-is-slashed-before-it-is-not
  (testing "the whole security property. Stake bonded when the offence
            happened cannot outrun the consequence; stake that had already
            begun leaving did not contribute and is untouched."
    (let [run (fn [exit-height infraction-height]
                (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
                             (assoc :height exit-height))
                      [st _] (s/undelegate st :a :v (get-in st [:delegations [:a :v] :shares]))
                      st (-> st (assoc :height 100) (s/slash :v infraction-height 1 (r/of 1 2)))]
                  (get-in st [:unbonding [:a :v] 0 :balance])))]
      (is (= 500000 (run 10 5)) "exited AFTER the offence -- slashed")
      (is (= 1000000 (run 5 10)) "exited BEFORE the offence -- untouched"))))

(deftest a-matured-entry-cannot-be-slashed
  (testing "the tokens are already paid out. This is exactly why evidence
            older than the unbonding period is worthless, and why
            `validate-params` refuses that configuration."
    (let [st (-> (chain) (s/delegate :a :v 1000000) bonded (assoc :height 10))
          [st _] (s/undelegate st :a :v (get-in st [:delegations [:a :v] :shares]))
          matured (-> st
                      (assoc :time (inc (get-in st [:unbonding [:a :v] 0 :complete-at])))
                      (assoc :height 100)
                      (s/slash :v 10 1 (r/of 1 2)))]
      (is (= 1000000 (get-in matured [:unbonding [:a :v] 0 :balance]))))))

(deftest unbonding-entries-are-capped
  (testing "the cap is what bounds the slashing loop. Unbounded entries make
            slashing an unbounded iteration, which is the DoS."
    (let [st (reduce (fn [s _]
                       (first (s/undelegate s :a :v
                                            (quot (get-in s [:delegations [:a :v] :shares]) 20))))
                     (-> (chain) (s/delegate :a :v 10000000) bonded)
                     (range 7))]
      (is (thrown? Exception
                   (s/undelegate st :a :v
                                 (quot (get-in st [:delegations [:a :v] :shares]) 20)))))))

;; ============================================================================
;; Parameters
;; ============================================================================

(deftest evidence-age-may-not-exceed-the-unbonding-period
  (testing "Cosmos matches these by convention and validates the relation
            nowhere. A chain that accepts evidence older than its unbonding
            period cannot punish what the evidence proves -- the stake has
            already been paid out."
    (is (thrown? Exception
                 (s/init (assoc s/default-params
                                :max-evidence-age (* 30 24 60 60 1000)
                                :unbonding-time   (* 21 24 60 60 1000)))))
    (is (map? (s/init s/default-params)))))

;; ============================================================================
;; Block allocation and conservation
;; ============================================================================

(deftest a-block-splits-by-commit-power-and-conserves-value
  (testing "split by the power recorded IN THAT COMMIT -- not current stake,
            not who proposed. Cosmos deliberately gives the proposer no
            premium, and rewarding inclusion would pay for something other
            than the agreed record of who did the work."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 0 1))
                 (s/create-validator :b (r/of 0 1))
                 (s/delegate :d1 :a 1000000)
                 (s/delegate :d2 :b 1000000)
                 (s/allocate-block 10000 {:a {:power 1 :vote :commit} :b {:power 3 :vote :commit}}))
          oa (get-in st [:validators :a :outstanding])
          ob (get-in st [:validators :b :outstanding])]
      (is (= 2450 oa)) (is (= 7350 ob))
      (is (= 200 (:community st)) "2% tax off the top")
      (is (= 10000 (+ oa ob (:community st)))
          "nothing created, nothing destroyed"))))

(deftest truncation-dust-is-routed-not-discarded
  (testing "an amount that does not divide evenly. What truncation leaves
            behind goes to the community pool, which is what lets solvency be
            an equality rather than a hopeful inequality."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 0 1))
                 (s/create-validator :b (r/of 0 1))
                 (s/delegate :d1 :a 1000000)
                 (s/delegate :d2 :b 1000000)
                 (s/allocate-block 1001 {:a {:power 1 :vote :commit} :b {:power 1 :vote :commit}}))]
      (is (= 1001 (+ (get-in st [:validators :a :outstanding])
                     (get-in st [:validators :b :outstanding])
                     (:community st)))))))

(deftest a-validator-with-no-stake-does-not-divide-by-zero
  (testing "reward-per-token is undefined with zero tokens, so the accrual
            goes to the community pool instead of being invented or lost."
    (let [st (-> (chain) (s/allocate :v 500))
          [st' _] (s/withdraw-rewards st :nobody :v)]
      (is (= 500 (:community st'))))))

;; ============================================================================
;; Solvency
;; ============================================================================

(deftest the-system-never-owes-more-than-was-issued
  (testing "the invariant the Cosmos crisis module existed to protect, which
            it checks only at genesis. With an app-hash it is cheap enough to
            assert every commit."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 1 10))
                 (s/create-validator :b (r/of 0 1))
                 (s/delegate :d1 :a 5000000)
                 (s/delegate :d2 :b 5000000)
                 (s/allocate-block 100000 {:a {:power 2 :vote :commit} :b {:power 3 :vote :commit}})
                 (s/allocate-block 7777 {:a {:power 1 :vote :commit} :b {:power 1 :vote :commit}}))
          check (s/check-solvency st 107777)]
      (is (:solvent? check) (pr-str check))
      (is (= 107777 (:accounted check))
          "every unit of fee is accounted for as either owed or community"))))

;; ============================================================================
;; Participation
;; ============================================================================

(deftest an-absent-validator-is-not-paid-and-nobody-else-gains
  (testing "the decision. Cosmos ignores the vote flag entirely, so an absent
            validator sits in both numerator and denominator and is paid in
            full -- its own F1 spec calls this 'risk-free gain' from
            withholding a signature. Sui redistributes taken rewards to the
            takers, which is why a two-thirds cartel there profits from
            zeroing an honest validator.

            Here the absentee's share falls to the community pool: absence
            costs the absent, and is not an opportunity for anyone else."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 0 1))
                 (s/create-validator :b (r/of 0 1))
                 (s/delegate :d1 :a 1000000)
                 (s/delegate :d2 :b 1000000)
                 (s/allocate-block 10000 {:a {:power 1 :vote :commit}
                                          :b {:power 1 :vote :absent}}))
          oa (get-in st [:validators :a :outstanding])
          ob (get-in st [:validators :b :outstanding])]
      (is (= 4900 oa) "the signer gets its own share and no more")
      (is (= 0 ob) "the absentee gets nothing")
      (is (= 5100 (:community st)) "its share went to the pool, not to :a")
      (is (= 10000 (+ oa ob (:community st))) "still conserved"))))

(deftest a-nil-vote-counts-as-participation
  (testing "it showed up and voted -- it just did not like the proposal.
            Treating dissent as absence punishes honest disagreement at
            exactly the moment a chain most needs validators to speak freely."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 0 1))
                 (s/delegate :d1 :a 1000000)
                 (s/allocate-block 1000 {:a {:power 1 :vote :nil}}))]
      (is (pos? (get-in st [:validators :a :outstanding]))))))

(deftest absence-is-priced-continuously-not-as-a-step
  (testing "Cosmos gives 50 free misses then a slash, so an operator who
            reboots under the threshold pays nothing forever. Here every
            missed block costs that block's fees."
    (let [pay (fn [votes]
                (let [st (reduce (fn [s v]
                                   (s/allocate-block s 1000 {:a {:power 1 :vote v}}))
                                 (-> (s/init)
                                     (s/create-validator :a (r/of 0 1))
                                     (s/delegate :d :a 1000000))
                                 votes)]
                  (get-in st [:validators :a :outstanding])))]
      (is (< (pay [:commit :absent :commit]) (pay [:commit :commit :commit]))
          "one missed block costs, immediately"))))

;; ============================================================================
;; Jailing and tombstoning
;; ============================================================================

(deftest sustained-absence-jails-but-does-not-slash
  (testing "jailing removes a validator that is hurting liveness. It does not
            slash, because participation-weighted rewards already charged for
            every missed block -- slashing on top charges twice for one fault,
            and the second charge lands on delegators."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
                 (s/delegate :d :a 1000000) bonded-a)
          before (get-in st [:validators :a :tokens])
          st (reduce (fn [s h] (-> s (assoc :height h) (s/record-vote :a :absent)))
                     st (range 1 200))]
      (is (get-in st [:validators :a :jailed?]) "jailed")
      (is (= before (get-in st [:validators :a :tokens])) "and NOT slashed"))))

(deftest a-participating-validator-is-never-jailed
  (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
               (s/delegate :d :a 1000000) bonded-a)
        st (reduce (fn [s h] (-> s (assoc :height h) (s/record-vote :a :commit)))
                   st (range 1 500))]
    (is (not (get-in st [:validators :a :jailed?])))))

(deftest equivocation-slashes-jails-and-tombstones-permanently
  (testing "the one fault that takes stake. Cosmos's reasoning: a fault
            detected with a DELAY can be discovered many times for one key
            compromise, so it needs a cap -- and the tombstone is the cap."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
                 (s/delegate :d :a 1000000) bonded-a)
          before (get-in st [:validators :a :tokens])
          st (s/handle-equivocation st :a 0 1 0)]
      (is (< (get-in st [:validators :a :tokens]) before) "slashed")
      (is (get-in st [:validators :a :jailed?]))
      (is (get-in st [:signing :a :tombstoned?]))
      (is (thrown? Exception (s/unjail (assoc st :time Long/MAX_VALUE) :a))
          "and can never rejoin"))))

(deftest the-same-equivocation-is-only-punished-once
  (testing "one key compromise, one punishment. Misconfigure an HSM and
            double-sign a hundred old blocks, and the tombstone caps it."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
                 (s/delegate :d :a 1000000) bonded-a
                 (s/handle-equivocation :a 0 1 0))
          after-first (get-in st [:validators :a :tokens])
          st (s/handle-equivocation st :a 0 1 0)]
      (is (= after-first (get-in st [:validators :a :tokens]))))))

(deftest evidence-older-than-the-unbonding-period-is-refused
  (testing "the stake it names has already been paid out, so a slash would
            find nothing. This is the per-item check; `validate-params`
            guarantees the windows are compatible in the first place."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
                 (s/delegate :d :a 1000000) bonded-a)
          before (get-in st [:validators :a :tokens])
          st (s/handle-equivocation st :a 0 1 (inc (get-in st [:params :max-evidence-age])))]
      (is (= before (get-in st [:validators :a :tokens])))
      (is (not (get-in st [:validators :a :jailed?]))))))

(deftest a-jailed-validator-can-return-after-its-jail-expires
  (testing "downtime is not permanent -- that is the whole difference from a
            tombstone."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1))
                 (s/delegate :d :a 1000000) bonded-a
                 (s/jail :a 5000))]
      (is (thrown? Exception (s/unjail (assoc st :time 100) :a)) "not yet")
      (let [st' (s/unjail (assoc st :time 6000) :a)]
        (is (not (get-in st' [:validators :a :jailed?])))
        (is (= :bonded (get-in st' [:validators :a :status])))))))

;; ============================================================================
;; Issuance
;; ============================================================================

(deftest issuance-defaults-to-none
  (testing "a deployment that has not chosen a monetary policy gets fee-only,
            not a rate nobody picked. Fee-only is also correct for a
            permissioned launch, where there is no security budget to
            bootstrap."
    (is (zero? (s/issuance (s/init))))))

(deftest issuance-is-data-not-a-function
  (testing "a strategy stored as a closure could not be serialised into the
            app-hash, compared between nodes, or replayed from genesis."
    (let [st (s/init (assoc s/default-params :issuance {:mode :fixed :per-block 500}))]
      (is (= 500 (s/issuance st)))
      (is (= {:mode :fixed :per-block 500} (get-in st [:params :issuance]))
          "and it round-trips as plain data"))))

(deftest a-decaying-subsidy-terminates
  (let [st (s/init (assoc s/default-params
                          :issuance {:mode :decaying :initial 1000 :period 10
                                     :numerator 1 :denominator 2}))]
    (is (= 1000 (s/issuance (assoc st :height 0))))
    (is (= 500  (s/issuance (assoc st :height 10))))
    (is (= 250  (s/issuance (assoc st :height 20))))
    (is (zero? (s/issuance (assoc st :height 1000))) "and reaches zero")))

(deftest minting-grows-recorded-supply
  (testing "crediting the pool without growing recorded supply would read as
            insolvency one block later."
    (let [st (-> (s/init (assoc s/default-params :issuance {:mode :fixed :per-block 700}))
                 s/mint)]
      (is (= 700 (:issued st)))
      (is (= 700 (:pending-issuance st))))))

;; ============================================================================
;; Active validator set
;; ============================================================================

(defn- with-power [st v tokens]
  (-> st (s/create-validator v (r/of 0 1)) (s/delegate :d v tokens)
      (assoc-in [:validators v :status] :bonded)))

(deftest the-active-set-is-ordered-deterministically
  (testing "power descending, id ascending as the tiebreak. Two nodes must not
            disagree about which of two equal-power validators is in the set --
            that disagreement IS a fork."
    (let [st (-> (s/init) (with-power :b 2000000) (with-power :a 2000000)
                 (with-power :c 5000000))
          set* (s/active-set st)]
      (is (= 5 (get set* :c)))
      (is (= 2 (get set* :a)))
      (is (= 2 (get set* :b)))
      (is (= [:c :a :b] (map first (sort-by (fn [[id p]] [(- p) (str id)]) set*)))
          "ties broken by id, not by map order"))))

(deftest a-jailed-validator-is-not-in-the-set
  (testing "jailing IS removal from the set -- it is the mechanism, not a flag
            consulted somewhere later."
    (let [st (-> (s/init) (with-power :a 2000000) (with-power :b 2000000))]
      (is (contains? (s/active-set st) :a))
      (is (not (contains? (s/active-set (s/jail st :a 999)) :a))))))

(deftest a-validator-below-one-unit-of-power-is-excluded
  (testing "integer power reduction means sub-unit stake cannot be represented
            in the set at all."
    (let [st (-> (s/init) (with-power :a 999) (with-power :b 2000000))]
      (is (not (contains? (s/active-set st) :a)))
      (is (contains? (s/active-set st) :b)))))

(deftest the-set-is-capped
  (let [st (reduce (fn [s i] (with-power s (keyword (str "v" i)) (* 1000000 (inc i))))
                   (s/init (assoc s/default-params :max-validators 3))
                   (range 10))]
    (is (= 3 (count (s/active-set st))))
    (is (= #{:v9 :v8 :v7} (set (keys (s/active-set st)))) "the top three by power")))

(deftest only-changes-are-emitted-and-a-removal-is-a-zero
  (testing "the previous set has to be persisted, or a validator that dropped
            out is indistinguishable from one that was never there and no
            removal is ever emitted."
    (let [st (-> (s/init) (with-power :a 2000000) (with-power :b 3000000))
          st (s/commit-set st)]
      (is (empty? (s/set-updates st)) "nothing changed, nothing emitted")
      (let [gone (s/jail st :a 999)]
        (is (= {:a 0} (s/set-updates gone)) "a removal is a power of zero"))
      (let [grown (s/delegate st :d2 :b 1000000)]
        (is (= {:b 4} (s/set-updates grown)) "only the validator that changed")))))

(deftest a-set-too-powerful-for-the-consensus-layer-is-refused
  (testing "`reconfig/max-total-power` is arithmetic headroom for the proposer
            priority accumulator, kept low because ClojureScript numbers are
            doubles. Discovering the overflow at scale would be a divergence
            between platforms."
    (is (thrown? Exception (s/assert-representable! {:a 100 :b 100} 150)))
    (is (map? (s/assert-representable! {:a 100 :b 100} 500)))))

;; ============================================================================
;; Regressions. Every test below failed against the code as first written.
;; ============================================================================

(deftest cannot-unbond-more-shares-than-are-held
  (testing "S1. The share count came straight from the caller and was never
            checked, so undelegating 1000x your holding produced 1000x the
            tokens -- and because the residual was NEGATIVE it matched neither
            the zero? nor the pos? branch, leaving the delegation intact as
            well. Unbounded minting from one unvalidated argument."
    (let [st (-> (chain) (s/delegate :a :v 1000) bonded)
          held (get-in st [:delegations [:a :v] :shares])]
      (is (thrown? Exception (s/undelegate st :a :v (*' held 1000))))
      (is (thrown? Exception (s/undelegate st :zz :v 1))
          "and a delegation that does not exist is a domain error, not an NPE"))))

(deftest value-is-conserved-across-many-withdrawals
  (testing "S3. Truncation dust was credited to the community pool without
            being debited from `outstanding`, so `accounted` double-counted it
            -- one unit per period, forever. The original solvency test never
            withdrew, so `accounted` equalled `issued` trivially."
    (let [st (reduce (fn [s _]
                       (-> s (s/allocate-block 1 {:v {:power 1 :vote :commit}})))
                     (-> (chain) (s/delegate :a :v 3) bonded)
                     (range 50))
          [st _] (s/withdraw-rewards st :a :v)
          check (s/check-solvency st 50)]
      (is (:solvent? check) (pr-str check))
      (is (<= (:accounted check) 50) "nothing conjured by rounding"))))

(deftest rewards-are-rescaled-by-every-slash-not-just-the-last
  (testing "S2. The reduce computed the rescaled stake and then discarded it,
            rebuilding the final segment from the original snapshot times only
            the LAST fraction. Two halvings paid as one."
    (let [st (-> (chain) (s/delegate :a :v 1000000) (s/delegate :b :v 1000000) bonded
                 (s/slash :v 0 2 (r/of 1 2))
                 (s/slash :v 0 1 (r/of 1 2))
                 (s/allocate :v 2000))
          [st ra] (s/withdraw-rewards st :a :v)
          [_ rb]  (s/withdraw-rewards st :b :v)]
      (is (= 1000 ra))
      (is (= 1000 rb) "and the second withdrawer is not starved by the first"))))

(deftest a-slash-uses-the-power-held-at-the-infraction
  (testing "S4. Recomputing power from CURRENT tokens punished stake that
            arrived after the offence -- measured as a 10x over-slash landing
            entirely on a delegator who joined later."
    (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
                 (assoc :height 10)
                 (s/delegate :b :v 9000000)
                 (assoc :height 100)
                 ;; power at the infraction was 1, not 10
                 (s/slash :v 0 1 (r/of 1 2)))]
      (is (= 9500000 (get-in st [:validators :v :tokens]))
          "half of the 1,000,000 that was actually bonded at the time"))))

(deftest a-slash-is-recorded-at-the-height-it-is-applied
  (testing "S5. Stamping the infraction height hid the slash from every
            delegation created between the offence and the evidence -- which
            is diluted by it all the same."
    (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
                 (assoc :height 100)
                 (s/slash :v 50 1 (r/of 1 2)))]
      (is (= 100 (:height (first (get-in st [:validators :v :slashes]))))))))

(deftest delegating-to-a-fully-slashed-validator-is-refused
  (testing "S6. Zero tokens with shares outstanding leaves the exchange rate
            undefined, and treating it as one-to-one revived the dead shares:
            the newcomer's stake backed them and they lost half on arrival."
    (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
                 (s/slash :v 0 1 (r/of 1 1)))]
      (is (zero? (get-in st [:validators :v :tokens])))
      (is (thrown? Exception (s/delegate st :b :v 1000000))))))

(deftest a-slash-that-burns-nothing-is-not-recorded
  (testing "S7. A zero-fraction event consumes a period while rescaling
            nothing, and amplifies any bug that reads only the last fraction."
    (let [st (-> (chain) (s/delegate :a :v 1000000) bonded
                 (s/slash :v 0 0 (r/of 1 2)))]
      (is (empty? (get-in st [:validators :v :slashes]))))))

(deftest a-commit-with-mixed-id-types-does-not-halt-the-chain
  (testing "S11. `sort-by key` throws on ids that do not mutually compare, and
            the commit map arrives off the wire."
    (let [st (-> (s/init)
                 (s/create-validator :a (r/of 0 1)) (s/delegate :d :a 1000000)
                 (s/create-validator "b" (r/of 0 1)) (s/delegate :d "b" 1000000))]
      (is (map? (s/allocate-block st 1000 {:a {:power 1 :vote :commit}
                                           "b" {:power 1 :vote :commit}}))))))

;; ============================================================================
;; The remaining review findings
;; ============================================================================

(deftest a-staked-validator-bonds-without-being-told
  (testing "there was no bonding path at all: `create-validator` produced an
            `:unbonded` validator, `delegate` never changed status, and
            consensus power is zero unless bonded -- so a freshly staked
            validator was invisible forever and every test set `:bonded` by
            hand. `potential-power` breaks the circularity."
    (let [st (-> (s/init) (s/create-validator :a (r/of 0 1)) (s/delegate :d :a 3000000))]
      (is (= :unbonded (get-in st [:validators :a :status])))
      (is (= 3 (s/potential-power st :a)) "rankable before it is bonded")
      (is (zero? (s/power st :a)) "but carries no consensus power yet")
      (let [st (s/apply-set-changes st)]
        (is (= :bonded (get-in st [:validators :a :status])))
        (is (= 3 (s/power st :a)))
        (is (= [{:id :a :power 3}] (s/consensus-updates st)))))))

(deftest leaving-the-set-goes-through-unbonding-never-straight-to-unbonded
  (testing "the window is the whole reason retroactive slashing has anything
            left to slash."
    (let [st (-> (s/init (assoc s/default-params :max-validators 1))
                 (s/create-validator :a (r/of 0 1)) (s/delegate :d :a 3000000)
                 (s/create-validator :b (r/of 0 1)) (s/delegate :d2 :b 1000000)
                 s/apply-set-changes)]
      (is (= :bonded (get-in st [:validators :a :status])))
      (is (= :unbonded (get-in st [:validators :b :status])) "b never made the cut")
      ;; b overtakes a
      (let [st (-> st (s/delegate :d3 :b 9000000) s/apply-set-changes)]
        (is (= :bonded (get-in st [:validators :b :status])))
        (is (= :unbonding (get-in st [:validators :a :status]))
            "and a leaves through unbonding")
        (is (= :unbonded (-> st
                             (assoc :time (get-in st [:validators :a :unbonding-time]))
                             s/complete-validator-unbonding
                             (get-in [:validators :a :status])))
            "reaching :unbonded only once the window elapses")))))

(deftest issuance-reaches-the-validators
  (testing "`mint` recorded `:pending-issuance` and NOTHING consumed it, so
            minted tokens inflated recorded supply and were never paid out --
            the docstring's 'issuance and fees are one stream' was true of the
            design and false of the code."
    (let [st (-> (s/init (assoc s/default-params :issuance {:mode :fixed :per-block 5000}))
                 (s/create-validator :a (r/of 0 1)) (s/delegate :d :a 1000000)
                 s/apply-set-changes
                 s/mint
                 (s/allocate-block 1000 {:a {:power 1 :vote :commit}}))]
      (is (zero? (:pending-issuance st)) "consumed, not left pending")
      (is (= 6000 (+ (get-in st [:validators :a :outstanding]) (:community st)))
          "fees AND issuance both distributed through the one path"))))

(deftest historical-records-are-collected
  (testing "the refcount was maintained everywhere and consulted nowhere, so
            `:historical` grew without bound in state the app-hash covers --
            102 entries after 100 withdrawals."
    (let [st (reduce (fn [s _]
                       (let [s (s/allocate s :v 100)]
                         (first (s/withdraw-rewards s :a :v))))
                     (-> (chain) (s/delegate :a :v 1000000))
                     (range 100))]
      (is (< (count (get-in st [:validators :v :historical])) 10)
          (str "historical entries: "
               (count (get-in st [:validators :v :historical]))))
      (is (contains? (get-in st [:validators :v :historical]) 0)
          "period 0 is kept: it is the base of every cumulative ratio"))))
