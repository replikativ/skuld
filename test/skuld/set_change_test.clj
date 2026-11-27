(ns skuld.set-change-test
  "A stake change becoming a validator set change, through a running cluster.

  Everything either side of this is tested elsewhere: `stake_test` proves that
  sustained absence jails, `membership_test` proves that a cluster handed
  updates reconfigures. Neither could catch the two being unconnected, which
  they were -- `apply-block` computed `:updates` and returned them to a caller
  that dropped them on the floor.

  ## Why the simulator and not three JVMs

  `skuld.network-test` spawns processes because its property is DETERMINISM,
  and shared in-process state is exactly what would make two replicas agree for
  the wrong reason. The property here is different: does a set change propagate
  and does the cluster keep deciding afterwards. That needs many rounds of a
  real protocol under a real message schedule, which the simulator gives
  deterministically, in memory, in seconds.

  ## The trigger is liveness, because it needs no sender

  A validator that stops voting is jailed by the ledger, jailing removes it
  from `active-set`, and that is a set change with no transaction in it at all.
  That makes it the cleanest trigger to test the wire with: nothing here has to
  sign anything.

  Staking intents are the other trigger and reach the same code -- see
  `skuld.staking-test`, which drives `:create-validator` and `:delegate`
  through signed transactions."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [urd.consensus.sim :as sim]
            [urd.consensus.algorithms.round-robin :as rr]
            [urd.consensus.algorithms.tendermint :as tm]
            [skuld.ledger.account :as account]
            [skuld.ledger.rational :as r]
            [skuld.ledger.stake :as stake]
            [skuld.block :as block]
            [skuld.consensus :as mc]))

(def ^:private validators [:v1 :v2 :v3])

(def ^:private params
  "A short liveness window so jailing happens in tens of blocks rather than
  hundreds. The DEFAULT is 100 blocks at half participation, which is a sound
  production value and a poor test one -- the property is the same at either
  size, and a test that needs 250 rounds to show it is a test that gets
  deleted."
  (assoc stake/default-params
         :liveness {:signed-blocks-window 8
                    :min-signed-per-window (r/of 1 2)
                    :downtime-jail-duration 600000}))

(defn- conn!
  "A fresh in-memory database with the ledger schema and a genesis stake set."
  []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}]
    (d/create-database cfg)
    (let [c (d/connect cfg)]
      (d/transact c account/schema)
      (d/transact c block/schema)
      (let [st (-> (stake/init params)
                   (stake/create-validator :v1 (r/of 1 10))
                   (stake/delegate :self1 :v1 5000000)
                   (stake/create-validator :v2 (r/of 1 10))
                   (stake/delegate :self2 :v2 3000000)
                   (stake/create-validator :v3 (r/of 1 10))
                   (stake/delegate :self3 :v3 3000000)
                   stake/apply-set-changes
                   ;; Adopt the genesis set as the baseline, or the first block
                   ;; reports every validator as a joiner.
                   stake/commit-set)]
        (d/transact c (block/save-stake-tx-data @c st 0)))
      c)))

(defn- commit-for
  "A commit where every validator votes except `absent`."
  [absent]
  (into {} (map (fn [v] [v {:power 1 :vote (if (= v absent) :absent :commit)}]))
        validators))

(defn- run
  "Drive a cluster, applying each node's committed blocks to its OWN ledger.

  This is the ABCI shape: consensus decides, every node applies, every node
  computes the same updates, and each attaches its own to the next value it
  proposes. Nobody takes another node's word for what the set should be."
  [algorithm absent ticks]
  (let [drivers (atom (into {} (map (fn [v] [v (mc/driver (conn!) {:chain :urd-net
                                                                   :stake-params params})]))
                            validators))
        applied (atom (zipmap validators (repeat 0)))
        tendermint? (= algorithm :tendermint)
        nodes (zipmap validators (repeatedly #(if tendermint?
                                                (tm/make)
                                                (rr/create (zipmap validators (repeat nil))))))
        powers (stake/active-set (block/load-stake @(get-in @drivers [:v1 :conn]) params))
        opts (if tendermint?
               {:valid-fn tm/valid-content-id? :powers powers}
               (rr/test-attestations))
        proposal (mc/value-fn drivers (fn [sim peer _]
                                       {:snapshot-id (str "b-" (:tick sim) "-" (name peer))}))
        s0 (sim/make
            {:seed 7 :nodes nodes
             :node-config (into {} (map (fn [v] [v (merge opts {:peer-id v
                                                                :validators validators})]))
                                validators)
             :config {:value-fn (if tendermint?
                                  (fn [sim peer ctx]
                                    (let [v (proposal sim peer ctx)]
                                      (assoc v :id (tm/content-id v))))
                                  proposal)}})]
    (loop [s s0 t 0]
      (if (>= t ticks)
        {:sim s :drivers @drivers}
        (let [s' (sim/advance s)]
          (doseq [v validators]
            (let [committed (sim/committed s' v)
                  seen (get @applied v)]
              (when (> (count committed) seen)
                (doseq [_ (drop seen committed)]
                  (let [d (get @drivers v)
                        h (inc (:height (block/load-stake @(:conn d) params)))
                        [d' _] (mc/apply! d {:height h :time (* h 1000)
                                             :commit (commit-for absent)
                                             :txs []})]
                    (swap! drivers assoc v d')))
                (swap! applied assoc v (count committed)))))
          (recur s' (inc t)))))))

(deftest an-absent-validator-is-removed-from-the-consensus-set
  (testing "the whole wire, end to end: :v3 stops voting, every node's LEDGER
            jails it, that becomes a validator update, the update rides on a
            proposal, and consensus reindexes the set."
    (let [{:keys [sim drivers]} (run :round-robin :v3 400)
          set-of  (fn [v] (set (keys (:validator-set (sim/node-state sim v)))))
          stake-of (fn [v] (block/load-stake @(:conn (get drivers v)) params))]

      (testing "the ledger jailed it, on every node independently"
        (doseq [v validators]
          (is (get-in (stake-of v) [:validators :v3 :jailed?])
              (str v " should have jailed :v3"))
          (is (= #{:v1 :v2} (set (keys (stake/active-set (stake-of v)))))
              (str v "'s active set"))))

      (testing "and CONSENSUS reindexed, which is the half that was missing"
        (doseq [v validators]
          (is (= #{:v1 :v2} (set-of v))
              (str v "'s consensus validator set still contains :v3"))))

      (testing "and the change was announced ONCE, not re-announced forever.
                `consensus-updates` is a diff against the last committed set
                and `apply!` REPLACES `:pending` rather than accumulating, so
                once the removal has landed there is nothing left to say."
        (doseq [v validators]
          (is (empty? (:pending (get drivers v)))
              (str v " is still proposing the same set change"))))

      (testing "the cluster is still deciding afterwards. A reconfiguration
                that stopped the chain would pass every assertion above and be
                useless -- and round-robin is the algorithm most exposed to
                this, since its proposer is (mod height (count validators)) and
                a set change reindexes that rotation."
        (is (< 20 (:height (sim/node-state sim :v1))))
        (is (apply = (map #(:height (sim/node-state sim %)) validators))
            "and all at the same height")))))

(deftest a-participating-cluster-emits-no-updates
  (testing "the control. If updates were emitted every block regardless, the
            test above would pass for the wrong reason -- and `:pending` is
            REPLACED each block precisely so a set change is not re-announced
            forever."
    (let [{:keys [sim drivers]} (run :round-robin nil 200)]
      (doseq [v validators]
        (is (empty? (:pending (get drivers v)))
            (str v " proposed a set change with nothing to change"))
        (is (= #{:v1 :v2 :v3} (set (keys (:validator-set (sim/node-state sim v)))))))
      (is (< 20 (:height (sim/node-state sim :v1))) "and it still made progress"))))

(deftest only-ledger-derived-updates-enter-a-proposal
  (let [payload {:snapshot-id :block :validator-updates [{:id :other :power 9}]}
        removal [{:id :v3 :power 0}]]
    (is (not (contains? (mc/value {:pending []} payload) :validator-updates)))
    (is (= removal (:validator-updates (mc/value {:pending removal} payload))))))

(deftest tendermint-activates-the-ledgers-removal-and-continues
  (let [{:keys [sim drivers]} (run :tendermint :v3 350)]
    (doseq [peer [:v1 :v2]]
      (let [decisions (sim/committed sim peer)
            changes (filter (comp seq :validator-updates) decisions)
            st (sim/node-state sim peer)
            ledger-set (stake/active-set (block/load-stake @(get-in drivers [peer :conn]) params))]
        (is (= #{:v1 :v2} (set (keys ledger-set))))
        (is (= ledger-set (:powers st)))
        (is (= [[{:id :v3 :power 0}]] (mapv :validator-updates changes)))
        (is (every? tm/valid-content-id? decisions))
        (is (< (.indexOf decisions (first changes)) (dec (count decisions)))
            "the remaining validators decide again after activating the update")))
    (is (sim/agreement? sim))))
