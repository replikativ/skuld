(ns skuld.network-test
  "Three validators, three JVMs, one question: do they agree?

  ## Why this spawns processes

  Everything else in this repository tests a pure function or one database in
  one JVM. This cannot, because the property is precisely about state a JVM
  shares and separate validators do not.

  The concrete hazard is documented in `urd.gas.replica`: datahike's plan
  cache and query-result cache are namespace-level, so two histories in one
  process contaminate each other and agree for the wrong reason. That produced
  a false negative twice while the gas work was being written -- the second
  time after the trap was already known and written down.

  The general hazard is broader. A memoised value, a `defonce`, iteration
  order over a mutable structure, anything held outside the database: all of
  it is shared between two in-process replicas and therefore cannot make them
  differ. A second JVM is the only arrangement in which a divergence has room
  to appear at all.

  ## Modest by design

  Three validators at 256MB, run one after another rather than in parallel.
  The point is agreement, not throughput, and a determinism test that needs a
  large machine is a test that stops being run."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [clojure.edn :as edn]
            [clojure.java.shell :refer [sh]]
            [clojure.string :as str]
            [org.replikativ.geheimnis.sign :as sign]
            [skuld.validator :as validator]))

(def ^:private heap "-J-Xmx256m")

(defn- run-validator
  "One validator, in a FRESH JVM, replaying `blocks` from the shared genesis."
  [blocks alice bob]
  (let [{:keys [out exit err]}
        (sh "clojure" heap "-M" "-m" "skuld.validator"
            (str blocks) alice bob
            :dir (System/getProperty "user.dir"))]
    (when-not (zero? exit)
      (throw (ex-info "validator failed"
                      {:exit exit :err (apply str (take-last 1200 err))})))
    (if-let [line (->> (str/split-lines out)
                       (filter #(str/starts-with? % "VALIDATOR "))
                       first)]
      (edn/read-string (subs line (count "VALIDATOR ")))
      (throw (ex-info "validator printed no result"
                      {:out (apply str (take-last 1200 out))})))))

(deftest ^:integration three-validators-in-three-jvms-reach-the-same-state
  (testing "the property the whole system exists for. Each validator builds
            its own database from genesis, replays the same five blocks, and
            must arrive at the same stake state and the same datoms.

            The blocks are not uniform: one validator is absent every third
            block, so participation-weighted rewards, liveness tracking and
            the community pool are all exercised rather than merely present."
    (let [alice (validator/encode-kp (validator/new-identity))
          bob   (validator/encode-kp (validator/new-identity))
          rs (mapv (fn [_] (run-validator 5 alice bob)) (range 3))]

      (testing "the precondition -- validators that did different WORK would
                agree or disagree for reasons that have nothing to do with
                determinism, and this is the easiest such test to write by
                accident"
        (is (apply = (map :datoms rs)) (str "datom counts: " (mapv :datoms rs)))
        (is (pos? (:datoms (first rs))))
        (is (= 5 (:blocks (first rs)))))

      (testing "identical state"
        (is (apply = (map :db-digest rs))
            (str "database digests diverged: " (mapv :db-digest rs)))
        (is (apply = (map :stake-digest rs))
            (str "stake digests diverged: " (mapv :stake-digest rs))))

      (testing "and the economics actually ran"
        (let [{:keys [alice-balance v1-outstanding v2-outstanding community]} (first rs)]
          (is (< alice-balance 50000000) "transactions were paid for")
          (is (pos? v1-outstanding) "the always-present validator earned")
          (is (pos? community)
              "and the absent validator's share reached the community pool")
          (is (apply = (map :v2-outstanding rs))
              "including the part that depends on who was absent when"))))))
