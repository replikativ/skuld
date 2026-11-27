(ns skuld.ledger.cluster-test
  "The cluster, run for real, as a test.

  Tagged `^:integration` because it binds ports and asserts progress against a
  wall clock, so it is the one to skip when a machine is loaded. The `:test`
  alias does NOT exclude it -- `clj -M:test` runs the real network, which is
  the point: a consensus ledger whose socket path is optional in CI is a
  consensus ledger whose socket path rots."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!! timeout]]
            [skuld.ledger.cluster :as cluster]
            [skuld.ledger.datahike :as ledger]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.validator :as validator]))

(deftest socket-proposal-binds-the-fact-and-enforces-the-demo-schema
  (let [seal #(assoc % :id (tm/content-id %))
        proposal (seal {:tx-data [{:name "tx-1" :seq 1}]})]
    (is (cluster/valid-proposal? proposal))
    (is (false? (cluster/valid-proposal? (assoc proposal :tx-data [{:name "tx-2" :seq 2}]))))
    (is (false? (cluster/valid-proposal? (seal (assoc proposal :validator-updates [])))))
    (is (false? (cluster/valid-proposal? (seal {:tx-data [{:name "other" :seq 1}]}))))))

(defn- await-height [ledgers ids height]
  (let [deadline (+ (System/nanoTime) 30000000000)]
    (loop []
      (cond
        (every? #(>= (count (ledger/marks (get @ledgers %))) height) ids) true
        (> (System/nanoTime) deadline) false
        :else (do (<!! (timeout 50)) (recur))))))

(deftest ^:integration four-databases-stay-identical-under-consensus-over-sockets
  (testing "the end the rest of this was built for, in the configuration that
            has no simulator in it anywhere

           Four validators, each with its OWN file-backed datahike database,
           talking Tendermint over kabel websockets with real Ed25519
           identities and wall-clock timers. Nothing coordinates the four
           databases. If they agree it is because consensus made them agree.

           It is also the first configuration in which a BFT algorithm's topic
           vocabulary goes through the real pubsub registration path -- the
           kabel tests run round-robin, and the conformance suite runs
           Tendermint over the in-process router.

           ORDER is asserted, not content. Sorting by transaction entity id
           recovers the sequence each node actually applied, and set equality
           would pass for four databases that agree on what happened and
           disagree on when."
    (let [dir (str "/tmp/urd-cluster-test-" (random-uuid))
          c (cluster/start! {:n 4 :dir dir :base-port 47800})]
      (try
        (let [ids (:ids c)
              peer (last ids)
              live (vec (butlast ids))
              height #(count (ledger/marks (get @(:ledgers c) %)))]
          (is (await-height (:ledgers c) ids 21))
          (let [before (height peer)]
            (cluster/crash! c peer)
            (is (await-height (:ledgers c) live (+ before 5))
                "the remaining quorum advances with one validator offline")
            (let [target (+ 2 (apply min (map height live)))
                  restarted (cluster/restart! c peer)]
              (is (await-height (:ledgers c) ids target)
                  "the reopened validator applies the missing suffix and a fresh decision")
              (let [st (validator/get-state restarted)
                    h (dec before)
                    cert (get (:certificates st) h)
                    vid (get-in st [:decisions h :id])]
                (is (some? cert) "the pre-restart commit certificate survives")
                (is (tm/valid-certificate? st cert h vid))
                (is (every? #(contains? (ledger/marks %) vid) (vals @(:ledgers c)))
                    "each database recorded the vertex covered by the certificate")))))
        (let [snaps (cluster/snapshot @(:ledgers c))
              seqs (vals snaps)
              common (apply min (map count seqs))]
          (is (< 20 common)
              (str "the cluster must actually get somewhere -- "
                   (pr-str (map count seqs))))
          (is (nil? (first (filter (fn [i] (apply not= (map #(nth % i) seqs)))
                                   (range common))))
              "and every database holds the same transactions in the same order")
          (is (pos? (:n @(:costs c)))
              "with every committed transaction priced against the database it
               landed in"))
        (finally (cluster/stop! c))))))
