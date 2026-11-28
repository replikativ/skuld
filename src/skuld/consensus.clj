(ns skuld.consensus
  "The seam between the ledger and consensus: where a stake change becomes a
  validator set change.

  Both halves of this existed and were tested, and they were not connected.
  `apply-block` computed `:updates` -- `stake/consensus-updates`, the deltas
  the consensus layer is told about -- and returned them to a caller that threw
  them away. On the other side, `round-robin/activate-updates` and
  `tendermint/activate-updates` read `:validator-updates` off a finalized
  proposal and reindex the set. Nothing carried the first to the second, so a
  validator could be jailed by the ledger and go on proposing forever.

  ## Trigger and activation are different moments

  This is the whole design, and it is Cosmos's:

      block N applied  ->  updates produced   (the TRIGGER)
      value proposed   ->  updates ride along
      value decided    ->  updates activated  (the ACTIVATION)

  The updates a block produces are attached to the NEXT value this node
  proposes, not applied when they are computed. Applying them at computation
  time would change the set on a block that consensus has not decided yet, and
  a node that reorganised would have reconfigured on a proposal that never
  happened.

  `stake/consensus-updates` says the same thing from its end: the updates are
  the trigger, consensus applies them when the value is decided.

  ## Why the pending set is per-node state and not a broadcast

  Every node applies every decided block and computes the updates for itself.
  They agree because `apply-block` is deterministic, which is the property the
  three-JVM test in `skuld.network-test` exists to establish. A node does not
  take another node's word for what the set should become -- that would make
  the validator set a thing a proposer could assert rather than a thing the
  chain computes, and `round-robin/activate-updates` explains at length why
  nodes disagreeing about the set at a height breaks its safety argument
  outright.

  So `:pending` is carried, not sent. The only thing that crosses the network
  is the proposed value, and it crosses as evidence of what the proposer's
  ledger computed -- which every other node then checks by computing the same
  thing.

  ## What this namespace deliberately does not do

  This namespace carries updates; it does not decide what causes them. Two
  triggers reach it.

  STAKING INTENTS. `skuld.staking` admits `:create-validator`, `:delegate` and
  `:undelegate` as ordinary signed transactions, and `block/apply-block`
  applies them before set changes are computed.

  LIVENESS. A validator that stops voting is jailed by `stake/record-vote`,
  jailing removes it from `active-set`, and that is a set change with no
  transaction in it at all. `skuld.set-change-test` drives that path end to end
  through a simulated cluster, because it is the one trigger that needs no
  sender."
  (:require [skuld.block :as block]
            [urd.crypto :as crypto]
            [skuld.ledger.stake :as stake]
            [urd.consensus.node :as node]
            [urd.consensus.algorithms.tendermint :as tm]))

(defn- with-committee [driver state]
  (if (get-in driver [:policy :require-consensus-key?])
    (let [;; Keep departing keys through the proposal that activates removal.
          ids (into (set (keys (:last-set state))) (map :id (:last-validator-updates state)))
          keys-by-id (into {} (for [id ids]
                                (let [key (get-in state [:validators id :consensus-key])]
                                  (when-not key (throw (ex-info "Missing registered consensus key" {:id id})))
                                  [id (crypto/base64->bytes key)])))]
      (assoc driver :announced-powers (:last-set state) :consensus-keys keys-by-id))
    driver))

(defn driver
  "A node's ledger-side state: its connection, its policy, and the updates its
  last applied block produced.

  `:pending` starts empty. A genesis set is not an update -- there is no
  previous set to diff against, and `stake/commit-set` adopts the genesis set
  as the baseline precisely so that the first block emits nothing."
  [conn policy]
  (let [{:keys [height last-validator-updates] :as state}
        (block/load-stake @conn (:stake-params policy stake/default-params))]
    (when (and (pos? height) (nil? last-validator-updates))
      (throw (ex-info "Restore height-matched validator updates before reopening this ledger"
                      {:height height})))
    (with-committee {:conn conn :policy policy :height height :pending (vec last-validator-updates)} state)))

(defn apply!
  "Apply `block` and carry forward whatever validator updates it produced.

  Returns `[driver' result]`, where `result` is `apply-block`'s own map. The
  driver is returned rather than mutated so that a caller replaying blocks --
  which `skuld.validator` does, in a fresh JVM, to check determinism -- gets
  the same answer from the same inputs.

  `:pending` is REPLACED, not accumulated. `consensus-updates` is a diff
  against the last committed set, so a block that produces no change produces
  an empty vector, and appending would re-announce a set change every block
  until something else happened."
  [{:keys [conn policy] :as d} block]
  (let [result (block/apply-block conn policy block)]
    [(with-committee (assoc d :height (:height block) :pending (get-in result [:stake :last-validator-updates])) (:stake result))
     result]))

(defn value
  "The value to propose: `payload` plus any pending validator updates.

  Only the ledger supplies `:validator-updates`. Compute a Tendermint content
  ID after this function returns so the digest covers the final updates.

  `:validator-updates` is attached only when there are some. An empty vector
  would be harmless -- every `activate-updates` guards with `seq` -- but it
  would also appear in the app-hash of every block, and a field that is
  present-but-empty in almost every block is one a reader learns to skip."
  [{:keys [pending]} payload]
  (cond-> (dissoc payload :validator-updates)
    (seq pending) (assoc :validator-updates pending)))

(defn tendermint-options
  "Build a validator's proposal checks. local-driver reads the driver for this
  validator. application-valid? checks the application's block payload."
  [local-driver application-valid?]
  (when-not (:height-aware-validation? (node/capabilities (tm/make)))
    (throw (ex-info "Skuld stake validation requires height-aware Urd Tendermint" {})))
  {:valid-fn (every-pred #(block/transactions-fit? (:txs %)) tm/valid-content-id? application-valid?)
   :valid-at-height?
   (fn [h proposal]
     (let [{:keys [height pending]} (local-driver)
           claimed (:validator-updates proposal)]
       (and (= h height)
            (if (seq pending)
              (and (vector? claimed) (= (count claimed) (count pending))
                   (= (set claimed) (set pending)))
              (not (contains? proposal :validator-updates))))))})

(defn value-fn
  "A `:value-fn` for `urd.consensus.sim`, over an atom of `{peer-id driver}`.

  The simulator answers a node's `:request-value` effect through this hook, so
  it is the whole of what a proposer contributes. `payload-fn` builds whatever
  the application wants decided -- a snapshot id, an app-hash, a transaction
  batch -- and this adds the set changes that node's own ledger computed.

  An atom because the drivers advance as blocks are applied and the simulator
  itself is a pure value; the alternative is threading a ledger through
  `sim/advance`, which would mean the simulator knowing what a ledger is."
  [drivers payload-fn]
  (fn [sim peer-id ctx]
    (value (get @drivers peer-id) (payload-fn sim peer-id ctx))))
