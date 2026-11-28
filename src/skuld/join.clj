(ns skuld.join
  "Stake-derived Tendermint identities and verified bootstrap from a chain's trusted genesis."
  (:require [clojure.core.async :refer [<!!]]
            [skuld.consensus :as consensus]
            [skuld.block :as block]
            [urd.crypto :as crypto]
            [skuld.wire :as wire]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.consensus.attest :as attest]
            [urd.consensus.proposer :as proposer]
            [urd.consensus.reconfig :as reconfig]
            [urd.consensus.store :as store]))

(defn proposal-frames
  "Decode the canonical base64url envelope vector used in permissionless proposals."
  [{:keys [txs]}]
  (when-not (and (vector? txs) (<= (count txs) block/max-envelopes))
    (throw (ex-info "Invalid transaction vector" {})))
  (loop [items (seq txs) frames [] remaining block/max-block-bytes]
    (if (seq items)
      (let [item (first items)
            limit (min remaining wire/max-envelope-bytes)]
        (when-not (and (string? item) (pos? (count item)) (<= (count item) (quot (+ (* 4 limit) 2) 3)))
          (throw (ex-info "Invalid encoded envelope length" {})))
        (let [frame (crypto/base64->bytes item)
              n (alength frame)]
          (when-not (and (<= n limit) (= item (crypto/bytes->base64 frame)))
            (throw (ex-info "Invalid encoded envelope" {})))
          (recur (next items) (conj frames frame) (- remaining n))))
      frames)))

(defn node-options
  "Build transport and vote authentication from this replica's finalized stake.
   driver is an atom holding the output of consensus/driver and consensus/apply!.
   genesis-powers comes from the independently pinned chain genesis. Supply a
   durable private WAL, a network, and the application's proposal/finalize handlers."
  [driver genesis-powers peer private-key valid-payload?]
  (when-not (and (get-in @driver [:policy :require-consensus-key?])
                 (seq genesis-powers) (seq (:consensus-keys @driver))
                 (or (pos? (:height @driver)) (= genesis-powers (:announced-powers @driver))))
    (throw (ex-info "Permissionless validators require keyed stake and a trusted genesis" {})))
  (let [keys-view (reify
                    clojure.lang.ILookup
                    (valAt [_ k] (get (:consensus-keys @driver) k))
                    (valAt [_ k fallback] (get (:consensus-keys @driver) k fallback))
                    clojure.lang.Seqable
                    (seq [_] (seq (:consensus-keys @driver))))
        credentials {:chain (get-in @driver [:policy :chain]) :peer-id peer
                     :private-key private-key :public-keys keys-view}
        valid? (fn [v]
                 (try
                   (proposal-frames v)
                   (valid-payload? v)
                   (catch Exception _ false)))
        checks (consensus/tendermint-options #(deref driver) valid?)]
    (merge (attest/attestations credentials)
           checks
           {:valid-fn (every-pred valid? tm/valid-content-id?)
            :valid-at-height? (fn [h proposal]
                                (and (= h (:height proposal))
                                     (seq (:announced-powers @driver))
                                     (<= (reduce +' 0 (vals (:announced-powers @driver))) reconfig/max-total-power)
                                     ((:valid-at-height? checks) h proposal)))}
           {:node (tm/make) :auth credentials :peer-id peer
            :validators (vec (sort (keys genesis-powers))) :powers genesis-powers
            :validator-set genesis-powers :delivered-through #(:height @driver)})))

(def max-history-bytes (* 8 1024 1024))

(defn http-history
  "Read archived CBOR {proposal, certificate} records from base-url/<height>.
   The URL locates data. bootstrap! authenticates its contents."
  [base-url]
  (fn [height]
    (let [url (.toURL (java.net.URI. (str base-url "/" height)))
          ^java.net.HttpURLConnection conn (.openConnection url)]
      (try
        (.setConnectTimeout conn 5000)
        (.setReadTimeout conn 10000)
        (.setInstanceFollowRedirects conn false)
        (when-not (= 200 (.getResponseCode conn))
          (throw (ex-info "Unavailable history record" {:height height :status (.getResponseCode conn)})))
        (with-open [in (.getInputStream conn)]
          (wire/decode-frame (wire/read-frame in max-history-bytes) max-history-bytes))
        (finally (.disconnect conn))))))

(defn- checked [value]
  (if (instance? Throwable value) (throw value) value))

(defn history-digest
  "Extend a public checkpoint over ordered finalized proposal IDs. Start with nil."
  [chain previous {:keys [height id]}]
  (tm/content-id {:kind :skuld/certified-history :chain chain :previous previous
                  :height height :proposal-id id}))

(defn bootstrap!
  "Replay up to a trusted {:cursor n :digest hex} checkpoint into an exclusive fresh genesis
   ledger and unused WAL. fetch returns {:proposal ... :certificate ...} by height.
   apply! is the same finalized-proposal handler used live and advances driver.
   Use disposable staging for both stores until this returns. Never bootstrap
   a key previously used to vote from an empty WAL."
  [driver wal options {:keys [cursor digest]} fetch apply!]
  (let [{:keys [writes durable]} (checked (<!! (store/restore wal)))
        genesis (:powers options)]
    (when-not (and (pos-int? cursor) (string? digest) (re-matches #"[a-f0-9]{64}" digest)
                   (zero? (:height @driver)) (empty? writes) (empty? durable)
                   (= genesis (:announced-powers @driver)))
      (throw (ex-info "Bootstrap requires fresh stores and matching genesis powers" {})))
    (loop [h 0 previous nil cfg {:powers genesis :validators (:validators options)
                    :priorities (proposer/initial-priorities (:validators options))}]
      (let [{:keys [proposal certificate]} (fetch h)
            verifier (assoc cfg :verify-vote (:verify-vote options) :membership tm/power-weighted-bft)]
        (when-not (and (= h (:height @driver)) ((:valid-fn options) proposal)
                       ((:valid-at-height? options) h proposal)
                       (map? (:votes certificate))
                       (<= (count (:votes certificate)) (count (:validators cfg)))
                       (tm/valid-certificate? verifier certificate h (:id proposal)))
          (throw (ex-info "Invalid certified history" {:height h})))
        (let [history (history-digest (get-in @driver [:policy :chain]) previous proposal)
              complete? (= cursor (inc h))
              next-cfg (if (seq (:validator-updates proposal))
                         (reconfig/apply-updates cfg (:validator-updates proposal)) cfg)]
          (when (:error next-cfg) (throw (ex-info "Invalid committee transition" {:height h})))
          (when (and complete? (not= digest history))
            (throw (ex-info "History differs from trusted checkpoint" {:height h})))
          (apply! proposal)
          (when-not (= (inc h) (:height @driver))
            (throw (ex-info "Application failed to advance bootstrap cursor" {:height h})))
          (if complete?
            (do
              (checked (<!! (store/write! wal {:durable? true
                                               :writes (assoc next-cfg :decided-through h :post-activation? true
                                                              :decisions {h proposal} :certificates {h certificate})})))
              cursor)
            (recur (inc h) history (update next-cfg :priorities proposer/advance (:powers next-cfg)))))))))
