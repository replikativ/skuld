(ns skuld.validator-keys
  "Stake records bind an independent Ed25519 envelope key and a composite vote key."
  (:require [clojure.core.async :refer [<!!]]
            [org.replikativ.geheimnis.codec :as codec]
            [org.replikativ.geheimnis.composite-sign :as composite]
            [org.replikativ.geheimnis.sign :as ed]
            [urd.consensus.auth :as auth])
  (:import [java.util Arrays]))

(def public-size (+ composite/public-key-size 32))
(def private-size (+ composite/private-key-size 32))
(def proof-size (+ composite/signature-size 64))

(defn- split-key [key size pivot]
  (when-not (and (bytes? key) (= size (alength ^bytes key)))
    (throw (ex-info "Malformed validator credential" {:expected size})))
  {:vote (codec/sub-bytes key pivot)
   :envelope (Arrays/copyOfRange ^bytes key (int pivot) (int size))})

(defn public-keys [key] (split-key key public-size composite/public-key-size))
(defn private-keys [key] (split-key key private-size composite/private-key-size))

(defn- await! [channel]
  (let [value (<!! channel)]
    (when (instance? Throwable value) (throw value))
    value))

(defn generate-keypair []
  (let [vote (composite/generate-keypair-sync)
        envelope (await! (auth/generate-keypair))]
    {:private (codec/concat-bytes [(:private vote) (:private envelope)])
     :public (codec/concat-bytes [(:public vote) (:public envelope)])}))

(defn prove [private message]
  (let [{:keys [vote envelope]} (private-keys private)]
    (codec/concat-bytes [(composite/sign-sync vote message)
                         (await! (ed/sign envelope message))])))

(defn verify-proof [public message proof]
  (let [{:keys [vote envelope]} (public-keys public)
        parts (split-key proof proof-size composite/signature-size)]
    (and (true? (await! (ed/verify envelope message (:envelope parts))))
         (composite/verify-sync vote message (:vote parts)))))

(defn credentials
  "Build Urd's independent vote and envelope credentials from a live key map."
  [chain peer private current-keys]
  (let [private (private-keys private)]
    (into {}
          (for [purpose [:vote :envelope]]
            [purpose {:chain chain :peer-id peer :private-key (get private purpose)
                      :public-keys
                      (reify
                        clojure.lang.ILookup
                        (valAt [_ key] (some-> (get (current-keys) key) public-keys purpose))
                        (valAt [_ key fallback]
                          (if-let [value (get (current-keys) key)]
                            (get (public-keys value) purpose)
                            fallback))
                        clojure.lang.Seqable
                        (seq [_]
                          (seq (map (fn [[id key]] [id (get (public-keys key) purpose)])
                                    (current-keys)))))}]))))
