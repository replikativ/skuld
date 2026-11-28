(ns skuld.gateway
  "Durable transaction ingress and certified history for one local replica.
   Open a dedicated store once per process. The validator calls publish! in
   finalized height order while the signing committee is still available."
  (:require [clojure.core.async :refer [<!!]]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.consensus.attest :as attest]
            [konserve.core :as k]
            [konserve.filestore :as fs]
            [skuld.block :as block]
            [skuld.join :as join]
            [skuld.wire :as wire]
            [urd.consensus.algorithms.tendermint :as tm]
            [urd.crypto :as crypto])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net InetSocketAddress]))

(def ^:private sync-opts {:sync? true})

(defn open! [dir chain]
  (let [store (fs/connect-fs-store dir :opts sync-opts)
        head (k/get store :head nil sync-opts)]
    (if head
      (when-not (= chain (:chain head))
        (throw (ex-info "Gateway store belongs to another chain" {})))
      (k/assoc store :head {:chain chain :cursor 0 :digest nil :queue []} sync-opts))
    store))

(defn- head [store] (k/get store :head nil sync-opts))

(defn checkpoint [store] (select-keys (head store) [:cursor :digest]))

(defn- enqueue! [store frame admit?]
  (let [[env err] (wire/decode-envelope frame)]
    (if (or err (not (admit? env)))
      400
      (locking store
        (let [{:keys [queue] :as state} (head store)
              item (crypto/bytes->base64 frame)]
          (cond
            (not= (:chain state) (:chain env)) 400
            (some #{item} queue) 202
            (or (>= (count queue) 128)
                (> (+ (count item) (reduce + 0 (map count queue))) (* 8 1024 1024))) 429
            :else (do (k/assoc store :head (update state :queue conj item) sync-opts) 202)))))))

(defn batch
  "Peek at the FIFO prefix that fits one block. Entries survive proposal retries."
  [store]
  (loop [items (seq (:queue (head store))) out [] size 0]
    (if (and items (< (count out) block/max-envelopes))
      (let [item (first items)
            next-size (+ size (quot (* 3 (count item)) 4))]
        (if (<= next-size block/max-block-bytes)
          (recur (next items) (conj out item) next-size)
          out))
      out)))

(defn committee-verifier
  "Snapshot the powers and public keys for an upcoming height before its proposal is applied."
  [driver powers]
  (let [pubkeys (:consensus-keys driver)
        chain (get-in driver [:policy :chain])]
    (when-not (and chain (seq powers) (every? pubkeys (keys powers)))
      (throw (ex-info "Incomplete archive verification committee" {})))
    {:powers powers :validators (vec (keys powers)) :membership tm/power-weighted-bft
     :verify-vote (fn [voter payload sig]
                    (true? (<!! (sign/verify (get pubkeys voter)
                                             (attest/vote-bytes chain voter payload) sig))))}))

(defn publish!
  "Append a decision from a locally following validator. verifier is the Urd
   state for the committee that signed this height. Retrying is idempotent."
  [store verifier {:keys [proposal certificate] :as record}]
  (let [{:keys [height id txs]} proposal]
    (locking store
      (let [{:keys [chain cursor digest queue] :as state} (head store)
            key [:history height]]
        (cond
          (not (nat-int? height)) (throw (ex-info "Invalid archive height" {}))
          (< height cursor)
          (when-not (= id (get-in (k/get store key nil sync-opts) [:proposal :id]))
            (throw (ex-info "Conflicting archived decision" {:height height})))
          (and (= height cursor) (tm/valid-content-id? proposal)
               (tm/valid-certificate? verifier certificate height id))
          (let [included (set txs)]
            (when (> (alength (wire/encode-envelope record)) join/max-history-bytes)
              (throw (ex-info "Archive record exceeds wire limit" {:height height})))
            ;; Publish the head only after the immutable record is durable.
            (k/assoc store key record sync-opts)
            (k/assoc store :head
                     (assoc state :cursor (inc height) :digest (join/history-digest chain digest proposal)
                            :queue (into [] (remove included) queue)) sync-opts))
          :else (throw (ex-info "Missing height or invalid certificate" {:height height :cursor cursor})))))))

(defn serve!
  "Serve signed CBOR submission, history and checkpoints. admit? checks the
   envelope against local ingress policy. Bind behind a TLS reverse proxy."
  [store host port admit?]
  (let [server (HttpServer/create (InetSocketAddress. host (int port)) 32)]
    (.createContext server "/"
      (reify HttpHandler
        (handle [_ req]
          (try
            (let [path (.getPath (.getRequestURI req))
                  method (.getRequestMethod req)
                  [status body]
                  (cond
                    (and (= method "POST") (= path "/transactions"))
                    [(enqueue! store (wire/read-frame (.getRequestBody req) wire/max-envelope-bytes) admit?) nil]
                    (and (= method "GET") (= path "/checkpoint"))
                    [200 (checkpoint store)]
                    (and (= method "GET") (re-matches #"/history/[0-9]{1,18}" path))
                    (let [h (Long/parseLong (subs path 9))]
                      (if (< h (:cursor (checkpoint store)))
                        [200 (k/get store [:history h] nil sync-opts)]
                        [404 nil]))
                    :else [404 nil])]
              (if body
                (let [data (wire/encode-envelope body)]
                  (.set (.getResponseHeaders req) "Content-Type" "application/cbor")
                  (.sendResponseHeaders req status (alength data))
                  (.write (.getResponseBody req) data))
                (.sendResponseHeaders req status -1)))
            (catch clojure.lang.ExceptionInfo e
              (.sendResponseHeaders req (if (= :wire-limit (:reason (ex-data e))) 413 500) -1))
            (finally (.close req))))))
    (.start server)
    server))
