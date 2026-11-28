(ns skuld.wire
  (:require [boring.core :as cbor]
            [clojure.walk :as walk]
            [skuld.transaction :as transaction])
  (:import [java.io InputStream]))

(def max-envelope-bytes 1048576)

(defn bounded-text? [s limit]
  (and (string? s) (<= 1 (count s) limit)
       (let [charset java.nio.charset.StandardCharsets/UTF_8]
         (and (.canEncode (.newEncoder charset) ^String s)
              (<= (alength (.getBytes ^String s charset)) limit)))))

(defn read-frame
  "Read one EOF-delimited body. Leaves the caller's stream open."
  [^InputStream stream limit]
  (let [body (.readNBytes stream (inc limit))]
    (when (> (alength body) limit)
      (throw (ex-info "Frame exceeds byte limit" {:reason :wire-limit})))
    body))

(defn encode-envelope
  "Encode a signed envelope, preserving typed values and Datalog sequences."
  [env]
  (cbor/encode env {:profile :archival}))

(defn decode-frame [^bytes frame limit]
  (when (> (alength frame) limit)
    (throw (ex-info "Frame exceeds byte limit" {:reason :wire-limit})))
  (let [reader (cbor/reader frame {:max-depth 80 :max-items 262144
                                   :instant-type :date :on-unknown-record :error
                                   :tolerate-unknown-tags false})
        value (.read reader)]
    (when-not (.atEnd reader)
      (throw (ex-info "Trailing CBOR data" {:reason :invalid-envelope})))
    value))

(defn- restore-query-lists [form]
  ;; Boring returns a tagged Clojure sequence as an ISeq. The Datalog
  ;; grammar distinguishes list expressions from vector patterns.
  (walk/postwalk #(if (seq? %) (apply list %) %) form))

(defn decode-envelope
  "Returns [envelope nil] or [nil refusal-reason] for one CBOR frame."
  [frame]
  (try
    (let [env (decode-frame frame max-envelope-bytes)]
      (cond
        (not (map? env)) [nil :invalid-envelope]
        (or (contains? env :registration) (contains? env :application))
        (if (transaction/input-fits? env)
          [(restore-query-lists env) nil]
          [nil :input-limit])
        :else [env nil]))
    (catch Exception e
      [nil (or (:reason (ex-data e)) :invalid-envelope)])))
