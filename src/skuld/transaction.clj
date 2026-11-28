(ns skuld.transaction
  (:require [datahike.array :as arr]
            [datahike.schema :as schema]))

(def max-scalar-bytes 1048576)

(defn value-bytes
  "Protocol size of a stored datom value, shared by fee and residency pricing."
  [v]
  (cond
    (nil? v) 0
    (bytes? v) (alength ^bytes v)
    (vector? v) (reduce + (+ 2 (max 0 (dec (count v)))) (map value-bytes v))
    (arr/float-array? v) (* Float/BYTES (alength ^floats v))
    (arr/double-array? v) (* Double/BYTES (alength ^doubles v))
    :else (let [s (if (string? v) v
                      (binding [*print-length* nil *print-level* nil *print-meta* false
                                *print-readably* true *print-dup* false]
                        (pr-str v)))]
            (alength (.getBytes ^String s java.nio.charset.StandardCharsets/UTF_8)))))

(defn- scalar-weight [x limit]
  ;; UTF-8 bytes for text. Check UTF-16 length before allocating a bounded
  ;; temporary byte array. Keyword spelling includes its colon and namespace.
  (cond
    (or (string? x) (keyword? x) (symbol? x))
    (let [s (str x)]
      (if (> (count s) limit) (inc limit)
          (alength (.getBytes s java.nio.charset.StandardCharsets/UTF_8))))
    (bytes? x) (alength ^bytes x)
    (instance? java.math.BigDecimal x)
    (quot (+ 8 (.bitLength (.unscaledValue ^java.math.BigDecimal x))) 8)
    (instance? java.math.BigInteger x) (quot (+ 8 (.bitLength ^java.math.BigInteger x)) 8)
    (instance? clojure.lang.BigInt x) (scalar-weight (biginteger x) limit)
    (ratio? x) (+ (scalar-weight (numerator x) limit) (scalar-weight (denominator x) limit))
    (or (nil? x) (boolean? x) (number? x) (uuid? x) (inst? x) (char? x)) 0
    :else (inc limit)))

(defn bounded-input? [tx-data max-nodes max-depth max-bytes]
  (let [nodes (volatile! max-nodes)
        bytes-left (volatile! max-bytes)]
    (letfn [(visit [form depth]
              (and (<= depth max-depth) (pos? @nodes)
                   (do
                     (vswap! nodes dec)
                     (cond
                       (map? form)
                       (reduce-kv (fn [_ k v]
                                    (if (and (visit k (inc depth)) (visit v (inc depth)))
                                      true (reduced false)))
                                  true form)
                       (coll? form) (every? #(visit % (inc depth)) form)
                       :else (not (neg? (vswap! bytes-left - (scalar-weight form max-bytes))))))))]
      (visit tx-data 0))))

(defn input-fits? [tx-data]
  (bounded-input? tx-data 65536 64 max-scalar-bytes))

(defn- data-attribute? [a]
  (and (keyword? a)
       (or (#{:db.valid/from :db.valid/to} a)
           (not (schema/is-system-keyword? a)))))

(defn- data-value? [x]
  (cond
    (map? x) (every? (fn [[a v]]
                       (and (or (= :db/id a) (data-attribute? a)) (data-value? v))) x)
    (coll? x) (every? data-value? x)
    :else true))

(defn ordinary-forms? [forms]
  (and (vector? forms)
       (every?
        (fn [op]
          (cond
            (map? op) (data-value? op)
            (vector? op)
            (let [[verb _ a] op
                  n (count op)]
              (case verb
                :db/add (and (= n 4) (data-attribute? a) (data-value? (nth op 3)))
                :db/retract (and (<= 3 n 4) (data-attribute? a) (data-value? (get op 3)))
                :db.fn/retractAttribute (and (= n 3) (data-attribute? a))
                (:db/retractEntity :db.fn/retractEntity) (= n 2)
                false))
            :else false))
        forms)))
