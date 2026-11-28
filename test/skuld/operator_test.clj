(ns skuld.operator-test
  (:require [clojure.core.async :refer [<!!]]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is]]
            [skuld.gateway :as gateway]
            [skuld.signer :as signer]
            [skuld.wire :as wire]
            [urd.consensus.store :as store]
            [urd.crypto :as crypto])
  (:import [java.net URI HttpURLConnection]
           [java.nio.file Files CopyOption]
           [java.nio.file.attribute FileAttribute]))

(defn- temp-dir [] (Files/createTempDirectory "skuld-operator-" (make-array FileAttribute 0)))
(defn- clean! [dir] (doseq [f (reverse (file-seq (.toFile dir)))] (io/delete-file f)))

(deftest signer-recovery
  (let [root (temp-dir) home (.resolve root "local") dir (str home)]
    (try
      (signer/provision! dir :chain "operator")
      (with-open [s (signer/open! dir :chain "operator")]
        (is (thrown? java.nio.channels.OverlappingFileLockException (signer/open! dir :chain "operator")))
        (<!! (store/write! (:wal s) {:durable? true :writes {:last-signed {:height 3}}})))
      (with-open [s (signer/open! dir :chain "operator")]
        (is (= {:height 3} (get-in (<!! (store/restore (:wal s))) [:durable :last-signed]))))
      (is (thrown? Exception (signer/open! dir :other "operator")))
      (Files/move (.resolve home "wal") (.resolve root "original-wal") (make-array CopyOption 0))
      (is (thrown-with-msg? Exception #"WAL binding mismatch" (signer/open! dir :chain "operator")))
      (finally (clean! root)))))

(deftest ingress-survives-reopen
  (let [root (temp-dir) dir (str root)
        gateway (gateway/open! dir :chain)
        http (gateway/serve! gateway "127.0.0.1" 0 (constantly true))
        frame (wire/encode-envelope {:chain :chain :nonce 1})
        url (.toURL (URI. (str "http://127.0.0.1:" (.getPort (.getAddress http)) "/transactions")))]
    (try
      (try
        (dotimes [_ 2]
          (let [^HttpURLConnection conn (.openConnection url)]
            (try (.setRequestMethod conn "POST") (.setDoOutput conn true)
                 (with-open [out (.getOutputStream conn)] (.write out frame))
                 (is (= 202 (.getResponseCode conn)))
                 (finally (.disconnect conn)))))
        (finally (.stop http 0)))
      (let [reopened (gateway/open! dir :chain)]
        (is (= [(crypto/bytes->base64 frame)] (gateway/batch reopened)))
        (is (thrown? Exception (gateway/open! dir :different-chain))))
      (finally (clean! root)))))
