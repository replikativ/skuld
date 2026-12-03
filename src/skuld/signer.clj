(ns skuld.signer
  "POSIX file-based custody for one online Tendermint key and its signing WAL."
  (:require [clojure.core.async :refer [<!!]]
            [skuld.staking :as staking]
            [skuld.wire :as wire]
            [skuld.validator-keys :as keys]
            [urd.consensus.store :as store]
            [urd.consensus.stores.konserve :as wal]
            [urd.crypto :as crypto])
  (:import [java.nio.channels FileChannel]
           [java.nio.file Files Path StandardOpenOption]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]))

(defn- checked [ch]
  (let [v (<!! ch)] (if (instance? Throwable v) (throw v) v)))

(defn- path [dir] (.toAbsolutePath (Path/of dir (make-array String 0))))

(defn provision!
  "Generate a fresh key in a new owner-only directory. Return public registration
   material. The account wallet can sign that declaration on another machine."
  [dir chain owner]
  (let [root (path dir)
        {:keys [private public]} (keys/generate-keypair)
        key (crypto/bytes->base64 public)
        proof (keys/prove private (staking/consensus-key-bytes chain owner key))
        binding (str (random-uuid))
        descriptor {:chain chain :owner owner :private private :public public :binding binding}]
    (Files/createDirectory root (into-array FileAttribute [(PosixFilePermissions/asFileAttribute
                                                           (PosixFilePermissions/fromString "rwx------"))]))
    (let [w (wal/connect-fs-store! (str (.resolve root "wal")))]
      (try
        (checked (store/update-replay! w ::binding (constantly binding)))
        (Files/write (.resolve root "signer.cbor") (wire/encode-envelope descriptor)
                     (into-array StandardOpenOption [StandardOpenOption/CREATE_NEW StandardOpenOption/WRITE
                                                     StandardOpenOption/SYNC]))
        (finally (checked (store/close-store! w)))))
    {:consensus-key key :key-proof (crypto/bytes->base64 proof)}))

(defrecord Signer [private public wal channel]
  java.io.Closeable
  (close [_]
    (try (checked (store/close-store! wal)) (finally (.close ^FileChannel channel)))))

(defn open!
  "Hold the returned Closeable for the validator's entire lifetime. A missing
   or foreign WAL fails closed. Operators must fence other hosts and prevent
   rollback of this directory when recovering a previously active key."
  [dir chain owner]
  (let [root (path dir)
        file (.resolve root "signer.cbor")
        ch (FileChannel/open file (into-array StandardOpenOption [StandardOpenOption/READ StandardOpenOption/WRITE]))]
    (try
      (when-not (.tryLock ch) (throw (ex-info "Signer already in use" {})))
      (let [d (wire/decode-frame (Files/readAllBytes file) 4096)]
        (when-not (and (= chain (:chain d)) (= owner (:owner d)) (string? (:binding d)))
          (throw (ex-info "Signer identity mismatch" {})))
        (keys/private-keys (:private d))
        (keys/public-keys (:public d))
        (when-not (.isDirectory (.toFile (.resolve root "wal")))
          (throw (ex-info "Signer WAL binding mismatch" {})))
        (let [w (wal/connect-fs-store! (str (.resolve root "wal")))]
          (try
            (when-not (= (:binding d) (first (checked (store/update-replay! w ::binding identity))))
              (throw (ex-info "Signer WAL binding mismatch" {})))
            (->Signer (:private d) (:public d) w ch)
            (catch Throwable e (checked (store/close-store! w)) (throw e)))))
      (catch Throwable e (.close ch) (throw e)))))
