(ns skuld.join-test
  (:require [clojure.test :refer [deftest is]]
            [konserve.core :as k]
            [konserve.memory :as mem]
            [skuld.gateway :as gateway]
            [skuld.join :as join]
            [urd.crypto :as crypto]))

(deftest proposal-batching-reserves-certificate-space
  (with-redefs [join/max-proposal-bytes 6]
    (let [opts {:sync? true}
          store (mem/new-mem-store (atom {}) opts)
          frame (crypto/bytes->base64 (byte-array 3))
          frames [frame frame frame]]
      (k/assoc store :head {:queue frames} opts)
      (is (= [frame frame] (gateway/batch store)))
      (is (= [3 3] (mapv alength (join/proposal-frames {:txs (gateway/batch store)}))))
      (is (thrown? clojure.lang.ExceptionInfo (join/proposal-frames {:txs frames}))))))
