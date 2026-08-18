(ns skuld.ledger.interop-test
  "A signature produced by something that is not this codebase.

  Every other signing test in this repository signs with `geheimnis` and
  verifies with `geheimnis`, which proves the two halves agree with each other
  and nothing at all about whether a client could join. An encoder that was
  subtly non-canonical -- or a signature scheme with a private pre-hash -- would
  pass all of them.

  The fixtures below were produced by `doc/interop/client.py`: Python, `cbor2`,
  and `cryptography`'s Ed25519, sharing no code with urd. The seed is
  `bytes(range(32))` so the script regenerates them exactly; it is checked in
  and takes two dependencies to run.

  If this test fails after a change to `urd.wire`, the change broke every
  non-Clojure client. That is the entire reason it is a test and not a note."
  (:require [clojure.test :refer [deftest testing is]]
            [clojure.core.async :refer [<!!]]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.authz :as authz]))

(def ^:private chain "urd-testnet-1")
(def ^:private sender "deadbeefcafe")
(def ^:private nonce 7)
(def ^:private tx-data [[:db/add -1 :deadbeefcafe/note "hello from python"]])

(def ^:private py-message
  "`cbor2.dumps(payload, canonical=True)`."
  (str "a4d827663a636861696e6d7572642d746573746e65742d31"
       "d827663a6e6f6e636507"
       "d827673a73656e6465726c646561646265656663616665"
       "d827683a74782d646174618184d827673a64622f61646420"
       "d827723a6465616462656566636166652f6e6f7465"
       "7168656c6c6f2066726f6d20707974686f6e"))

(def ^:private py-public-key
  "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")

(def ^:private py-signature
  (str "7ec0fe96e572d0c2427a93922188b924e79aa7a2882ccb6eafaffd5ef2c15bcc"
       "47a08fa75c245f35b24e1694cffa2a0ef4b9e4fbc6a5aa8a862c79d8a1acba0b"))

(deftest a-python-client-and-urd-agree-on-what-is-signed
  (testing "the bytes. urd's own `tx-digest`, over the same four fields, must
            equal what an off-the-shelf canonical CBOR encoder produced -- key
            order included, since Python built the map in source order and urd
            builds it in another."
    (is (= py-message (crypto/bytes->hex (authz/tx-digest chain sender nonce tx-data)))))

  (testing "and the signature over them verifies. This is the claim that
            matters: a transaction signed by a client that has never seen
            Clojure is admissible."
    (is (true? (<!! (sign/verify (crypto/hex->bytes py-public-key)
                                 (authz/tx-digest chain sender nonce tx-data)
                                 (crypto/hex->bytes py-signature)))))))

(deftest the-fixture-is-not-vacuous
  (testing "a signature that verified against anything would make the test
            above meaningless, so check that it is bound to this exact message.
            One changed field, one rejected signature."
    (is (false? (<!! (sign/verify (crypto/hex->bytes py-public-key)
                                  (authz/tx-digest "urd-mainnet" sender nonce tx-data)
                                  (crypto/hex->bytes py-signature)))))
    (is (false? (<!! (sign/verify (crypto/hex->bytes py-public-key)
                                  (authz/tx-digest chain sender (inc nonce) tx-data)
                                  (crypto/hex->bytes py-signature)))))))
