"""A urd client in ~15 lines of Python, which is the whole point of the change."""
import cbor2, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def kw(s):  # a Clojure keyword is CBOR tag 39 around its printed form
    return cbor2.CBORTag(39, s)

seed = bytes(range(32))
sk = Ed25519PrivateKey.from_private_bytes(seed)
pk = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                  serialization.PublicFormat.Raw)

payload = {
    kw(":chain"):   "urd-testnet-1",
    kw(":sender"):  "deadbeefcafe",
    kw(":nonce"):   7,
    kw(":tx-data"): [[kw(":db/add"), -1, kw(":deadbeefcafe/note"), "hello from python"]],
}
msg = cbor2.dumps(payload, canonical=True)
print(json.dumps({"message": msg.hex(),
                  "signature": sk.sign(msg).hex(),
                  "public_key": pk.hex()}))
