# Writing a urd client in another language

A urd transaction is a signed message. Everything a client must do reduces to
producing the right bytes and signing them, and both halves are published
standards rather than urd-specific code:

| step | standard | Python | Rust | JS |
|---|---|---|---|---|
| encode | RFC 8949 canonical CBOR | `cbor2` | `ciborium` / `serde_cbor` | `cbor-x` |
| sign | Ed25519 (RFC 8032) | `cryptography`, `PyNaCl` | `ed25519-dalek` | `@noble/ed25519` |

There is no urd-specific hash, no pre-hash step, and nothing to port. This was
not true before — signatures used to cover `hasch/edn-hash`, a Clojure-specific
walk over Clojure's value model, and a client had to reimplement it correctly
before it could sign anything at all.

## The message

The signature covers the canonical CBOR encoding of

```clojure
{:chain "urd-testnet-1"   ; domain separation. NOT optional -- see below
 :sender "deadbeefcafe"   ; your namespace: the hex of your genesis hash
 :nonce 7                 ; strictly increasing per sender; replay protection
 :tx-data [...]}          ; the datahike transaction
```

`client.py` is a complete working client in about fifteen lines. Run it and it
prints the message, the signature and the public key as hex; those exact values
are pinned in `urd.ledger.interop-test`, so if that test ever fails, this
document is what broke.

```
pip install cbor2 cryptography
python3 doc/interop/client.py
```

## Three things to get right

**Keywords are CBOR tag 39.** A Clojure keyword rides as the registered
`identifier` tag around its printed form, colon included: `:chain` is
`39(":chain")`. In Python that is `cbor2.CBORTag(39, ":chain")`. This is not a
urd convention — kabel's CBOR wire already does it, so a client that can talk
to a kabel peer at all already handles it.

**Canonical means RFC 8949, not RFC 7049.** The two differ in map key ordering:
8949 sorts bytewise on the encoded key, 7049 sorted length-first. They disagree
whenever a map mixes key lengths, which every payload here does. `cbor2`'s
`canonical=True` is 8949 in current releases and was 7049 in older ones. If
your signatures verify nowhere, check this first.

**Sign the chain, and expect the node to check it against its own config.**
`:chain` is what stops a transaction signed on a testnet from being a valid
transaction on mainnet. A verifier that took the chain from the same message it
is verifying would provide no separation at all, so urd's boundary compares it
against node configuration; a client that signs the wrong chain is refused
before anything else happens.

## Talking to a peer over a WebSocket

`ws_client.py` connects to a running urd peer, subscribes to a topic, and
publishes onto it — in Python, with no Clojure anywhere. What a client has to
speak is small and each layer is either a standard or one file:

| layer | what it is |
|---|---|
| transport | a plain WebSocket |
| framing | 4-byte big-endian codec id, then the payload (`kabel.binary`) |
| codec | `14` = CBOR, RFC 8949 (`kabel.binary.table`) |
| keywords | CBOR tag 39 around the printed form, colon included |
| protocol | the message maps in `kabel.pubsub.protocol` |

The demo publishes an **unsigned** message and the peer accepts it, because the
transport is open — kabel moves bytes. Authentication is a layer above, in
`urd.consensus.runtime`, which seals outbound and unseals inbound messages
before the state machine sees them. A validator running `Ed25519Auth` drops an
unsigned envelope without comment. See the script's own docstring for the
signed envelope shape.

## Verifying a commit certificate

The other direction: proving to yourself that a height was decided, without
running a validator. `verify_certificate.py` is that check in one screen, and
`certificate.json` is a real certificate urd produced.

```
python3 doc/interop/verify_certificate.py doc/interop/certificate.json
```

A vote attestation covers

```clojure
{:kind :urd/vote :chain "urd-testnet-1" :voter :v1 :payload [12 "block-12"]}
```

`:payload` is algorithm-defined and opaque to the signature layer: round-robin
signs `[height proposal-id]`, Tendermint `[height round value-id]`, Bullshark a
`header-id` that already digests the author and round.

Two things to note. The certificate has **no height field** — the height is
inside the signed payload, because a height beside the signatures is a number
anyone can rewrite. And the quorum for a certificate is the **Byzantine**
threshold, floor(2n/3)+1, not the crash-fault majority round-robin commits on;
the two coincide at n=4 and diverge from n=5 on.

## What the node does with it

In order, cheapest first, each able to refuse alone:

```
chain -> known sender -> key authorised by genesis -> signature
      -> nonce -> funds -> one speculative transaction
      -> write scope -> invariants -> charge
```

`:sender` is a namespace, and a namespace is the hash of a genesis record — not
of a public key. That indirection is what lets you rotate your operational key
without your identity moving, and it is the difference between urd and the
`did:key` / SSB model where the key *is* the name and rotation is a new
identity. Register the genesis first; the node reads it from the account rather
than from your message, so an unregistered sender is refused as unknown.
