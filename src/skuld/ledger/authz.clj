(ns skuld.ledger.authz
  "Who may write what: the transaction boundary.

  ## The rule

  A transaction is admitted when three things hold, in this order:

    AUTHORSHIP   an Ed25519 signature over the tx-data, by the key that claims
                 to have sent it.
    SCOPE        every datom it PRODUCES is in the sender's own attribute
                 namespace, or is a system attribute the sender is allowed to
                 write.
    COST         it fits the budget, priced by `skuld.ledger.cost`.

  A public key owns the attribute namespace that is its own hex:

      :5f3a...c1/first-name          64 hex characters, then the attribute

  which makes ownership self-evident from the attribute alone -- no registry,
  no lookup, no allocation step, and no way for two users to be assigned the
  same namespace.

  ## Why the whole key and not a prefix

  A shorter namespace is far nicer to read, and it is exactly wrong here. The
  namespace is not a display name, it is a CAPABILITY: whoever can produce a
  key whose namespace matches yours can write your data. Truncating to 10 hex
  characters leaves 40 bits, and finding a second key with a chosen 40-bit
  prefix is around 2^40 keygens -- hours of ordinary compute, targeted at a
  specific victim. At the full 32 bytes the same attack is 2^256 and the
  question does not arise.

  Verified against datahike: a 64-character keyword namespace reads, prints,
  round-trips through the reader, installs, transacts and queries.

  ## Why the check reads produced datoms, not submitted forms

  This is the part that is easy to get wrong, because the obvious
  implementation -- walk the tx-data the sender submitted and look at the
  attributes it names -- is bypassable by any operation that does not name
  what it touches. Two are reachable in datahike today, and the second is the
  one that settles the design:

    [:db/retractEntity 42]      names NO attribute, and produces one retraction
                                per attribute the entity has, including other
                                users'. Measured: retracting an entity carrying
                                two users' attributes produced a retraction
                                datom in each.

    :db/isComponent cascade     WORSE. Retracting an entity cascades into its
                                component children, so a caller can destroy
                                datoms on an entity it never named, belonging
                                to a user it never named. Measured: Alice
                                retracting her OWN entity produced
                                `[:<bob>/secret \"bobs-data\" false]`.

  Both are closed by the same move: run `d/with` and check what came OUT. That
  is also the call `skuld.ledger.cost/price` already makes, so the authorization
  decision and the price come from ONE speculative transaction rather than two.

  The mutation matters here. Swapping this for the naive submitted-form check
  leaves every other test in `authz-test` passing -- including \"a transaction
  cannot write another user's attribute\" -- and fails only these two. That is
  why the naive version is tempting: it looks correct against the case anyone
  would think to write.

  ## Stored transaction functions: not a hole today

  `[:my/fn args]` resolving to a `:db/fn` on an entity would expand to
  arbitrary tx-data and is the surface I expected to matter. It is currently
  unreachable: `datahike.db.transaction` resolves it (transaction.cljc:1415)
  but `:db/fn` is defined in no datahike schema, cannot be installed under
  `:schema-flexibility :write`, and cannot be defined at all because the `db`
  namespace is reserved. An inline `[:db.fn/call (fn ...)]` is separately
  impossible over the wire, since the signature covers canonical CBOR of the
  tx-data and a function object has no CBOR encoding.

  Recorded rather than dropped, because reading the call site alone suggests
  the opposite. If datahike completes the feature this becomes live
  immediately -- and this namespace already covers it, since an expansion is
  exactly a produced datom.

  ## What entity ownership is not

  Scope is per-ATTRIBUTE, never per-entity. Writing `:<my-key>/note` onto an
  entity someone else created is allowed, and an entity can carry attributes
  from many keys at once. That is deliberate -- it is what lets one user
  annotate another's data without permission -- but it means \"who owns entity
  42\" has no answer, and code that assumes otherwise is assuming something
  this layer never promised.

  ## System attributes

  Anything whose namespace is not a 64-character hex string is a system
  attribute: `:db/ident`, `:kontor.account/path`, the ledger's own schema.
  These are READABLE by everyone -- reads are not gated here at all. The
  separation needs no registry: a hex namespace and an alphabetic one cannot
  collide, so a user key can never name a system attribute however it is
  constructed.

  `:system-writers` below is part of THIS namespace's `scope-violations`, which
  the live write path does not use. `skuld.boundary/admit` routes through
  `ownership/violations` instead, and that refuses a protocol attribute before
  ownership or any writer set is consulted -- so under the live boundary no
  key writes `:urd.account/*` or `:urd.stake/*`, configured writer or not.
  Genesis installs schema by transacting directly, not through a boundary."
  (:require [clojure.core.async :refer [go <!]]
            [netz.identity :as nid]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.cost :as cost]
            [skuld.wire :as envelope-wire]
            [urd.wire :as wire]))

(def key-namespace-length
  "Characters in the namespace a public key owns: 32 bytes as hex."
  64)

(defn namespace-for
  "The attribute namespace owned by a `genesis` record.

  The hex of `netz.identity/peer-id-bytes` -- a hash of the genesis, not of a
  key. 64 characters, so everything downstream that reasons about a
  \"64-hex-char namespace\" is unchanged.

  ## Why not the public key

  It was `(bytes->hex public-key)`, and that is the mistake SSB, did:key and
  UCAN all made and none of them can undo: if the identity IS the key, the key
  can never change, so a compromise is terminal. kabel's design record names it
  outright -- `peer-id = SHA-256(tag || pubkey)` is the mistake -- and says why
  a genesis record is the answer.

  It was worse here than in SSB. There, losing a key strands a social graph.
  Here the key is baked into the ATTRIBUTE NAME of every datom the user ever
  wrote, so rotation is not a re-signature, it is a rewrite of the database
  plus a break of every external reference to `:<oldkey>/foo`.

  A genesis names operational keys (hot, sign everything, expected to be
  stolen), rotation keys with a threshold (cold, offline), and a revocation
  commitment published in advance -- so an attacker holding the hot key cannot
  revoke, because revocation needs a secret whose commitment predates them.
  Replace the operational keys and the namespace does not move, because the
  namespace was never the key."
  [genesis]
  (crypto/bytes->hex (nid/peer-id-bytes genesis)))

(defn authorised?
  "May `public-key` sign for `sender`, given `genesis`?

  Both halves, and neither alone is enough: the genesis must hash to the
  claimed namespace, AND the key must be one of its operational keys. Without
  the first, anyone with a valid genesis signs under any name; without the
  second, a rotation key -- which is meant to live offline and sign nothing
  but rotations -- could sign transactions."
  [genesis public-key sender]
  (boolean
   (and (some? genesis)
        (= sender (namespace-for genesis))
        (nid/genesis-authorises? genesis public-key (nid/authority-id genesis)))))

(defn key-namespace?
  "Is `s` shaped like a key-owned namespace?

  Length AND alphabet, because a 64-character namespace that is not hex is not
  a key's -- and treating it as one would let an attacker claim a namespace no
  key can produce, which nobody could ever write to but which would read as
  user-owned."
  [s]
  (boolean (and s
                (= key-namespace-length (count s))
                (re-matches #"[0-9a-f]+" s))))

(defn system-attribute?
  "Is `attr` part of the system/ledger schema rather than a user's data?

  Everything that is not key-owned. Reads are never gated, so this only ever
  decides who may WRITE."
  [attr]
  (not (key-namespace? (namespace attr))))

(def intent-namespace
  "The one namespace an ordinary sender may write that the PROTOCOL reads.

  Everything else divides in two: a hex namespace belongs to the key that owns
  it, and every other namespace is protocol state no sender may touch. That is
  a sound rule and it left no way to ASK the protocol for anything. Staking is
  the case that made it concrete -- a delegation is not a row in your own
  namespace, and `urd.stake` is refused to senders by construction.

  So a third class: a REQUEST. Writing `:urd.stake.intent/op` moves nothing and
  proves nothing. It records that a sender asked for something, and the sender
  pays for the bytes like any other write. The protocol reads those datoms at
  the end of the block, re-validates every one against state the sender does
  not control -- balances, share counts, whether the validator exists -- and
  only then moves value. A malformed or unaffordable intent is refused there,
  having paid its fee.

  The property that makes this safe is that an intent is INERT: a message, not
  an effect. The moment an attribute in this namespace means something to
  anything other than the end-of-block interpreter -- an invariant that reads
  it, a balance keyed by it -- that stops being true, and this paragraph stops
  being the whole argument.

  Note it does not collide with `ownership/protocol-attribute?`, which tests
  the EXACT namespace string `urd.stake`."
  "urd.stake.intent")

(defn intent-attribute?
  "May any authenticated sender write `attr` as a request to the protocol?"
  [attr]
  (= intent-namespace (namespace attr)))

(defn- datom-attr [datom] (nth datom 1))

(defn scope-violations
  "The produced datoms `sender` is not allowed to write.

  `sender` is the owning namespace (hex), `system-writers` a set of hex
  namespaces permitted to write system attributes. Returns a vector of
  `{:attr a :value v :added? bool :reason kw}` -- data rather than a boolean,
  so a refusal can say which attribute it tripped on. A caller that only needs
  yes/no can ask whether it is empty.

  Ordered by the datoms themselves so the answer is deterministic, which
  matters because every validator must refuse for the same stated reason."
  [{:keys [sender system-writers] :or {system-writers #{}}} datoms]
  (into []
        (keep (fn [dt]
                (let [attr (datom-attr dt)
                      ns*  (namespace attr)]
                  (cond
                    ;; A REQUEST to the protocol, which any authenticated
                    ;; sender may write. Checked first because it is the only
                    ;; non-hex namespace a sender may touch, and because it is
                    ;; the narrowest rule here -- one exact namespace.
                    ;;
                    ;; Writing one moves nothing. `skuld.staking` reads these
                    ;; datoms at the end of the block, re-validates every one
                    ;; against state the sender does not control, and only then
                    ;; moves value. See `intent-namespace` above for why that
                    ;; inertness is the whole security argument.
                    (intent-attribute? attr)
                    nil

                    ;; System attributes: a separate permission, not the
                    ;; sender's namespace. Checked first because a system
                    ;; attribute can never match a hex namespace anyway, and
                    ;; saying so explicitly gives the better refusal reason.
                    (system-attribute? attr)
                    (when-not (contains? system-writers sender)
                      {:attr attr :value (nth dt 2) :added? (nth dt 4)
                       :reason :not-a-system-writer})

                    (not= ns* sender)
                    {:attr attr :value (nth dt 2) :added? (nth dt 4)
                     :reason :other-users-namespace}))))
        datoms))

(defn tx-digest
  "The bytes an author's signature covers.

  `:chain` is domain separation and is not optional, for the reason
  `urd.consensus.auth` gives at length: without it a transaction signed on a
  testnet is a valid transaction on mainnet. `:nonce` is what stops the same
  signed transaction being replayed forever; it is the caller's job to reject
  a nonce it has seen, which this namespace cannot do because it holds no
  state.

  Canonical CBOR (`urd.wire`), which is what makes a non-Clojure client
  possible: signing is `cbor2.dumps(payload, canonical=True)` followed by an
  ordinary Ed25519 sign, rather than a reimplementation of `hasch/edn-hash`.
  The tx-data keywords ride as CBOR tag 39, the same way kabel's wire already
  carries them."
  ([chain sender nonce tx-data]
   (wire/signing-bytes {:chain chain :sender sender :nonce nonce :tx-data tx-data}))
  ([chain sender nonce tx-data fuel]
   (wire/signing-bytes {:chain chain :sender sender :nonce nonce :tx-data tx-data :fuel fuel})))

(defn write-payload [envelope]
  (select-keys envelope [:chain :sender :nonce :tx-data :fuel :storage-terms]))

(defn offered-write-bytes [envelope]
  (wire/signing-bytes (write-payload envelope)))

(defn acceptance-bytes [envelope recipient]
  (wire/signing-bytes {:kind :skuld/accept-storage :recipient recipient
                       :write (write-payload envelope)}))

(defn valid-storage-terms? [terms]
  (and (map? terms) (<= 1 (count terms) 8)
       (every? (fn [[recipient limit]] (and (key-namespace? recipient) (nat-int? limit))) terms)))

(defn valid-acceptances?
  "Check every declared recipient against its on-chain identity. A missing
   countersignature leaves the primary sender's nonce available."
  [envelope genesis-for]
  (go
    (try
      (let [terms (:storage-terms envelope) proofs (:storage-signatures envelope)]
        (and (valid-storage-terms? terms) (map? proofs) (= (set (keys terms)) (set (keys proofs)))
             (loop [[owner & more] (sort (keys terms))]
               (if-not owner true
                 (let [{:keys [public-key signature]} (get proofs owner)]
                   (and (bytes? public-key) (= 32 (alength ^bytes public-key))
                        (string? signature) (<= (count signature) 88)
                        (authorised? (genesis-for owner) public-key owner)
                        (true? (<! (sign/verify public-key (acceptance-bytes envelope owner)
                                                (crypto/base64->bytes signature))))
                        (recur more)))))))
      (catch Exception _ false))))

(defn verify-payload
  "Return the decoded signed payload or a stable refusal on a channel."
  [{:keys [chain sender public-key signature nonce tx-data fuel] :as envelope}]
  (go
    (try
      (let [payload (offered-write-bytes envelope)]
        (cond
          (> (alength ^bytes payload) envelope-wire/max-envelope-bytes)
          {:reason :wire-limit}

          (and (string? signature) (<= (count signature) 88)
               (true? (<! (sign/verify public-key payload (crypto/base64->bytes signature)))))
          {:payload (envelope-wire/decode-frame payload envelope-wire/max-envelope-bytes)}

          :else {:reason :bad-signature}))
      (catch Exception _ {:reason :bad-signature}))))

(defn verified-author?
  "Verify the ordinary transaction signature. Returns a channel of boolean."
  [envelope]
  (go (some? (:payload (<! (verify-payload envelope))))))

(defn admit
  "Decide whether to accept a signed transaction, and at what price.

  Returns a CHANNEL of

      {:ok? bool
       :reason kw            ; when refused
       :cost n               ; charged whether or not it is applied
       :datoms k
       :violations [...]     ; when refused for scope
       :report r}            ; the speculative tx-report, when admitted

  ## The order is load-bearing

  Signature FIRST, then `d/with`, then scope. Verification is one Ed25519
  operation against a key we already hold; `d/with` walks the database and
  allocates. Doing the expensive half for an unsigned transaction is a way to
  make a node do unbounded work on a message anyone can send.

  ## A refused transaction is still charged

  The base fee applies to refusals, for the reason `skuld.ledger.cost` gives:
  a transaction that can be retried for free after being refused is a free
  retry loop, which is the thing a budget exists to prevent. A BAD SIGNATURE
  is the exception -- it is charged nothing, because there is nobody to
  charge. We have no authenticated sender, so any fee would be taken from an
  account named by an unverified claim."
  [db {:keys [chain sender genesis public-key signature nonce tx-data
              system-writers schedule]
       :or   {system-writers #{} schedule cost/default-schedule}}]
  (go
    (let [sender (or sender (namespace-for genesis))]
      (if-not (and (authorised? genesis public-key sender)
                   (<! (verified-author? {:chain chain :sender sender
                                          :public-key public-key
                                          :signature signature :nonce nonce
                                          :tx-data tx-data})))
        {:ok? false :reason :bad-signature :cost 0 :datoms 0}
        ;; One speculative transaction, two answers: what it costs and what it
        ;; touches. `price` catches its own exceptions -- malformed tx-data
        ;; arrives over the network and is an expected input, not a bug.
        (let [priced (cost/price schedule db tx-data)]
          (cond
            (:error priced)
            (assoc priced :ok? false :reason (cost/refusal-reason priced))

            :else
            (let [vs (scope-violations {:sender sender :system-writers system-writers}
                                       (:tx-data (:report priced)))]
              (if (seq vs)
                (assoc priced :ok? false :reason :out-of-scope :violations vs)
                (assoc priced :ok? true :sender sender)))))))))
