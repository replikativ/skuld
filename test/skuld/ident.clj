(ns skuld.ident
  "Test identities: a genesis, its namespace, and the operational keypair.

  The tests used to build a sender as `(namespace-for (:public keypair))` --
  identity IS the key. That is the mistake SSB, did:key and UCAN made, and in
  urd it was worse: the key ends up in the attribute NAME of every datom, so
  rotation would be a database rewrite. A namespace is now the hash of a
  genesis record, and this is the smallest thing that produces one."
  (:require [clojure.core.async :refer [<!!]]
            [kabel.identity :as kid]
            [skuld.ledger.authz :as authz]))

(defn identity!
  "A fresh identity: `{:genesis :ns :public :private}`.

  `:public`/`:private` are the OPERATIONAL keypair -- the hot key that signs
  transactions. The rotation keys stay in the genesis and sign nothing here,
  which is the point of having two."
  []
  (let [id (<!! (kid/generate-identity))]
    {:genesis (:genesis id)
     :ns      (authz/namespace-for (:genesis id))
     :public  (get-in id [:operational :public])
     :private (get-in id [:operational :private])
     :rotation-public (get-in id [:rotation :public])}))
