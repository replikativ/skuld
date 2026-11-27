(ns skuld.invariant
  "Invariant dispatch that fires for what a transaction actually touches.

  ## The bug this exists to correct

  `kontor.invariant/assert-invariants` schedules invariants by asking
  `get-attribute` which attributes a transaction MENTIONS. For destructive
  forms that is nobody:

      (defmethod get-attribute :db/retractEntity [_] nil)

  and the reasoning given is sound for the use kontor puts invariants to --
  \"none asserts a new attribute value, so per-attribute invariants have
  nothing to schedule against\". It is exactly wrong when the invariant IS the
  access control, which is the datopia model: the guard on an attribute must
  fire when that attribute's data is DESTROYED, or deletion is the way around
  every guard.

  What actually happens is stranger than it not firing. The `nil` binds as
  UNBOUND in the lookup query, so it matches every registered rule. Measured
  with a deny-all invariant on `:guarded/value`:

      write :guarded/value             BLOCKED    correct
      retractEntity a guarded entity   BLOCKED
      retractEntity an UNRELATED one   BLOCKED    wrong
      write an unrelated attribute     allowed    correct

  Fail-closed, which is the lucky direction, and wrong twice. An unrelated
  invariant blocks unrelated deletions -- once any invariant exists that does
  not hold for the retractEntity shape, nothing can be retracted. And every
  `retractEntity` evaluates EVERY invariant in the database, which is O(N)
  amplification from a three-token transaction, in a model where N grows with
  adoption because invariants are the contracts.

  ## The correction

  Dispatch on PRODUCED datoms:

      submitted:  retractEntity guarded -> nil | unrelated -> nil
      produced:   -> #{:guarded/value}         | -> #{:unrelated/thing}

  This is the third time the same root cause has surfaced. Submitted forms do
  not name what a transaction touches: it broke attribute scoping
  (`skuld.ledger.authz`), it broke row ownership through the `:db/isComponent`
  cascade (`skuld.ledger.ownership`), and it breaks invariant dispatch here. The
  fix composes rather than accumulating special cases, and it reuses the
  `d/with` that pricing already runs.

  ## Why this reaches a private var

  `invariant-holds?` is private in kontor. Calling it is deliberate and
  temporary: the alternative is to re-implement the four-source evaluation
  here, which would fork the semantics we are trying to reuse. The dispatch is
  what we are correcting, not the evaluation.

  The proper home for this fix is kontor -- it is a bug there too, since a
  retention sweep or legal-hold release that retracts an entity hits the same
  wall. This namespace is what lets urd proceed without blocking on that."
  (:require [clojure.edn :as edn]
            [datahike.api :as d]
            [skuld.guard :as guard]
            [kontor.invariant :as kinv]))

(def ^:private holds?
  "kontor's per-attribute evaluation, reached by var because it is private."
  (deref #'kinv/invariant-holds?))

(def ^:private rule-query
  '[:find ?q . :in $ ?a :where [?e :invariant/rule ?a] [?e :invariant/query ?q]])

(defn touched-attributes
  "Attributes of the datoms `tx-data` PRODUCES against `db`.

  The whole correction in one function. Takes a report when the caller
  already has one -- the boundary prices before it validates, and running
  `d/with` twice for the same transaction is the duplication this design
  exists to avoid."
  ([db tx-data] (touched-attributes (d/with db tx-data)))
  ([report]
   ;; Assert the shape we WANT, not the one shape we got wrong. A price map
   ;; carries its report under `:report` and has no `:tx-data` of its own, so
   ;; handing one over yields an EMPTY set: every invariant silently fails to
   ;; fire and the transaction is admitted. The first version of this guard
   ;; tested for `:report` specifically and so still admitted `nil` -- which
   ;; is exactly what `(:report priced)` is on every failed price.
   (when-not (contains? report :tx-data)
     (throw (ex-info "want a tx-report with :tx-data, got neither"
                     {:got (if (map? report) (keys report) (type report))})))
   (into #{} (map #(nth % 1)) (:tx-data report))))

(defn assert-registrations-valid!
  "Refuse any `:invariant/query` this transaction REGISTERS that kontor's own
  validator rejects.

  This is the hole that bypassing `assert-invariants` opened, and it was
  remote code execution. kontor validates a query at registration time inside
  `assert-invariants`; correcting the DISPATCH meant calling `invariant-holds?`
  directly, which skipped the validation with it. An attacker-supplied query
  is `edn/read-string`-ed and handed to `d/q`, and datahike resolves
  namespaced function symbols -- so the query body is arbitrary Clojure,
  running on every validator, deterministically.

  Registering it on an attribute every transaction touches (`:urd/sender` is
  stamped on all of them) makes it run on every transaction for a one-time
  fee. A file was written on the validator to demonstrate it.

  `*allowed-fns*` is bound explicitly rather than inherited: it is a dynamic
  var, and a guard that depends on whatever the caller happened to leave in
  place is not a guard."
  [datoms]
  (binding [kinv/*allowed-fns* kinv/*allowed-fns*]
    (doseq [dt datoms
            :when (and (= :invariant/query (nth dt 1)) (true? (nth dt 4)))]
      (kinv/assert-valid-query (edn/read-string (nth dt 2))))))

(defn violations
  "Registered invariants that do NOT hold for this transaction.

  Returns a vector of `{:attribute a :query q}`, empty when everything holds.
  Data rather than an exception because the boundary has to charge a fee for a
  refused transaction, which means it needs to keep going.

  Dispatch and evaluation take DIFFERENT inputs, and conflating them is easy:
  `report` supplies the produced datoms that say WHICH invariants to run,
  while `tx-data` is the transaction FORMS that kontor re-applies to build the
  four sources. Passing `(:tx-data report)` -- produced datoms -- as the
  second argument type-checks and is wrong.

  `nil` can never enter the attribute set here, so the unbound-match
  behaviour that makes `retractEntity` trigger everything cannot arise."
  [conn report tx-data schema]
  ;; Before anything is evaluated: a query being registered by THIS
  ;; transaction must be one kontor would have accepted. Throws, which the
  ;; boundary turns into a refusal.
  (assert-registrations-valid! (:tx-data report))
  (into (vec (guard/violations @conn (:tx-data report)))
        (keep (fn [a]
                (when-let [q (d/q rule-query @conn a)]
                  ;; A guard that throws is a guard that FAILED. Treating a
                  ;; throw as a pass would make a malformed query the way past
                  ;; every invariant; letting it escape would take the node
                  ;; down on a transaction consensus already ordered.
                  (when-not (try (holds? q conn tx-data schema)
                                 (catch Throwable _ false))
                    {:attribute a :query q}))))
        (sort (touched-attributes report))))
