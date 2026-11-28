(ns skuld.deploy
  "Guard registration. Signed block deployment uses the restricted language
  in skuld.guard. The four-source design below describes trusted installation.

  An invariant is a Datalog query registered against an attribute. Installing
  an attribute installs the contract that guards it, and that is strictly more
  expressive than ownership -- row ownership is itself just one invariant you
  could write. It is also the reason a user can be allowed to write another
  user's attribute at all: the guard decides, not the namespace.

  ## Why registration was closed, and what reopening needs

  It was closed because it was remote code execution. `:invariant/query` is
  attacker-supplied, `edn/read-string`-ed and handed to `d/q`, and datahike
  resolves namespaced function symbols -- so the body was arbitrary Clojure
  running on every validator. The fix put the whole `invariant` namespace into
  `ownership/protocol-attributes`, which stopped the attacker and everyone
  else with them.

  Reopening it needs four checks, not one:

    PARSE      `datalog-parser` on the form, with `:implicit-rules?` set to
               the rule names the registration DECLARES. That rejects both
               malformed queries and calls to rules the query did not declare
               -- without it the choice is between refusing every rule call
               and accepting all of them.

    SOURCES    exactly four, in kontor's order: $before, $after,
               $empty+datoms, $datoms.

    FUNCTIONS  every called fn in `*allowed-fns*` (datahike's built-ins plus
               `subquery`), bound EXPLICITLY rather than inherited -- it is a
               dynamic var, and a guard that depends on what the caller left
               in place is not a guard. The walk must recurse into RULE
               BODIES, not just the query's `:qwhere`: a rule body is exactly
               where a function call would otherwise hide.

    SIZE       a byte cap and a clause cap, on the query and on each rule
               program.

  ## Content addressing, and why it makes updates safe

  A registration is keyed by `hasch/uuid` of the READ FORM, not the string.
  Two queries differing only in whitespace then dedupe to one address, and the
  address is stable across printers.

  Rule sets are immutable and addressed the same way. That is what stops a
  supply-chain problem: if Bob's guard declares `:invariant/uses [<digest>]`
  and Alice could edit that rule set, Alice could silently change what Bob's
  guard means -- his attribute is still his, but the contract protecting it now
  says something he never agreed to. She cannot change a hash. \"Updating\" a
  rule set installs a new one, and consumers opt in by pointing at it.

  A useful consequence: an invariant's meaning is fully determined by
  `(query form, rule digests)`, so \"what does this guard actually check\" is
  answerable offline, without database state.

  ## Rule names are namespaced, so `%` concatenates safely

  Verified end to end: `(alice/reach ?x)` parses and runs in datahike. Two
  users may both define `reach` and nothing collides, because the namespace IS
  the disambiguation -- no registry, no renaming, no allocation step. At
  execution the boundary resolves `:invariant/uses`, concatenates the rule
  vectors, and passes them as the single `%` argument.

  ## Pricing: a flat high fee for recursion, deliberately

  A non-recursive guard is statically boundable, so it is priced by its bound.
  A recursive one is not, and not for want of trying: transitive closure over
  a chain grows quadratically in the edge count -- 45 pairs at 9 edges, 3,160
  at 79 -- so output is not a function of input pattern cardinalities and
  there is nothing for a static estimator to read.

  The correct answer is reserve-and-refund against a deterministic fuel
  counter, which datahike does not yet have (replikativ/datahike#964). Until
  it does, a recursive guard pays a flat high fee at registration. The user
  overpays, which is the tolerable direction; charging measured TIME would not
  be -- a warm node with a populated query cache measures near zero work and a
  cold one measures all of it, so peers would disagree about the fee."
  (:require [clojure.core.async :refer [go <! <!!]]
            [clojure.edn :as edn]
            [clojure.set]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.account :as account]
            [skuld.guard :as guard]
            [skuld.transaction :as transaction]
            [skuld.ledger.authz :as authz]
            [skuld.ledger.cost :as cost]
            [datahike.api :as d]
            [datalog.parser :as parser]
            [datalog.parser.type]
            [hasch.core :as hasch]
            [kontor.invariant :as kinv]))

(def limits
  "Caps, in the units an attacker would push on.

  Size is not a proxy for cost -- `skuld.ledger.cost` exists because text length
  and work are unrelated -- but it does bound the parse, the storage, and how
  much a single registration can occupy in the app-hash."
  {:max-query-bytes    4096
   :max-rule-bytes     8192
   :max-clauses        64
   :max-rule-sets      8})

(def fees
  "What a registration costs.

  `:recursive` is deliberately far above `:base` plus bytes. It is not an estimate of
  anything -- it is the price of opting out of static bounding until fuel
  metering exists."
  {:base       10000
   :per-byte       2
   :recursive 500000})

;; ---------------------------------------------------------------------------
;; Addressing
;; ---------------------------------------------------------------------------

(defn address
  "The content address of a query or rule program.

  Over the READ FORM, so whitespace and formatting do not fork the address.
  Note `hasch` has no coercion for `clojure.lang.Ratio`, so a literal ratio in
  a query cannot be addressed -- `validate` rejects those before we get here."
  [form]
  (hasch/uuid form))

;; ---------------------------------------------------------------------------
;; Validation
;; ---------------------------------------------------------------------------

(defn- contains-ratio? [form]
  (boolean (some ratio? (tree-seq coll? seq form))))

(def clause-syntax
  "Symbols that head a CLAUSE or a find-spec element, not a function call.

  These appear in head position of a list exactly like a predicate does, so
  the structural scan below has to know them or it flags every legitimate
  `or`. Aggregates are included because they head a list in `:find`."
  '#{or not and or-join not-join pull
     median variance stddev distinct min max sum rand sample count count-distinct})

(defn- called-fns-parsed
  "Callables the PARSER classified, anywhere in the tree.

  Semantic and precise: it knows a `Function` from a rule call. It is also
  implicit -- it relies on parser records being `coll?` and on `seq` walking
  into them, and on every callable being classified `Function` or `Predicate`.
  Measured to catch calls hidden in `or`, `not`, `or-join`, rule bodies, rule
  bodies inside `or`, and a second rule program. But a node type that held a
  callable without that classification would slip through SILENTLY, which is
  the wrong direction to fail in -- hence the second, independent pass below."
  [parsed]
  (->> (tree-seq coll? seq parsed)
       (keep (fn [n]
               ;; Dispatch on the CLASS, as kontor does: `deftrecord` creates
               ;; record classes, not vars, so there is no `ptype/Function` to
               ;; reference.
               (when (#{datalog.parser.type.Function
                        datalog.parser.type.Predicate} (type n))
                 (:symbol (:fn n)))))
       set))

(defn- head-symbols
  "Every symbol in HEAD-OF-A-LIST position anywhere in a raw EDN form.

  Independent of the parser, and that is the whole point. Datalog puts a call
  in exactly one syntactic place -- the head of a list, `[(f ?x) ?y]` or
  `[(pred ?x)]` -- so scanning the submitted form for that shape catches a
  callable whatever the parser decides to call it.

  Deliberately over-broad: it also collects rule calls, rule heads, `or`,
  aggregates. The caller subtracts what it has independently authorised, and a
  false positive is a refused registration rather than executed code."
  [form]
  (->> (tree-seq coll? seq form)
       (keep (fn [n]
               (when (and (seq? n) (symbol? (first n)))
                 (first n))))
       set))

(defn- called-fns
  "Union of both passes: what the parser classified, and what the raw form
  shows in call position.

  Two independent mechanisms that would have to fail together. The parsed pass
  is precise; the structural pass survives a parser change."
  [parsed form]
  (into (called-fns-parsed parsed) (head-symbols form)))

(defn- rule-names
  "Head names defined by a parsed rule program."
  [rules]
  (into #{} (map (comp :symbol :name)) rules))

(defn validate
  "Check a registration. Returns nil when admissible, or `{:error … }`.

  Data rather than an exception because the boundary charges a fee for a
  refused registration and therefore has to keep going."
  [{:keys [query rule-programs]}]
  (let [qform (try (edn/read-string query)
                   (catch Throwable _ ::unreadable))]
    (cond
      (= ::unreadable qform)
      {:error :unreadable-query}

      (> (count query) (:max-query-bytes limits))
      {:error :query-too-large :bytes (count query) :max (:max-query-bytes limits)}

      (> (count rule-programs) (:max-rule-sets limits))
      {:error :too-many-rule-sets :count (count rule-programs)}

      (contains-ratio? qform)
      ;; Not pedantry: a Ratio cannot be content-addressed, so such a query
      ;; could not be given a stable identity even if it were otherwise fine.
      {:error :ratio-in-query}

      :else
      (let [progs (mapv #(try (edn/read-string %) (catch Throwable _ ::bad)) rule-programs)]
        (if (some #{::bad} progs)
          {:error :unreadable-rule-program}
          (let [oversize (first (filter #(> (count %) (:max-rule-bytes limits)) rule-programs))]
            (if oversize
              {:error :rule-program-too-large :bytes (count oversize)}
              (try
                (let [parsed-rules (mapv parser/parse-rules progs)
                      declared (reduce into #{} (map rule-names parsed-rules))
                      ;; The query may call exactly the rules it declared --
                      ;; `:implicit-rules?` is what makes that expressible, and
                      ;; without it the only options are "no rule calls" or
                      ;; "any rule call".
                      parsed (parser/parse qform {:implicit-rules? declared})]
                  (cond
                    (not= 4 (count (:qin parsed)))
                    {:error :sources-not-4 :got (count (:qin parsed))}

                    (> (count (:qwhere parsed)) (:max-clauses limits))
                    {:error :too-many-clauses :got (count (:qwhere parsed))}

                    :else
                    ;; Functions, over the query AND every rule body, by both
                    ;; passes. kontor's validator walks only the query's
                    ;; `:qwhere`; a rule body is exactly where a call would
                    ;; otherwise hide, and rule sets are the new surface.
                    ;;
                    ;; `*allowed-fns*` is datahike's own built-ins only. That
                    ;; tightness matters: `filter-by-pred` falls through
                    ;; built-ins to ALL of `clojure.core` except `eval`, then
                    ;; to `(resolve sym)` for any namespaced symbol, then to
                    ;; Java method resolution. A bare `spit` resolves.
                    (let [allowed  (set kinv/*allowed-fns*)
                          declared (into clause-syntax declared)
                          used (reduce into #{}
                                       (cons (called-fns (:qwhere parsed) qform)
                                             (map called-fns parsed-rules progs)))
                          bad (->> used
                                   (remove allowed)
                                   (remove declared)
                                   sort vec)]
                      (when (seq bad)
                        {:error :function-not-allowed :fns bad}))))
                (catch Throwable e
                  {:error :parse-failed :message (str (ex-message e))})))))))))

;; ---------------------------------------------------------------------------
;; Recursion and pricing
;; ---------------------------------------------------------------------------

(defn recursive?
  "Does any rule in `programs` call a rule defined by the same set?

  Mutual recursion counts -- the fixpoint does not care which rule closed the
  cycle. Read on the parsed form rather than by scanning text, so a rule name
  appearing inside a string or a keyword does not read as a call."
  [programs]
  (let [parsed (mapv parser/parse-rules programs)
        defined (reduce into #{} (map rule-names parsed))
        called (->> (tree-seq coll? seq parsed)
                    (keep (fn [n] (when (= datalog.parser.type.RuleExpr (type n))
                                    (:symbol (:name n)))))
                    set)]
    (boolean (seq (clojure.set/intersection defined called)))))

(defn fee
  "What this registration costs to install.

  Size is charged because it is stored forever; recursion is charged because
  it opts out of static bounding. Neither is an estimate of execution cost --
  that is charged to the transactor who triggers the guard, and remains
  unpriced pending datahike#964."
  [{:keys [query rule-programs]}]
  (let [bytes (+ (count query) (reduce + 0 (map count rule-programs)))
        progs (mapv edn/read-string rule-programs)]
    (+ (:base fees)
       (* (:per-byte fees) bytes)
       (if (and (seq progs) (recursive? progs)) (:recursive fees) 0))))

;; ---------------------------------------------------------------------------
;; Installation
;; ---------------------------------------------------------------------------

(def schema
  [{:db/ident :invariant/address
    :db/valueType :db.type/uuid
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :invariant/rule
    :db/valueType :db.type/keyword
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/query
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :invariant/uses
    :db/valueType :db.type/uuid
    :db/cardinality :db.cardinality/many}
   {:db/ident :invariant/installed-by
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}
   {:db/ident :rules/address
    :db/valueType :db.type/uuid
    :db/cardinality :db.cardinality/one
    :db/unique :db.unique/identity}
   {:db/ident :rules/program
    :db/valueType :db.type/string
    :db/cardinality :db.cardinality/one}])

(defn install-tx-data
  "Tx-data installing `registration`, addressed by content.

  `:db.unique/identity` on both addresses does the deduplication: registering
  a query someone already registered upserts onto the same entity instead of
  creating a second one, and installing a rule set twice is a no-op."
  [{:keys [query rule-programs guards installer]}]
  (let [progs (mapv edn/read-string rule-programs)
        digests (mapv address progs)]
    (into (vec (for [[p d] (map vector rule-programs digests)]
                 {:rules/address d :rules/program p}))
          [{:invariant/address (address (edn/read-string query))
            :invariant/rule guards
            :invariant/query query
            :invariant/uses digests
            :invariant/installed-by installer}])))

(defn resolve-rules
  "The concatenated rule vector for an invariant, ready to pass as `%`.

  Concatenation is safe because rule names are namespaced -- verified end to
  end, `(alice/reach ?x)` parses and runs. Two users may both define `reach`
  and neither shadows the other."
  [db uses]
  (into []
        (mapcat (fn [digest]
                  (some-> (ffirst (d/q '[:find ?p :in $ ?d
                                         :where [?e :rules/address ?d]
                                         [?e :rules/program ?p]]
                                       db digest))
                          edn/read-string)))
        uses))

;; ---------------------------------------------------------------------------
;; Admission
;; ---------------------------------------------------------------------------

(defn registration-digest
  "The bytes a registration signature covers.

  Separate from `authz/tx-digest` because a registration is not tx-data: the
  sender does not supply datoms at all. The boundary CONSTRUCTS the
  `:invariant/*` and `:rules/*` datoms after validating, which is why those
  attributes stay refused to senders in `ownership/protocol-attributes` --
  a user never writes them directly, and so cannot write a guard that was
  never checked.

  `:chain` is covered for the same reason it is everywhere else: without it a
  guard registered on a testnet is a valid guard on mainnet."
  [chain sender nonce registration]
  (byte-array
   (hasch/edn-hash {:chain chain :sender sender :nonce nonce
                    :registration (select-keys registration
                                               [:query :rule-programs :guards])})))

(defn may-guard?
  "May `sender` install a guard on attribute `a`?

  Your own namespace, freely -- it is your data, and a guard on it constrains
  only writes you could already control. Anything else is governance: a guard
  on shared schema constrains EVERY user who touches that attribute, forever,
  and one key should not be able to impose that on everyone."
  [sender a system-writers]
  (or (= (namespace a) sender)
      (contains? (set system-writers) sender)))

(defn- change-attachment [db {:keys [guards attach detach] :as reg} balance base charge]
  (let [digest (or attach detach)
        valid? (and (= #{:guards (if attach :attach :detach)} (set (keys reg)))
                    (string? digest) (re-matches #"[0-9a-f]{128}" digest))
        revision (when valid? (d/entity db [:invariant/guard-digest digest]))
        current (guard/active-revisions db guards)
        row (d/entity db [:invariant/guarded-attribute guards])
        pinned? (some #(= digest (:invariant/guard-digest %)) (:invariant/pinned-revisions row))
        cost (:base fees)
        reason (cond
                 (or (not valid?) (nil? (:invariant/change-query revision))
                     (and attach (not (contains? (:schema db) guards)))) :invalid-registration
                 (and attach (not (some #{guards} (first (edn/read-string (:invariant/change-query revision)))))) :undeclared-trigger
                 (and attach (some #(= digest (:invariant/guard-digest %)) current)) :already-attached
                 (and attach (>= (count current) guard/max-attachments)) :attachment-limit
                 (and detach (not pinned?)) :missing-attachment
                 (> cost balance) :insufficient-funds)]
    (if reason
      {:ok? false :reason reason :fee base :apply (charge base)}
      {:ok? true :fee cost :guard-digest digest
       :apply (conj (charge cost)
                    (if attach
                      {:invariant/guarded-attribute guards :invariant/pinned-revisions [(:db/id revision)]}
                      [:db/retract (:db/id row) :invariant/pinned-revisions (:db/id revision)]))})))

(defn- install-attribute-guard [db registration balance base charge]
  (let [attr (:guards registration)
        name (:contract registration)
        program (dissoc registration :replaces :immutable?)
        binding (or (guard/compile-registration program)
                    (guard/compile-change-registration db program))
        replaces (:replaces registration)
        cost (:base fees)
        refusal (fn [reason] {:ok? false :reason reason :fee base :apply (charge base)})]
    (cond
      (or (nil? binding)
          (and (contains? registration :immutable?) (not (boolean? (:immutable? registration))))
          (and (contains? registration :replaces) (not (string? replaces)))
          (not (contains? (:schema db) :invariant/guarded-attribute))
          (if (:invariant/change-query binding)
            (not (contains? (:schema db) :invariant/change-query))
            (not= :db.type/long (get-in (:schema db) [attr :db/valueType]))))
      (refusal :invalid-registration)

      :else
      (let [current (if name (:invariant/current-guard (d/entity db [:invariant/contract-name name]))
                        (guard/binding-for db attr))]
        (cond
          (and attr (nil? current) (>= (count (guard/active-revisions db attr)) guard/max-attachments)) (refusal :attachment-limit)
          (and current (nil? replaces)) (refusal :already-guarded)
          (not= replaces (:invariant/guard-digest current)) (refusal :stale-guard)
          (:invariant/immutable? current) (refusal :immutable-guard)
          (> cost balance) (refusal :insufficient-funds)
          :else (let [{:keys [guard-digest tx-data]} (guard/revision registration binding)]
                  {:ok? true :fee cost :guard-digest guard-digest
                   :apply (into (charge cost) tx-data)}))))))

(defn- admit-registration*
  "Decide, price and produce the transaction installing a guard.

  Mirrors `skuld.boundary/admit`: the same refusal ordering, the same rule
  that everything past the signature is charged. Returns
  `{:ok? :reason :fee :apply}`."
  [live? db {:keys [chain schedule system-writers] :or {schedule cost/default-schedule}}
   {:keys [sender public-key signature nonce registration] :as envelope}]
  (let [base (:base schedule)
        target (if live? (or (:guards registration) (:contract registration)) (:guards registration))
        digest (if live? guard/registration-digest registration-digest)]
    (cond
      (not= chain (:chain envelope))
      {:ok? false :reason :wrong-chain :fee 0 :apply []}

      ;; Same rule as `boundary/admit`: the genesis on the account decides
      ;; which keys may sign for this namespace.
      (not (authz/authorised? (:genesis (account/account db sender))
                              public-key sender))
      {:ok? false :reason :sender-key-mismatch :fee 0 :apply []}

      (not (<!! (go (try (true? (<! (sign/verify public-key
                                                 (digest chain sender nonce registration)
                                                 (crypto/base64->bytes signature))))
                         (catch Throwable _ false)))))
      {:ok? false :reason :bad-signature :fee 0 :apply []}

      :else
      (let [{:keys [eid balance] :as acct} (account/account db sender)]
        (cond
          (nil? acct)     {:ok? false :reason :no-account :fee 0 :apply []}
          (not= nonce (inc (:nonce acct)))
          {:ok? false :reason :bad-nonce :fee 0 :apply []}
          (< balance base) {:ok? false :reason :cannot-pay-base-fee :fee 0 :apply []}

          :else
          (let [charge (fn [amt]
                         [{:db/id eid
                           :urd.account/balance (- balance amt)
                           :urd.account/nonce (inc (:nonce acct))}
                          {:db/id "datahike.tx" account/fee-attr amt}])]
            (cond
              (not (and (qualified-keyword? target)
                        (may-guard? sender target (when-not live? system-writers))))
              {:ok? false :reason :may-not-guard-that-attribute :fee base :apply (charge base)}

              (and live? (not (transaction/bounded-input? registration 256 16 8192)))
              {:ok? false :reason :invalid-registration :fee base :apply (charge base)}

              (and live? (or (contains? registration :attach) (contains? registration :detach)))
              (change-attachment db registration balance base charge)

              live?
              (install-attribute-guard db registration balance base charge)

              :else
              (if-let [bad (validate registration)]
                {:ok? false :reason :invalid-registration :error bad
                 :fee base :apply (charge base)}
                (let [f (fee registration)]
                  (if (> f balance)
                    {:ok? false :reason :insufficient-funds :fee base :apply (charge base)}
                    {:ok? true :fee f
                     :apply (into (install-tx-data (assoc registration :installer sender))
                                  (charge f))}))))))))))

(defn admit-registration
  "Validate a legacy four-source registration for a trusted local installer."
  [db policy envelope]
  (admit-registration* false db policy envelope))

(defn admit-block-registration
  "Signed installation or owner-authorized replacement of an attribute guard."
  [db policy envelope]
  (admit-registration* true db policy envelope))
