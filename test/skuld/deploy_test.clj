(ns skuld.deploy-test
  "Installing a guard: what is admissible, what is refused, and what it costs."
  (:require [clojure.test :refer [deftest testing is]]
            [datahike.api :as d]
            [clojure.core.async :refer [<!!]]
            [datalog.parser]
            [org.replikativ.geheimnis.sign :as sign]
            [urd.crypto :as crypto]
            [skuld.ledger.account :as account]
            [skuld.ledger.authz :as authz]
            [skuld.ident :as ident]
            [skuld.deploy :as deploy]))

(def ^:private benign
  (pr-str '[:find ?e .
            :in $before $after $empty+datoms $datoms
            :where [$after ?e :some/attr _]]))

(def ^:private rules-nonrec
  (pr-str '[[(alice/tagged ?e) [$after ?e :some/attr _]]]))

(def ^:private rules-rec
  (pr-str '[[(alice/reach ?a ?b) [$after ?a :node/next ?b]]
            [(alice/reach ?a ?b) [$after ?a :node/next ?m] (alice/reach ?m ?b)]]))

(defn- reg [& {:as m}]
  (merge {:query benign :rule-programs [] :guards :some/attr :installer "alice"} m))

;; ============================================================================
;; Validation
;; ============================================================================

(deftest a-benign-guard-is-admissible
  (is (nil? (deploy/validate (reg)))))

(deftest arbitrary-code-is-refused-by-validation-not-by-a-ban
  (testing "THE reason registration was closed. The query is attacker-supplied,
            read with `edn/read-string` and handed to `d/q`, which resolves
            namespaced function symbols — so the body was arbitrary Clojure
            running on every validator. Closing the whole namespace stopped the
            attacker and everyone else; validating the call list stops only the
            attacker."
    (let [payload (pr-str (list :find '?x '.
                                :in '$before '$after '$empty+datoms '$datoms
                                :where [(list 'clojure.core/spit "/tmp/pwned" "x") '?x]))
          r (deploy/validate (reg :query payload))]
      (is (= :function-not-allowed (:error r)))
      (is (some #{'clojure.core/spit} (:fns r))))))

(deftest a-function-hidden-in-a-RULE-BODY-is-refused
  (testing "kontor's validator walks only the query's `:qwhere`. A rule body is
            exactly where a call would otherwise hide, and rule sets are the
            new surface — so the walk has to recurse into them."
    (let [evil (pr-str [(list '(alice/sneaky ?x)
                              (list (list 'clojure.core/spit "/tmp/pwned" "x") '?x))])
          q (pr-str '[:find ?x .
                      :in $before $after $empty+datoms $datoms
                      :where (alice/sneaky ?x)])
          r (deploy/validate (reg :query q :rule-programs [evil]))]
      (is (= :function-not-allowed (:error r)) (pr-str r)))))

(deftest a-query-must-declare-the-rules-it-calls
  (testing "`:implicit-rules?` from the parser is what makes this expressible.
            Without it the only options are refusing every rule call or
            accepting all of them."
    (let [q (pr-str '[:find ?x .
                      :in $before $after $empty+datoms $datoms
                      :where (alice/undeclared ?x)])]
      (is (some? (deploy/validate (reg :query q :rule-programs [])))
          "calling a rule no declared program defines is refused")
      (is (nil? (deploy/validate
                 (reg :query (pr-str '[:find ?e .
                                       :in $before $after $empty+datoms $datoms
                                       :where (alice/tagged ?e)])
                      :rule-programs [rules-nonrec])))
          "and permitted once the program defining it is declared"))))

(deftest the-four-source-contract-is-enforced
  (let [q (pr-str '[:find ?e . :in $ :where [$ ?e :some/attr _]])]
    (is (= :sources-not-4 (:error (deploy/validate (reg :query q)))))))

(deftest size-is-capped
  (is (= :query-too-large
         (:error (deploy/validate (reg :query (apply str (repeat 5000 "x")))))))
  (is (= :too-many-rule-sets
         (:error (deploy/validate (reg :rule-programs (vec (repeat 9 rules-nonrec))))))))

(deftest an-unparseable-registration-is-refused-not-thrown
  (testing "registrations arrive over the network; garbage is expected input."
    (is (= :unreadable-query (:error (deploy/validate (reg :query "[:find ?e")))))
    (is (some? (deploy/validate (reg :query (pr-str '[:find ?e :in $ :where "nonsense"])))))))

;; ============================================================================
;; Recursion and price
;; ============================================================================

(deftest recursion-is-detected-on-the-parsed-form
  (testing "read on the parse, not by scanning text, so a rule name inside a
            string or keyword does not read as a call."
    (is (false? (deploy/recursive? [(read-string rules-nonrec)])))
    (is (true? (deploy/recursive? [(read-string rules-rec)])))))

(deftest a-recursive-guard-costs-far-more-to-install
  (testing "not an estimate of anything — the price of opting out of static
            bounding. Transitive closure grows quadratically in the edges
            (45 pairs at 9 edges, 3,160 at 79), so output is not a function of
            input pattern cardinalities and there is nothing for a static
            estimator to read. Reserve-and-refund needs a deterministic fuel
            counter, which datahike does not have yet (datahike#964)."
    (let [plain (deploy/fee (reg))
          rec   (deploy/fee (reg :query (pr-str '[:find ?a ?b
                                                  :in $before $after $empty+datoms $datoms
                                                  :where (alice/reach ?a ?b)])
                                 :rule-programs [rules-rec]))]
      (is (< plain 100000))
      (is (> rec 500000))
      (is (> rec (* 5 plain))))))

;; ============================================================================
;; Content addressing
;; ============================================================================

(deftest the-address-is-over-the-form-so-formatting-does-not-fork-it
  (let [a "[:find ?e . :in $before $after $empty+datoms $datoms :where [$after ?e :x/y _]]"
        b "[:find    ?e .\n :in $before $after $empty+datoms $datoms\n :where [$after ?e :x/y _]]"]
    (is (= (deploy/address (read-string a)) (deploy/address (read-string b))))
    (is (not= (deploy/address a) (deploy/address b))
        "hashing the string would fork on whitespace — which is why we do not")))

(deftest installing-the-same-guard-twice-deduplicates
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)]
    (d/transact c deploy/schema)
    (d/transact c (deploy/install-tx-data (reg :rule-programs [rules-nonrec])))
    (d/transact c (deploy/install-tx-data (reg :rule-programs [rules-nonrec])))
    (is (= 1 (count (d/q '[:find ?e :where [?e :invariant/address _]] @c)))
        "content address is :db.unique/identity, so the second install upserts")
    (is (= 1 (count (d/q '[:find ?e :where [?e :rules/address _]] @c)))
        "and the rule set is stored once")))

(deftest rule-sets-resolve-into-a-single-concatenated-percent-argument
  (testing "safe to concatenate because rule names are namespaced — verified
            end to end that `(alice/reach ?x)` parses and runs. Two users may
            both define `reach` and neither shadows the other."
    (let [cfg {:store {:backend :memory :id (random-uuid)}
               :schema-flexibility :write :keep-history? false}
          _ (d/create-database cfg)
          c (d/connect cfg)
          other (pr-str '[[(bob/tagged ?e) [$after ?e :other/attr _]]])]
      (d/transact c deploy/schema)
      (d/transact c (deploy/install-tx-data (reg :rule-programs [rules-nonrec other])))
      (let [uses (ffirst (d/q '[:find (distinct ?d) :where [?e :invariant/uses ?d]] @c))
            resolved (deploy/resolve-rules @c uses)
            heads (set (map (comp first first) resolved))]
        (is (= 2 (count resolved)) "both programs, concatenated")
        (is (= '#{alice/tagged bob/tagged} heads)
            "and the namespaces keep them apart")))))

;; ============================================================================
;; The walk is two independent passes
;; ============================================================================

(def ^:private four ":in $before $after $empty+datoms $datoms")

(deftest each-pass-catches-a-hidden-call-on-its-own
  (testing "the parsed pass is precise but implicit -- it relies on parser
            records being seqable and on every callable being classified
            Function or Predicate, so a new node type holding a callable would
            slip through SILENTLY. The structural pass reads the raw form and
            survives a parser change. Two mechanisms that would have to fail
            together."
    (let [struct (var-get #'deploy/head-symbols)
          parsed (var-get #'deploy/called-fns-parsed)
          q '[:find ?x . :in $before $after $empty+datoms $datoms
              :where (or [(spit "/tmp/x" "p") ?x] [$after ?x :a _])]]
      (is (contains? (struct q) 'spit) "structural pass, from the raw form")
      (is (contains? (parsed (:qwhere (datalog.parser/parse q {:implicit-rules? true})))
                     'spit)
          "parsed pass, from the tree"))))

(deftest calls-are-caught-wherever-they-hide
  (testing "measured against every place a call can sit. `filter-by-pred`
            falls through datahike's built-ins to ALL of clojure.core except
            eval, then to (resolve sym) for any namespaced symbol, then to
            Java method resolution -- so a BARE `spit` resolves, and so does
            `.getBytes`."
    (doseq [[label q rules]
            [["top level"      (str "[:find ?x . " four " :where [(clojure.core/spit \"/t\" \"p\") ?x]]") []]
             ["bare core fn"   (str "[:find ?x . " four " :where [(spit \"/t\" \"p\") ?x]]") []]
             ["inside or"      (str "[:find ?x . " four " :where (or [(spit \"/t\" \"p\") ?x] [$after ?x :a _])]") []]
             ["inside not"     (str "[:find ?e . " four " :where [$after ?e :a _] (not [(spit \"/t\" \"p\") ?e])]") []]
             ["inside or-join" (str "[:find ?e . " four " :where (or-join [?e] [(spit \"/t\" \"p\") ?e] [$after ?e :a _])]") []]
             ["java method"    (str "[:find ?x . " four " :where [(.getBytes \"s\") ?x]]") []]
             ["rule body"      (str "[:find ?x . " four " :where (a/r ?x)]")
              ["[[(a/r ?x) [(spit \"/t\" \"p\") ?x]]]"]]
             ["rule inside or" (str "[:find ?x . " four " :where (a/r ?x)]")
              ["[[(a/r ?x) (or [(spit \"/t\" \"p\") ?x] [$after ?x :a _])]]"]]
             ["second program" (str "[:find ?x . " four " :where (a/r ?x)]")
              ["[[(a/ok ?x) [$after ?x :a _]]]" "[[(a/r ?x) [(spit \"/t\" \"p\") ?x]]]"]]]]
      (is (= :function-not-allowed
             (:error (deploy/validate {:query q :rule-programs rules})))
          (str "not caught: " label)))))

(deftest ordinary-datalog-is-not-flagged
  (testing "the structural pass is deliberately over-broad, so the syntax and
            aggregate names have to be subtracted or every honest `or` is a
            refusal."
    (is (nil? (deploy/validate
               {:query (str "[:find (count ?e) . " four
                            " :where [$after ?e :a ?v] [(> ?v 1)] (not [$after ?e :b _])]")
                :rule-programs []})))))

;; ============================================================================
;; Who may guard what
;; ============================================================================

(deftest a-key-may-guard-its-own-namespace-but-not-shared-schema
  (testing "a guard on your own attribute constrains only writes you could
            already control. A guard on shared schema constrains EVERY user
            who touches it, forever — one key should not impose that."
    (is (true? (deploy/may-guard? "alice" :alice/note #{})))
    (is (false? (deploy/may-guard? "alice" :kontor.transaction/narration #{})))
    (is (true? (deploy/may-guard? "alice" :kontor.transaction/narration #{"alice"}))
        "unless governance says so")))

;; ============================================================================
;; Registration end to end
;; ============================================================================

(def ^:private chain :deploy-test)

(defn- kp [] (ident/identity!))
(defn- hx [k] (:ns k))

(defn- reg-envelope [k nonce registration]
  (let [sig (<!! (sign/sign (:private k)
                            (deploy/registration-digest chain (hx k) nonce registration)))]
    {:chain chain :sender (hx k) :public-key (:public k)
     :signature (crypto/bytes->base64 sig) :nonce nonce :registration registration}))

(defn- world []
  (let [cfg {:store {:backend :memory :id (random-uuid)}
             :schema-flexibility :write :keep-history? false}
        _ (d/create-database cfg)
        c (d/connect cfg)
        a (kp)]
    (d/transact c account/schema)
    (d/transact c deploy/schema)
    (d/transact c [{account/key-attr (hx a) :urd.account/genesis (pr-str (:genesis a)) :urd.account/balance 5000000 :urd.account/nonce 0}])
    {:conn c :alice a}))

(defn- own-guard [k]
  {:query (pr-str (list :find '?e '.
                        :in '$before '$after '$empty+datoms '$datoms
                        :where [(symbol "$after") '?e (keyword (hx k) "note") '_]))
   :rule-programs []
   :guards (keyword (hx k) "note")})

(deftest a-signed-registration-installs-a-guard-and-is-charged
  (let [{:keys [conn alice]} (world)
        before (:balance (account/account @conn (hx alice)))
        r (deploy/admit-registration @conn {:chain chain}
                                     (reg-envelope alice 1 (own-guard alice)))]
    (is (true? (:ok? r)) (pr-str r))
    (is (pos? (:fee r)))
    (d/transact conn (:apply r))
    (is (= 1 (count (d/q '[:find ?e :where [?e :invariant/address _]] @conn)))
        "the guard is installed")
    (is (= (hx alice) (ffirst (d/q '[:find ?i :where [?e :invariant/installed-by ?i]] @conn)))
        "and records who installed it")
    (is (= (- before (:fee r)) (:balance (account/account @conn (hx alice))))
        "and the fee was actually debited")))

(deftest a-user-may-not-guard-shared-schema
  (let [{:keys [conn alice]} (world)
        reg (assoc (own-guard alice) :guards :kontor.transaction/narration)
        r (deploy/admit-registration @conn {:chain chain} (reg-envelope alice 1 reg))]
    (is (false? (:ok? r)))
    (is (= :may-not-guard-that-attribute (:reason r)))
    (is (pos? (:fee r)) "and is charged for the attempt")))

(deftest an-unsigned-registration-is-refused-and-charged-nothing
  (let [{:keys [conn alice]} (world)
        bob (kp)
        forged (assoc (reg-envelope bob 1 (own-guard bob)) :sender (hx alice))
        r (deploy/admit-registration @conn {:chain chain} forged)]
    (is (false? (:ok? r)))
    (is (= :sender-key-mismatch (:reason r)))
    (is (zero? (:fee r)))))

(deftest a-malicious-registration-is-refused-through-the-full-path
  (testing "the RCE, end to end: signed by a funded key, correct nonce, and
            still refused — by validation now, not by a blanket ban on the
            whole namespace."
    (let [{:keys [conn alice]} (world)
          payload (pr-str (list :find '?x '.
                                :in '$before '$after '$empty+datoms '$datoms
                                :where [(list 'clojure.core/spit "/tmp/urd-canary" "x") '?x]))
          reg {:query payload :rule-programs [] :guards (keyword (hx alice) "note")}
          r (deploy/admit-registration @conn {:chain chain} (reg-envelope alice 1 reg))]
      (is (false? (:ok? r)))
      (is (= :invalid-registration (:reason r)))
      (is (= :function-not-allowed (get-in r [:error :error])))
      (is (not (.exists (java.io.File. "/tmp/urd-canary")))))))

(deftest a-registration-cannot-be-replayed
  (let [{:keys [conn alice]} (world)
        env (reg-envelope alice 1 (own-guard alice))
        r1 (deploy/admit-registration @conn {:chain chain} env)]
    (d/transact conn (:apply r1))
    (let [r2 (deploy/admit-registration @conn {:chain chain} env)]
      (is (false? (:ok? r2)))
      (is (= :bad-nonce (:reason r2))))))
