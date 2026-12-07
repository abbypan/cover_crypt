# LP-Covercrypt: unified Lean model

This dependency-free Lean 4 project connects the paper's static authorization
semantics and an abstract offline migration state machine through the **same**
`SpecAuth` and compiler-correctness theorem. It is a mathematical reference model,
not a verification of the Rust implementation or the cryptographic primitives.

## Reproduce

The project uses Lean **4.27.0** and matching Lake, the default toolchain on the
validation host, with that version recorded in `lean-toolchain` for reproducibility. No separate toolchain
is bundled in the project. On another host, follow the official
[Lean installation instructions](https://lean-lang.org/install/) to obtain the
same version. No Mathlib or other Lake dependency is required. With `lean`,
`lake`, `rg`, and `sha256sum` available:

```sh
cd formal/lean
bash check.sh
```

`lake build` checks the model/proofs and builds `.lake/build/bin/lp_policy_check`,
the opt-in `.lake/build/bin/lp_output_check` complete-output validator, and the
test-only `.lake/build/bin/lp_policy_probe` and `lp_wire_probe` batch adapters.
`Examples.lean` and `Checks.lean` check
symbolic witnesses and executable positive/negative cases; the latter also runs
the Boolean checker. `Audit.lean` prints the transitive axiom
dependencies of the public theorem interfaces. The intended foundational
dependencies are only Lean's `propext`, `Classical.choice`, and `Quot.sound`;
there are no project axioms, admitted proofs, or native-evaluation proof shortcuts.
The checker rejects placeholders, treats audit warnings as errors, checks that
Lean and Lake resolve the same compiler, and records the version and timestamp.
It prints source hashes only after successful verification.
The current composed byte-to-source proof audit and source hashes are in
`../../benchmark-results/output-composed-20261207.log`. The preceding byte-binding
audit is in `../../benchmark-results/output-boundary-20261207.log`. The earlier output audit
is retained in `../../benchmark-results/lean-verification-output-20261207.log`; the earlier
`lean-verification.log` remains bound to the original measurement campaign.
By default the checker uses
`lean` and `lake` from `PATH`. If those executables are not on `PATH`, set
`LPCOVERCRYPT_LEAN` and `LPCOVERCRYPT_LAKE` to their paths; both must still match
the version recorded in `lean-toolchain`.

## Model and proof coverage

| Module | Objects and results |
| --- | --- |
| `LPCovercrypt/Model.lean` | Dimension-typed attributes, bounded partial orders, resolved Boolean syntax, independent branch derivations, DNF correctness, rejection of incomparable occurrences, greatest-value normalization, occurrence-level key and ciphertext meanings. |
| `LPCovercrypt/Static.lean` | Finite-list minimal requirements, key/ciphertext adequacy, exact authorization, downward closure, subsumption preservation, the ideal shared-domain subset, explicit maximum completion, omission isolation, broadcast isolation, injective encoding. |
| `LPCovercrypt/Properties.lean` | Whole-expression strictness with an uncovered witness, complete-policy preservation, branchwise monotonicity, concrete explicit-attribute expansion and dimension locality, and the limitation of pure pass/reject validation. |
| `LPCovercrypt/Rewriting.lean` | Necessary/sufficient mutual-coverage criteria for key downward closures and ciphertext upward closures, source-policy connection, and opposite maximal-key/minimal-ciphertext pruning directions. |
| `LPCovercrypt/Output.lean` | Complete Cartesian enumeration of registered values, executable source key/minimal ciphertext membership, and sound/complete validation of a supplied finite output set. |
| `LPCovercrypt/Wire.lean` | Executable canonical unsigned LEB128 encoder and byte/right binding gate; identifier roundtrips, ID-list/tuple injectivity, accepted-binding uniqueness, broadcast isolation, and intersection preservation. |
| `LPCovercrypt/BoundOutput.lean` | Composition of byte-binding and exact-output checks: accepted key/ciphertext bytes intersect iff the independent source authorization holds; source-registration witnesses and bottom coverage make the finite-domain premise explicit. |
| `LPCovercrypt/OutputRuntime.lean`, `OutputChecker.lean` | Opt-in complete-output JSON/byte bridge; candidate decoding is checked by the verified re-encoder before invoking output validation. JSON, metadata resolution, authenticity and hook fidelity remain trusted; candidate decoding availability is not proved. |
| `WireProbe.lean` | Test-only adapter for the same verified byte/right gate; accepts deliberately wrong candidate coordinates and compares encodings with a production Rust test harness. |
| `LPCovercrypt/Executable.lean` | Executable Boolean DNF/normalization, validity and authorization checks, and a finite-inventory migration checker proved sound and complete for `PlanOK`. |
| `LPCovercrypt/Translation.lean` | Executable source-producing maximum completion for whole Boolean policies; rejection before translation, valid output, and equality with ideal unrestricted key rights. |
| `LPCovercrypt/Migration.lean` | Arbitrary candidate plans, review/verification gates, compatibility and strict activation, rejection, replacement/reverification, failure, approved rollback, and induction over all reachable states. |
| `LPCovercrypt/Runtime.lean`, `Checker.lean` | Checked concrete hierarchy/anarchy order instance and executable JSON bridge for opt-in migration authorization checking. JSON decoding, external evidence and bindings are trusted, not proved faithful. |
| `PolicyProbe.lean` | Test-only batch adapter invoking verified validity/authorization functions on the bounded rewrite corpus; JSON decoding and the probe inventory remain trusted. |

The statements are parameterized by dimensions, typed value domains, policies,
users, objects, and plaintexts. There is no fixed corpus size or trace-length bound.
The paper's finite access structures instantiate this more general mathematical
model. Compiler right sets are predicates: the model does not verify Rust's
Cartesian-product enumeration, storage representation, or complexity bound.
The separate output checker has its own proved finite Cartesian enumeration.
The executable layer additionally requires complete finite dimension/user/object
lists and computable comparisons. It does not impose any fixed list-size bound
or require enumerating the entire right universe for inventory checking. The new
whole-output path does enumerate all registered rights, with the resource caps below.

### Complete-output validation and the cryptographic handoff

`enumerate_complete` proves that `enumerateRights` visits precisely all tuples
whose coordinates belong to the supplied registered value lists. `keyMember_correct`
and `ciphertextMember_correct` connect executable membership to `SourceKey` and
the minimal source requirements `SourceX`, respectively. `checkRegisteredOutput_correct`
establishes both directions: acceptance iff the resolved source is valid, every
supplied output belongs to the registered domain, and membership agrees with the
appropriate source meaning at **every registered right**. This is exact-set
validation, not equality on a sampled authorization matrix. In particular the
ciphertext check rejects redundant non-minimal requirements even if they would
preserve authorization. The cardinality bound is an adapter limit, not a theorem
assumption. Whole-input validity is checked before output comparison.

`OutputRuntime` receives the original resolved tree, complete registered dimensions
and attribute-ID map, and the actual encoded right set. The adapter checks canonical
LEB128, ID uniqueness/order, one attribute per dimension, duplicate rights, and
registered IDs, then invokes `Wire.check` on each candidate tuple and the original
bytes before calling the proved output decision function. The bound is 1--5
dimensions, 1--8 concrete values per dimension plus maximum/bottom, at most 4,096
registered tuples, 64 source branches, and depth 128. Zero-dimensional/empty
dimensions and larger structures are refused by this prototype even though the
abstract semantics can cover them. The command takes a JSON array of 1--128
outputs and returns one result per output. Invalid wire data rejects the batch;
semantically invalid sources or unequal outputs return `accepted: false`.

The Rust `generate_user_secret_key_checked` and `encaps_checked` APIs compile
once, invoke the supplied validator on the full output, and pass the same set
directly to the core only after acceptance. A key-check refusal precedes MSK
mutation. Refusing an encapsulation does not undo an earlier, separate issuance.
The example's external-process adapter checks a request digest, result schema,
role, right count, and acceptance. It is opt-in: ordinary APIs and migration
activation paths do not silently enable this check. An always-accept callback
does not provide an assurance claim.

The proof does **not** establish JSON/name resolution, metadata authenticity,
the Rust encoder, total success of candidate decoding, faithful Rust-to-checker
handoff, or cryptographic correctness. The checked snapshot is assumed authentic
and fixed. The verified byte gate establishes safety of accepted decoding proposals;
tests of external integration are not a verified Rust refinement.
The separately retained `output-validation-20261207-complete*` campaign exercises
complete output sets, insertions/deletions, actual core calls and cost. The
migration checker remains an independent check of the approved finite inventory.
The paper's complete-output translation-validation theorem quantifies over any
candidate set, not just compiler-produced sets; it does not assume that the
producer is correct. The `output-semantic-faults-20261207*` follow-up connects the
existing broadcast-folding, absorption and pooling compiler mutants to the
unchanged output hook. All six faulty issuances (three faults, two encryption
modes) stop before key generation and MSK mutation; healthy and unaffected mutant
controls still pass. This tests the trusted integration, not a proof of that bridge.

### Verified canonical byte/right binding

`Wire.encodeId` emits unsigned LEB128 using ten-byte fuel for 64-bit identifiers.
`readPrefix_encode` proves prefix decoding of a canonical identifier restores its
value and leaves an arbitrary suffix unchanged. `readIds_encode` lifts this to
lists; `encodeIds_injective` rules out collisions between bounded ID lists.

The registry is a finite list of ID/dimension/value entries. `registryOK` checks
the 64-bit bound, excludes bottom entries, and checks that each ID resolves to
its stated owner. `validRight` requires each non-bottom coordinate to occur in
the registry. The encoder selects matching entries, sorts their IDs, and concatenates
their canonical LEB128 bytes. `encode_injective` proves distinct registered tuples
cannot have equal bytes under a checked registry.

`Wire.check` validates a proposed tuple and compares its re-encoding with the
supplied bytes. `check_correct` and `check_roundtrip` prove the executable gate's
exact acceptance condition and acceptance of correct canonical pairs.
`accepted_unique` excludes ambiguous accepted decoding; `broadcast_iff` identifies
empty bytes exclusively with the all-bottom tuple. `checked_intersection` lifts
accepted byte/tuple bindings to key/ciphertext-set intersection. These theorems
quantify over arbitrary candidate proposals, not just outputs from the parser.

`OutputRuntime.decodeRight` invokes this gate after its existing candidate decoder.
Thus the candidate decoder is not assumed correct for **safety of accepted
bindings**, but it can still reject a good input; no decoder-availability theorem
is claimed. JSON extraction, construction/authenticity of the metadata snapshot,
and transport/handoff of the checked bytes remain trusted. The canonical Lean
encoder is proved, not Rust's encoder or a refinement of Rust's serialization.

The `output-boundary-20261207*` campaign compares the actual production encoder
with the verified encoder on 64 rights under all six dimension orderings
(384 checks), and on 30 ID-boundary cases. All 4,032 incorrect pairings and
12 malformed cases reject.
It reruns complete-output mutation/core-call regressions with the gate enabled,
checks the adapter limits in real calls, and records separate 512/1,024/4,096-right
time/RSS measurements. The root README gives the test design, costs, and commands.

### Composed byte-to-source authorization

`BoundOutput.check` is the conjunction of the two gates used by the output runtime:
every proposed byte/right binding passes `Wire.check`, and the decoded set passes
`checkRegisteredOutput`. The runtime executes these stages separately; the theorem
does not claim that its JSON/error-handling code has been verified.

`BoundOutput.checked_authorization` quantifies over arbitrary candidate byte/right
lists for both roles, not only compiler outputs. On one hierarchy, registered-value
universe and ID map, if both checks accept, their byte sets intersect **iff**
`SpecAuth` holds for the resolved sources. The proof composes
`checked_intersection`, `checkRegisteredOutput_correct`, and
`specification_minimization`; it does not assume producer or candidate-decoder
correctness, and does not postulate an injective external encoder.

For completeness the registered lists must contain bottom and every attribute
occurring in the ciphertext source. `RegisteredSource` states the latter directly
on syntax. `branch_registered` and `source_requirement_registered` prove that
every source requirement, including a minimal authorization witness, is in the
enumerated universe. This is not an assumption that the candidate output is
already correct. The runtime resolves both policy roles to the supplied structure;
the external resolution/binding remains a stated premise. A new regression rejects
unresolved values even when paired with empty candidate outputs.

`Checks.lean` contains five kernel-checked acceptance/rejection cases and a
non-vacuous instance of the composed authorization theorem. Its uses of
`decide +kernel` are kernel reduction, not native proof shortcuts. External source
and snapshot authenticity, faithful JSON transport, and unchanged checked-byte
handoff to cryptography remain trusted, as before. The new theorem adds no claim
of decoder availability, full Rust verification, or cryptographic security.

The `output-composed-20261207*` campaign reruns exact-output mutations and actual
core calls, then repeats all 12 checked/unchecked cost cells with the current
byte-binding gate enabled. It supersedes the pre-byte-gate workflow timing in the
paper, not the separately measured 512--4,096-right checker-only boundary study.

### Cost of the current complete-output checker

For `N` registered tuples, `M` supplied rights and `d` dimensions, `checkExact`
uses linear lists. Its output-range and membership comparisons require at most
`O((N+1)(M+1)(d+1))` coordinate comparisons. For full outputs (`M=N`) this
component is quadratic in universe size. The adapter's pairwise duplicate check
adds `O(M^2(d+1))` coordinate comparisons; its `M<=N` limit keeps that within the
same asymptotic bound. These count comparisons, not wall time: source validity,
DNF/normalization and expected-membership evaluation, tuple lookup, byte decoding,
registry checks and re-encoding add costs. In particular the bound is not a fitted
explanation of the measured 2.31-second result, nor a mechanized complexity proof.

### Static semantic correspondence

`Branch` defines source choices inductively; `dnf` computes lists independently.
`dnf_correct` connects them. `RawKey` and `RawRequirement` characterize the greatest
explicit occurrence in each coordinate without calling the normalizer.
`normalize_key` and `normalize_requirement` establish correspondence with the
greatest-value fold. Validation checks *all* occurrence pairs before normalization,
so a maximum does not mask incomparable anarchic values. An invalid branch rejects
the whole expression, including when another disjunct is valid.

`SpecAuth` directly asks whether one raw requirement branch is covered by one raw
grant branch. It does not call DNF, normalization, rights enumeration, or ciphertext
minimization. `raw_ciphertext_adequacy`, `key_adequacy`, and `authorization_correct`
connect this contract to compiled sets for valid resolved policies. The helper
`SourceX` still describes the optimized representation; it does not define the
contract. `specification_minimization` proves equivalence to the former
minimal-requirement presentation, preserving existing experimental decisions.
`minimal_below` proves the finite-minimal-witness lemma;
`ciphertext_subsumption` uses downward closure, not arbitrary-key assumptions.
The unrestricted comparator is the paper's ideal shared-domain `U`, not stock
Covercrypt. The abstract encoder theorem assumes injectivity; `Wire.lean`
separately proves it for the executable canonical encoder over registered tuples.
Neither result verifies Rust's encoder. Source syntax is not quotiented by
Boolean absorption.

Parsing bytes/strings, name resolution, delimiter rules, protected-name mutation,
and serialization are outside the model. Validity/rejection theorems start at
typed, resolved expressions. Internally defined helper predicates on invalid
expressions do not constitute an accepted source denotation.

### Expression-level properties and pure validation

`translateChecked` validates all original DNF branches before normalization,
fills omitted coordinates with explicit maxima, and
constructs a new Boolean source expression. `checked_translation_preserves`
proves valid input/output and `Key (translate E) = UniversalKey E` extensionally.
This is an authority-preserving translation of the ideal shared-domain `U`, not
a verified translator for arbitrary stock-library material or different domains.

`expression_strictness` constructs a non-bottom completion at an omitted
coordinate. Its hypothesis explicitly excludes regeneration by another disjunct.
`complete_policy_preservation` proves equality when every branch is complete.
`key_branch_expansion` lifts coordinatewise increases to expression-level inclusion.
`explicit_raise_valid`, `explicit_raise_monotone`, and `explicit_raise_local`
analyze the concrete edit `E AND D::v` when `v` dominates that coordinate in every
old branch. It preserves validity, enlarges rights monotonically, and adds no
projection onto the other dimensions. In particular this applies to a maximum;
it preserves anarchy rejection rather than treating incomparable values as valid.

`validator_cannot_be_exact` concerns only a mandatory pass/reject gate that
leaves an accepted key policy and its unrestricted compilation unchanged. Given
an intended ciphertext and a second ciphertext accepted only by unrestricted
completion, passing preserves the extra access while rejection loses the intended
access. A valid two-dimensional fixture proves these premises are satisfiable.
This is not an impossibility claim about annotated policies, semantic rewriting,
right selection, request-time authorization, or wrappers implementing LP semantics.

### Migration correspondence and assumptions

`Context` fixes the frozen users/objects, actual old authorization `oldAuth`, an
independently approved `target`, and original plaintexts. Preserve targets use
equality with `oldAuth`; reduce targets use inclusion. The context explicitly
requires `target` to be included in `oldAuth`. New grants require a separately
approved context rather than being silently covered by this theorem.

`prepare` can introduce an arbitrary plan. `verify` requires valid target
policies, exactly the approved source authorization matrix (including empty rows
for unissued users), and equal plaintexts. `compiled_target` derives the compiled
matrix using static `authorization_correct`; compiled correctness is not assumed
as another migration axiom. `replace` invalidates verification. Only a verified
plan can activate, and failures discard unpublished candidates. Activation is one
atomic model step. Compatibility keeps the explicit legacy path; strict mode
closes it. Neither mode retries a denied LP request in the legacy domain.

The invariant proves that every reachable verified/active plan passed the gate.
Consequently, active LP access equals the target and service reads do not add
authority relative to the old matrix. `approved_activation_reachable` witnesses a
successful path for every plan satisfying the gate; invalid plans cannot activate.
Rollback requires explicit approval and restores legacy service: it may restore
rights removed by the LP target. The model **does not** claim monotone reduction
relative to the target across rollback. Retained old copies retain old authority.

### Executable verification gate

`FiniteDomain` supplies a complete dimension list and a Boolean order test with
a correctness proof. `Inventory` supplies complete finite user/object lists.
`ExecutablePlan` uses Boolean issuance flags, typed policies, and decidable
plaintext equality. No classical decision procedure is used by the executable
definitions. DNF, validity, normalization, and raw-clause matching are computed;
`valid_correct`, `auth_correct`, and `auth_spec` connect them to the same static
semantics, including the ciphertext-subsumption lemma.

`checkPlan_correct` proves `checkPlan p = true` iff `PlanOK p.model`: all object
policies are valid, all issued-key policies are valid, every supplied target
decision matches (including unissued users), and every plaintext is unchanged.
`checked_verify` supplies the abstract verified-state transition;
`checked_compiled_target` establishes exact compiled target authorization, and
`checked_activation` supplies a successful activation trace in either mode.

The approved target's inclusion in the old relation remains a context condition,
not a claim that the checker infers intent or establishes actual old decryptions.
The theorem assumes faithful input bindings and complete enumeration of the
frozen model universe. It compares plaintext values, not cryptographic hashes.
It neither proves hash collision resistance nor checks actual files, signatures,
key delivery, or storage publication. The optional runtime bridge described below
executes its authorization portion; no equivalence proof covers the Rust/Python tools.

Assumptions include a trusted reviewer, complete and frozen inventory, truthful
plaintext/authorization checks, authentic domain-to-material binding, independently
keyed domains, and an atomic domain-aware reader/activation abstraction. These are
proof preconditions, not verified implementation features. No liveness, power-loss
durability, distributed concurrency, actual key delivery, cryptographic separation,
secure erasure, or historical-copy revocation theorem is claimed.

### Runtime authorization bridge

`migrate_domain verify-model` first performs the existing complete cryptographic
verification and then exports original parsed/resolved trees, issuance flags,
approved decisions, and observed old/new decryptions. It exports neither secret
keys nor plaintext. The controller's `activate --lean-checker PATH` runs
`lp_policy_check` before public export or pointer publication, requires a successful
result with matching approval digest, stage digest and pair count, and records it
in the activation receipt. The option is additive: the original measured path
does not invoke Lean and its timings do not include this gate.

The bridge instantiates `checkPlan` with `Unit` plaintexts **only to check
authorization**, using a kernel-checked concrete order and complete `Fin` inventories.
Rust independently checks actual plaintext equality and cross-domain decryption
failure. The JSON adapter checks matrix shape, unique IDs and name/rank bounds;
observed decisions must equal the approved target, which must preserve or reduce
the supplied old relation. These external loops, decoding, provenance, and process
bindings are not verified refinements of the abstract model. Source policies are
limited to 128 parse depth and 64 DNF branches, with 1--5 dimensions, 1--8 concrete
attributes per dimension, and 1--64 users/objects in this prototype.

`semantic-assurance-20261207.*` records three semantic mutants, checked actual
decryptions, four fresh migration stages, and eight opt-in activations. The result-
binding ablation removes binding checks from a cached-success predicate only; it
does not claim to bypass the complete controller or its other verification gates.

`semantic-rewrites-20261207-final*` separately enumerates 2,849 bounded source
expressions and compares both roles against all 16 tuple probes. The Python
occurrence oracle and Rust compiler agree with Lean on 86,240 valid decisions;
154 inputs are rejected. The general rewrite criteria are proved for arbitrary
finite generator lists, not just these expressions. Key pruning retains maximal
generators, whereas ciphertext pruning retains minimal requirements. A rewrite
pipeline must validate the original input before pruning.

`pruned_key_adequacy` connects maximal-generator pruning directly to the valid
source-key contract. The Rust key compiler now validates every original branch,
deduplicates normalized clauses, removes strictly dominated generators, and only
then enumerates their lower closures. This is an implementation guided by the
proved rule, not an extraction or a proof of the Rust code. The separately hashed
pruning campaign compares complete encoded right sets against the prior
expand-then-deduplicate path and measures equal-authority compilation costs.

For an unverified comparison only, `benches/reference_authorization.py` checks
the same resolved-tree evidence with an independent occurrence-based algorithm.
The controller's `--reference-checker` option records `reference_authorization`,
not `lean_authorization`; the options are mutually exclusive. Agreement in fault
detection measures independence of the semantic check, not a unique detection
advantage of Lean. The kernel-checked theorem concerns the Lean decision core;
neither executable's external bindings are proved.

The paired fault study mutates only disposable compiler builds. With accurate
targets, both activation paths reject all 12 erroneous trials. With correlated
erroneous targets matching faulty compiled/decrypted decisions, the original path
activates in 12 trials while the Lean-gated path rejects all 12 against the
unchanged source contract. Both paths accept 12 correct controls. This establishes
the extra consistency check, not correctness of an operator's intended target or
protection against a malicious authority. Neither the patch nor its test-only
environment switch is installed in the workspace compiler.

## Paper integration

The main security and migration sections state the checked model results and
their boundaries. The appendix retains a concise verification summary and trusted
base alongside compiler pseudocode. This README provides the detailed theorem
mapping and reproduction commands; the root experiment README records operational
assumptions and limits. Handwritten proofs and experiments remain distinct evidence;
neither is relabelled as machine-checked Rust.
