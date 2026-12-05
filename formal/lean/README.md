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

`lake build` checks the model and proofs. `Examples.lean` and `Checks.lean` check
symbolic witnesses and executable positive/negative cases; the latter also runs
the Boolean checker. `Audit.lean` prints the transitive axiom
dependencies of the public theorem interfaces. The intended foundational
dependencies are only Lean's `propext`, `Classical.choice`, and `Quot.sound`;
there are no project axioms, admitted proofs, or native-evaluation proof shortcuts.
The checker rejects placeholders, treats audit warnings as errors, checks that
Lean and Lake resolve the same compiler, and records the version and timestamp.
It prints source hashes only after successful verification.
The repository's recorded run and source hashes are in
`../../benchmark-results/lean-verification.log`. By default the checker uses
`lean` and `lake` from `PATH`. If those executables are not on `PATH`, set
`LPCOVERCRYPT_LEAN` and `LPCOVERCRYPT_LAKE` to their paths; both must still match
the version recorded in `lean-toolchain`.

## Model and proof coverage

| Module | Objects and results |
| --- | --- |
| `LPCovercrypt/Model.lean` | Dimension-typed attributes, bounded partial orders, resolved Boolean syntax, independent branch derivations, DNF correctness, rejection of incomparable occurrences, greatest-value normalization, occurrence-level key and ciphertext meanings. |
| `LPCovercrypt/Static.lean` | Finite-list minimal requirements, key/ciphertext adequacy, exact authorization, downward closure, subsumption preservation, the ideal shared-domain subset, explicit maximum completion, omission isolation, broadcast isolation, injective encoding. |
| `LPCovercrypt/Properties.lean` | Whole-expression strictness with an uncovered witness, complete-policy preservation, branchwise monotonicity, concrete explicit-attribute expansion and dimension locality, and the limitation of pure pass/reject validation. |
| `LPCovercrypt/Executable.lean` | Executable Boolean DNF/normalization, validity and authorization checks, and a finite-inventory migration checker proved sound and complete for `PlanOK`. |
| `LPCovercrypt/Translation.lean` | Executable source-producing maximum completion for whole Boolean policies; rejection before translation, valid output, and equality with ideal unrestricted key rights. |
| `LPCovercrypt/Migration.lean` | Arbitrary candidate plans, review/verification gates, compatibility and strict activation, rejection, replacement/reverification, failure, approved rollback, and induction over all reachable states. |

The statements are parameterized by dimensions, typed value domains, policies,
users, objects, and plaintexts. There is no fixed corpus size or trace-length bound.
The paper's finite access structures instantiate this more general mathematical
model. Compiler right sets are predicates: the model does not verify a concrete
Cartesian-product enumeration, storage representation, or complexity bound.
The executable layer additionally requires complete finite dimension/user/object
lists and computable comparisons. It does not impose any fixed list-size bound
or require enumerating the entire right universe.

### Static semantic correspondence

`Branch` defines source choices inductively; `dnf` computes lists independently.
`dnf_correct` connects them. `RawKey` and `RawRequirement` characterize the greatest
explicit occurrence in each coordinate without calling the normalizer.
`normalize_key` and `normalize_requirement` establish correspondence with the
greatest-value fold. Validation checks *all* occurrence pairs before normalization,
so a maximum does not mask incomparable anarchic values. An invalid branch rejects
the whole expression, including when another disjunct is valid.

`key_adequacy`, `ciphertext_adequacy`, and `authorization_correct` are restricted to
valid resolved policies. `minimal_below` proves the finite-minimal-witness lemma;
`ciphertext_subsumption` uses downward closure, not arbitrary-key assumptions.
The unrestricted comparator is the paper's ideal shared-domain `U`, not stock
Covercrypt. The encoder theorem assumes injectivity; it does not prove the actual
byte encoder injective. Source syntax is not quotiented by Boolean absorption.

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
key delivery, or storage publication. The Lean reference checker is not wired to,
or proved equivalent to, the existing Rust/Python migration tools.

Assumptions include a trusted reviewer, complete and frozen inventory, truthful
plaintext/authorization checks, authentic domain-to-material binding, independently
keyed domains, and an atomic domain-aware reader/activation abstraction. These are
proof preconditions, not verified implementation features. No liveness, power-loss
durability, distributed concurrency, actual key delivery, cryptographic separation,
secure erasure, or historical-copy revocation theorem is claimed.

## Paper integration

The main security and migration sections state the checked model results and
their boundaries. The supplementary proof section records the formal-to-paper
mapping and reproduction command. Existing handwritten proofs and experiments
remain distinct evidence; neither is relabelled as machine-checked Rust.
