# LP-Covercrypt: unified Lean model

This dependency-free Lean 4 project connects the paper's static authorization
semantics and an abstract offline migration state machine through the **same**
`SpecAuth` and compiler-correctness theorem. It is a mathematical reference model,
not a verification of the Rust implementation or the cryptographic primitives.

## Reproduce

Install Lean using the official [Lean installation instructions](https://lean-lang.org/install/).
The checked-in `lean-toolchain` pins Lean **4.19.0**. No Mathlib or other Lake
dependency is required. With `lean`, `lake`, and `rg` available:

```sh
cd formal/lean
bash check.sh
```

`lake build` checks the model and proofs. `Audit.lean` prints the transitive axiom
dependencies of the public theorem interfaces. The intended foundational
dependencies are only Lean's `propext`, `Classical.choice`, and `Quot.sound`;
there are no project axioms, admitted proofs, or native-evaluation proof shortcuts.
The checker rejects placeholders and treats audit warnings as errors.
The repository's recorded run and source hashes are in
`../../benchmark-results/lean-verification.log`. To use an unpacked official
toolchain without changing the system installation, set `LPCOVERCRYPT_LEAN` and
`LPCOVERCRYPT_LAKE` to its `lean` and `lake` executable paths when invoking the
checker. These overrides do not bypass the pinned-version check.

## Model and proof coverage

| Module | Objects and results |
| --- | --- |
| `LPCovercrypt/Model.lean` | Dimension-typed attributes, bounded partial orders, resolved Boolean syntax, independent branch derivations, DNF correctness, rejection of incomparable occurrences, greatest-value normalization, occurrence-level key and ciphertext meanings. |
| `LPCovercrypt/Static.lean` | Finite-list minimal requirements, key/ciphertext adequacy, exact authorization, downward closure, subsumption preservation, the ideal shared-domain subset, explicit maximum completion, omission isolation, broadcast isolation, injective encoding. |
| `LPCovercrypt/Migration.lean` | Arbitrary candidate plans, review/verification gates, compatibility and strict activation, rejection, replacement/reverification, failure, approved rollback, and induction over all reachable states. |

The statements are parameterized by dimensions, typed value domains, policies,
users, objects, and plaintexts. There is no fixed corpus size or trace-length bound.
The paper's finite access structures instantiate this more general mathematical
model. Compiler right sets are predicates: the model does not verify a concrete
Cartesian-product enumeration, storage representation, or complexity bound.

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
