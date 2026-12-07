# LP-Covercrypt: Paper Experiments

This repository retains the experiments reported in the paper's main text.
All retained results are files directly under `benchmark-results/`; do not
create per-run result subdirectories. Fresh runs of the native/full-cost and
migration suites use distinct filename prefixes.

## Retained evidence

| Main-text question | Data | Reproduction entry point |
| --- | --- | --- |
| RQ1: native authorization expansion | `full-cost-20261207-b01-reference-*.json`; shared `classic-*.csv` / `hybridized-*.csv` | `run_full_cost_evaluation.py`, `run_evaluation.sh` |
| RQ2: Boolean semantics, encoded rights, compatibility | `unit-validation.*`, `boolean-cross-build.json`, `key-rights-cross-build.json`, `compatibility-matrix.json` | default Rust tests, `run_cross_version_validation.sh` |
| RQ3: complete local costs and authority-side growth | 180 `full-cost-20261207-b*.json` files and `full-cost-20261207-*` reports/provenance | `run_full_cost_evaluation.py` |
| RQ4: migration and lifecycle limits | `migration-20261207.*`, its source/manifest, and default Rust tests | `run_migration_validation.py` |
| RQ2/RQ4: application-inspired Boolean policies and controlled migration costs | `review-20261207-*` | `run_review_evaluation.py` |
| RQ4: paired compatibility / strict migration comparison | `migration-modes-20261207-*` | `run_migration_modes.py` |
| RQ2/RQ4: targeted ablations and checked activation | `semantic-assurance-20261207*` | `run_semantic_assurance.py` |
| RQ2/RQ4: bounded rewrites and paired shared-fault activation | `semantic-rewrites-20261207-final*` | `run_rewrite_validation.py` |
| RQ2/RQ3/RQ4: proof-guided pruning and original/reference/Lean comparison | `proof-guided-20261207*` | `run_pruning_comparison.py` |
| RQ2/RQ3: complete output validation and current byte-bound workflow cost | `output-composed-20261207*` | `run_output_validation.py` |
| RQ2: semantic compiler faults rejected before cryptographic use | `output-semantic-faults-20261207*` | `run_output_semantic_faults.py` |
| RQ2/RQ3: verified byte binding and near-limit output checking | `output-boundary-20261207*` | `run_output_boundary.py` |

Static and migration proofs are separately checked by the dependency-free
[Lean project](formal/lean/README.md); the current composed byte-to-source proof audit is in
`benchmark-results/output-composed-20261207.log`. The preceding byte-binding audit is
in `benchmark-results/output-boundary-20261207.log`, and the earlier output-checker
audit remains in `benchmark-results/lean-verification-output-20261207.log`. The earlier
`lean-verification.log` remains part of the original measurement provenance.

The retired appendix's standalone stratified decrypt timings and compiler-only
scaling experiment are not retained or run. Earlier partial migration runs,
development smoke archives, and unrelated Criterion reports/drivers have also
been removed. Scaling reported in RQ3 remains part of the full-cost suite.

The shared-corpus CSVs and derived reports have been regenerated for the current
run. They record authorization/right-set evidence only; performance measurements
come from the separate full-cost and controlled migration suites.

## Baselines and workloads

The fixed baseline is public Covercrypt v15 at commit
`089a548d4373dd099a57bb1c5219ad0a4cf25fe4`.

- **Native Covercrypt:** unchanged library sources and original attributes, with a
  36-right SEC/DPT/CTR universe.
- **CC+T:** v15 with a registered maximum in every dimension and key-only
  adapter `T`, sharing LP's 80-right universe.
- **LP:** structural maxima and default-minimal key-policy compilation.

Native comparison measures local system costs on the stated workloads. CC+T isolates omission behavior
on a shared domain; it must not be described as stock v15. On anarchic key
policies, `T` expands `D::$` to the maximum and concrete alternatives.
Ciphertext policies are never translated, and `T` is identity on token-free
policies.

The shared **Full** corpus has 79 non-broadcast single conjunctions per side:
6,241 pairs per mode. **Token-free** excludes every policy containing `$`,
leaving 35 policies and 1,225 pairs. The **Native** run uses those 35 source
policies with all three variants, including stock's original universe.

Classic and Hybridized are separate uniform-mode experiments; the latter adds
ML-KEM-512 to each non-bottom right. The shared corpus/full-cost payloads have
34 bytes without associated data; the additional review workloads below use
1 KiB or 1 MiB. Mixed per-attribute modes are not systematically evaluated.

Expected authorization counts per uniform mode, relative to the independent
default-minimal specification:

| Corpus / scheme | TP | FP | TN | FN |
| --- | ---: | ---: | ---: | ---: |
| Native Covercrypt / CC+T | 214 | 352 | 659 | 0 |
| Native LP | 214 | 0 | 1,011 | 0 |
| Full CC+T | 1,135 | 1,442 | 3,664 | 0 |
| Full LP | 1,135 | 0 | 5,106 | 0 |

These are synthetic-corpus counts, not deployment error rates or ETSI violations.
The Token-free shared-domain slice is not a stock size baseline.

## Requirements and provenance

Run from the repository root on Linux with Bash, Git, tar, Rust/Cargo, Python 3,
and `taskset` / `nproc` for pinned runs. Ensure the baseline Git object exists:

```bash
git rev-parse --verify '089a548^{commit}'
cargo fetch --locked
```

Runners build offline with one tracked `Cargo.lock` for both implementations.
Temporary checkouts are removed after use. The Criterion development dependency
remains in that shared lockfile for compatibility with unmodified v15, but its
standalone benchmark is not an artifact experiment.

The current shared-domain corpus, cross-build checks, default tests, and all four
dated campaigns use clean LP revision
`d139c21f4013356aeca60f6af5cdac0fa9cb57c1`, Rust/Cargo 1.100.0, and Arch Linux
kernel 7.3.5-arch1-1 on Ryzen 9 5900 / 62.7 GiB RAM. Filename suffix `20261207`
identifies the run by its local start date (Asia/Shanghai). The shared corpus uses
12 pinned workers; full-cost and controlled migration timings use one pinned CPU.
The unified log is `benchmark-results/all-experiments-20261207.log`; independent
report/control tests are recorded in `benchmark-results/report-tests-20261207.log`.

Each dated campaign retains its own measured-source archive and checksum manifest.
Earlier `full-cost-source.tar.gz`, `migration-breadth-source.tar.gz`,
`review-bc-main-source.tar.gz`, and `migration-modes-main-source.tar.gz` remain
immutable historical snapshots with their original build context. The current
paper uses the dated rerun, not pooled historical measurements. Rewriting any
measured-source archive would break its recorded checksum chain.

The artifact uses the `BUSL-1.1` license declared in `Cargo.toml`.

## Reproduce the main-text experiments

Commit source/runner changes before using the unified driver:

```bash
benches/run_all_evaluation.sh
```

The driver fixes a clean source HEAD, rejects changes between stages, and runs:

1. the complete default Rust tests, including Boolean and lifecycle checks;
2. cross-build Boolean, encoded-right, and compatibility validation;
3. the Full shared-domain authorization corpus;
4. native stock / CC+T / LP complete costs and 2–5-dimension scaling;
5. the eight fresh-domain migration scenarios;
6. application-inspired Boolean comparisons and controlled local migration costs;
7. paired compatibility-coexistence / strict-cutover admission and cost comparisons.

The shared semantic manifest covers stages 1–3. Full-cost and migration runs
retain their own source archives and manifests. The default fresh-run prefixes
are `full-cost-reproduction`, `migration-reproduction`, and
`review-reproduction`, and `migration-modes-reproduction`; choose unused names
when repeating:

```bash
FULL_COST_PREFIX=full-cost-repeat MIGRATION_PREFIX=migration-repeat \
REVIEW_PREFIX=review-repeat MIGRATION_MODES_PREFIX=migration-modes-repeat \
  benches/run_all_evaluation.sh
```

Corpus workers default to 12 pinned workers; configure `FULL_JOBS` and
`FULL_PIN_WORKERS` if needed. This corpus is not a latency benchmark.
Performance evidence comes from the separate full-cost and controlled migration
suites; their different boundaries must not be pooled.
Lean checking is separate: follow [formal/lean/README.md](formal/lean/README.md).

### Focused semantic checks

```bash
cargo test --offline --locked test_exhaustive_small_model_semantics_144_policies
cargo test --offline --locked test_maximum_has_explicit_key_and_ciphertext_polarity
cargo test --offline --locked test_missing_dimension_scaling_matches_cartesian_product
benches/run_cross_version_validation.sh
JOBS=12 PIN_WORKERS=1 benches/run_evaluation.sh
```

The 144-policy test checks exact right sets and all 20,736 decisions, including
DNF, disjunction, hierarchy, broadcast, and invalid inputs. The cardinality
regression is a correctness test, not the removed compiler-cost benchmark.
Cross-build checks cover 79 policies/80 encodings, 360 preservation decisions,
classified Boolean-language differences, and eight producer/consumer rows.

The shared corpus runner takes `JOBS` (default 1), `PIN_WORKERS` (default 0),
and `RESULTS_DIR` (default `benchmark-results/`). Keep retained outputs in that
flat directory. Each fresh corpus pair receives one actual decryption check,
without timing loops or stratified sampling.

## Additional B/C experiments: Boolean applications and migration costs

No real deployment policies were available. These are **application-inspired
synthetic workloads**, not evidence about administrator intent or deployment
prevalence. Run the complete additional suite with a fresh prefix:

```bash
python3 -B benches/run_review_evaluation.py --prefix review-reproduction --batches 6
python3 -B benches/review_report.py --run benchmark-results/review-reproduction-run.json
python3 -B benches/artifact_manifest.py verify --repo-root "$PWD" \
  --manifest benchmark-results/review-reproduction-manifest.json
```

The current run is `review-20261207`. Source archives, two workload specifications,
12 raw policy results, 168 raw migration records (24 warm-ups and 144 measured
runs), provenance, and summaries are files directly under `benchmark-results/`.
Temporary build snapshots and private migration material are removed automatically.
The source archive binds the exact measured code at the clean revision above;
reports reject incomplete matrices, missing repetitions, and changed file hashes.

### Independent Boolean application specifications

Two four-dimensional profiles model collaboration (clearance, department,
region, project) and tenant sharing (tier, tenant, resource, region). Each has
16 key policies and 32 ciphertext policies: 512 actual decrypt decisions per
variant and uniform mode, 6,144 total. Independently authored grant/requirement
records specify decisions before source rendering; the oracle matches one grant
branch to one requirement branch, preserves hierarchy, and never borrows
permissions across grant alternatives. It does not call the policy compiler.

The workload includes partial and complete grants, overlapping alternatives,
factorized expressions expanding to 12/16 clauses, repeated hierarchical key
values, Boolean ciphertexts, and broadcast ciphertexts. All sources use native
syntax, without `$`; `T` is identity. The native universes have 144/180 rights,
versus 400/480 for CC+T and LP. Key/ciphertext serialization roundtrips and the
plaintext of every successful decryption are checked.

Per mode, native stock and CC+T accept 162/159 oracle-denied pairs in the two
profiles; LP accepts exactly the 156/144 permitted pairs, with no missed accepts.
Reports retain partial/complete-key slices as a sensitivity check. These are
bounded correctness results for authored scenarios, not independent statistical
observations or measured production error rates. This suite makes no timing claim
for the Boolean application policies.

### Controlled offline migration costs

The Boolean migration inventory is cloned to vary user and object counts, with
fresh keys and encryption randomness in every trial. Clones scale cost; they do
not add independent security cases. Six shapes use `(users, objects, payload)`:
`(8,9,1 KiB)`, `(32,9,1 KiB)`, `(8,36,1 KiB)`, `(32,36,1 KiB)`,
`(8,9,1 MiB)`, and `(32,36,1 MiB)`. Each crosses Classic/Hybridized and
authority-preserving/reducing targets. These target relations are distinct from
the paper's compatibility-coexistence/strict-cutover deployment modes.

Every cell has one excluded full-workflow warm-up and six fresh-domain measured
runs, pinned to one CPU with alternating shape/mode/relation order. Reports give
mean, sample SD, median, range, and all raw observations; no data are pooled with
older studies. Private trial workspaces default to `tmp/` on the repository's
filesystem (ext4 on local NVMe in the retained run), not `/tmp` tmpfs. Use
`--workspace-parent` to select a filesystem and inspect the recorded provenance.
The filesystem-cache regime is warm; caches, CPU governor, and host load are not
controlled. No privileged cache flushing is performed.

Timing spans actual `inspect` → `stage` → `activate`: old authorization audit,
new-domain setup/reissuance/re-encryption, complete target verification, activation
re-verification, public-only export, and the local pointer switch. It includes
process startup, local file I/O, `fsync`, and harness/JSON handling. Separate phase
measurements are non-overlapping command durations, not isolated cryptographic
costs. Source fixture construction, operator review, recipient delivery, rollback,
and postchecks are outside the timed workflow. Delivery acknowledgements simulate
an external completed step; the experiment does not deliver keys.

Every run checks all listed target decisions, plaintext preservation, no added
authority, cross-domain key rejection, and the activated domain. Storage is the
logical sum of simultaneously retained source, stage, and public files, with
recipient-key and public-bundle sizes also reported. This includes manifests and
the staging seal, but excludes external plan/pointer/receipt files, filesystem
allocation overhead, caches, and RAM; it is not peak RSS. The
measured prototype exhaustively audits user/object pairs and is not a throughput
estimate for a production service. Network transfer, concurrent writes,
distributed activation, secure erasure, and power-loss recovery remain unmeasured.
Preserving and reducing targets issue different authority; their latency difference
is not an equal-authority implementation speedup.

The retained whole-workflow means (sample SD), in seconds, are:

| Users | Objects | Payload/object | Classic preserve | Classic reduce | Hybridized preserve | Hybridized reduce |
| ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 8 | 9 | 1 KiB | 0.872 (0.030) | 0.668 (0.011) | 1.426 (0.033) | 1.019 (0.023) |
| 32 | 9 | 1 KiB | 2.557 (0.048) | 1.821 (0.033) | 4.484 (0.086) | 2.967 (0.046) |
| 8 | 36 | 1 KiB | 2.890 (0.069) | 2.143 (0.057) | 4.824 (0.070) | 3.384 (0.060) |
| 32 | 36 | 1 KiB | 9.211 (0.191) | 6.338 (0.201) | 16.153 (0.183) | 10.552 (0.083) |
| 8 | 9 | 1 MiB | 1.566 (0.025) | 1.317 (0.009) | 2.076 (0.014) | 1.609 (0.051) |
| 32 | 36 | 1 MiB | 15.484 (0.312) | 11.624 (0.093) | 22.570 (0.259) | 15.979 (0.031) |

All 144 measured workflows passed their authorization, plaintext, and domain-isolation
checks. The large preserving case retains 108.398/111.977 MiB of logical files
(Classic/Hybridized), including source and both target copies. See the JSON summary
for separate inspect/stage/activate times, storage components, and every observation.

### Paired compatibility / strict migration comparison

The `migration-modes-20261207` campaign measures the **migration-mode axis**;
it does not rename `preserve`/`reduce` or Classic/Hybridized as migration modes.
Run it independently with an unused prefix:

```bash
python3 -B benches/run_migration_modes.py --prefix migration-modes-reproduction --batches 6
python3 -B benches/migration_modes_report.py --run benchmark-results/migration-modes-reproduction-run.json
python3 -B benches/artifact_manifest.py verify --repo-root "$PWD" \
  --manifest benchmark-results/migration-modes-reproduction-manifest.json
```

The same six sizes cross encryption mode and target relation: 24 paired cells,
each containing compatibility and strict activation. One excluded warm-up and
six measured pairs per cell give 24 warm-up pairs and 144 measured pairs
(288 measured activations). Each pair creates fresh source/target master-key
domains, then activates **the same** verified LP stage in each mode from separate
copies of the old pointer. Each mode receives its own public export. Mode order
alternates across batches, with three observations in each order; cell order
also alternates. Private fixtures/builds are removed; reports, raw pairs, logs,
and exact measured-source archives remain flat in `benchmark-results/`.

The controller publishes a trusted `lp-domain-routes-1` configuration:

| Property | Compatibility | Strict |
| --- | --- | --- |
| Explicitly admitted routes | `legacy` and `lp` | `lp` only |
| LP rejection | Final; no legacy retry | Final; no legacy retry |
| Approved reduction on the base fixture | LP accepts 34 pairs, but combined service access remains 60 | Combined service access is 34 |
| Approved preservation on the base fixture | Combined service access is 60 | Combined service access is 60 |
| Retained old key/ciphertext copies | Remain decryptable | Remain decryptable |

For the 8-user/9-object fixture, the first measured pair in each encryption/target
cell checks all 72 user/object pairs on both explicit routes in both migration
modes: 1,152 route requests. Unreissued users present their existing old key to
the LP route and are rejected; no replacement key is invented for them. There
are also 24 rejected activation cases (wrong approval, stale pointer, altered
stage) that must leave the old pointer unchanged. Every measured activation
checks representative LP allow/deny decisions, legacy admission, direct retained
copy decryption, and exact approved pointer rollback. These are bounded synthetic
checks, not independent deployment observations.

Common inspection and staging are timed **once per pair**. Each mode's activation
separately includes re-verification, public export, route configuration publication,
and process startup. Reports give command durations and internal verification,
export, and publication durations; the latter are subdivisions, not additional
costs. An accounted workflow is common preparation plus one mode's activation,
not a second independently executed full pipeline. Paired differences are
strict minus compatibility, with sample SD and raw observations, not an assumed
speedup. Representative local read times include Python startup, hashing and at
most one cryptographic probe; a strict legacy-admission refusal is not comparable
to a successful legacy decryption as an equal-work speedup.

Storage distinguishes **admitted public/key material** from **retained material**.
The admitted count sums cryptographic objects referenced by enabled routes;
retained bytes count source, stage, one target public copy and both recipient
packages, including their manifests. Pointer/receipt bytes are separate; external
plan, locks, filesystem allocation, caches and RAM are excluded. Closing the old
route deletes no material, so retained material is identical within a pair.
This is not an erasure, peak-memory, live-migration, or production-service test.
Human approval, delivery, fixture creation, read checks and rollback are outside
the migration timing. CPU pinning, warm caches, observed but uncontrolled host
load/governor, and local NVMe/ext4 boundaries match the recorded provenance;
these observations are not pooled with `review-20261207` timings.

All 144 measured pairs (288 activations), 1,152 base-fixture route requests and
24 activation rejection gates passed. For the largest workload (32 users,
36 objects of 1 MiB each), activation seconds are mean (sample SD), with six
paired observations per row:

| Encryption | Target | Compatibility activation | Strict activation | Paired strict minus compatibility |
| --- | --- | ---: | ---: | ---: |
| Classic | Preserve | 6.704 (0.171) | 6.624 (0.084) | -0.079 (0.154) |
| Classic | Reduce | 4.927 (0.078) | 4.841 (0.057) | -0.086 (0.075) |
| Hybridized | Preserve | 10.049 (0.094) | 10.014 (0.106) | -0.034 (0.156) |
| Hybridized | Reduce | 6.799 (0.174) | 6.864 (0.135) | 0.065 (0.225) |

These activation values include re-verification/export, not just the pointer
operation, and exclude the common preparation timed separately. Across all 24
cells the mean paired differences have both signs; this does not establish a
general mode-dependent speed advantage or statistical equivalence. In the large
preserving case, both modes retain exactly 108.498/115.252 MiB
(Classic/Hybridized). The referenced public cryptographic material changes from
72.015/72.154 MiB in compatibility to 36.008/36.095 MiB in strict mode, without
deleting the old files. Successful LP-read command means range from 57.1 to
59.3 ms across these large preserving cases and both modes, including Python
startup and hashing, not network service latency. Full observations and per-phase/per-mode statistics are in the JSON
summary; the text summary covers every cell's activation comparison.

## Design ablations and checked authorization

The paper's RQ2/RQ4 additions are recorded in flat
`benchmark-results/semantic-assurance-20261207*` files. They are a separately hashed
working-tree snapshot, not a clean-commit rerun of the original performance suite.
The source archive and manifest record exactly which code was used.

```sh
python3 -B -m unittest discover -s benches -p 'test_semantic_assurance.py'
python3 -B benches/run_semantic_assurance.py --prefix semantic-assurance-reproduction
```

The runner builds isolated native/LP migration drivers, checks the normal Rust and
controller regressions, and builds the Lean executable using the host toolchain.
It refuses to overwrite an existing result prefix. Only reports/logs/source
archives are retained; private fixture keys and ciphertexts are removed when the
temporary test workspace closes.

The ten authored semantic pairs contain six witnesses and four controls. Four
variants (LP and three deliberate pre-issuance AST mutations), in both encryption
modes, give 80 actual decryptions. LP has zero mismatches; legacy broadcast folding,
key absorption and cross-branch pooling each have four. Folding/absorption lose
approved grants; pooling adds grants. The independent Lean checker rejects all
twelve mismatches. This is targeted fault detection, not statistical sampling or
a comparison against all possible validators/rewriters.

Four fresh 8-user/9-object stages span preservation/reduction and both encryption
modes: the checker matches 288 source/observed decisions, and both admission modes
complete eight activations. Twenty-four altered checker inputs are rejected.
Eight checker-process failures leave both public export and publication untouched.
Eight replay witnesses compare the real approval/stage-binding guard with a
deliberately weakened cached-success-only predicate; this is not a full-controller
exploit demonstration.

To enable the authorization gate in an existing reviewed migration workflow:

```sh
cd formal/lean
lake build
```

Add `--lean-checker /absolute/path/to/formal/lean/.lake/build/bin/lp_policy_check`
to the `migration_control.py activate` invocation below. The controller requests
resolved source trees and actual decryption decisions from the Rust verifier,
runs the independent checker, and binds its result to the approval and stage
before public export or activation. The receipt retains this attestation.
No plaintext or secret key is passed to the Lean process. Actual payload equality
and cross-domain rejection remain Rust checks, not runtime Lean guarantees.
The original full-cost and migration-mode tables measure the path without this optional gate.

### General rewrite criteria and paired fault coverage

The follow-up campaign is `benchmark-results/semantic-rewrites-20261207-final*`.
Reproduce it with the default local Lean toolchain:

```sh
python3 -B -m unittest discover -s benches -p 'test_rewrite_validation.py'
python3 -B benches/run_rewrite_validation.py --prefix semantic-rewrites-reproduction
```

The bounded suite enumerates all 2,849 ordered ASTs with at most two binary
operators over seven leaves: broadcast, LOW/MED/maximum in hierarchical SEC,
and DEV/MKG/maximum in anarchic DPT. All trees are fully parenthesized before
Rust parsing. Of these, 2,695 are valid and 154 are rejected. A separate
occurrence-based Python oracle, the verified Lean decision functions, and Rust
compilation agree on 86,240 valid decisions: both policy roles against all 16
canonical tuple probes. This is compiler-only enumeration, not 86,240 decryptions
or independent statistical samples. Generated rewrite outputs can exceed the
original two-operator bound.

Four correct controls have no mismatches in 11,088 expression/rewrite cases:
commutation and OR-idempotence each cover all 2,849 inputs; maximal key-generator
and minimal ciphertext-generator pruning each cover the 2,695 valid inputs.
Pruning refuses invalid original expressions before transformation. Deliberate
key-side broadcast folding, absorption, and cross-branch pooling change semantic
or rejection outcomes for 484, 124, and 876 original expressions, respectively.
Unchecked normalization accepts all 154 invalid expressions. Counts are per
original expression and mutant, not disjoint vulnerability populations. The
report retains original/rewritten sources, Rust/Lean observations, and witnesses
selected by shortest rendered source (then lexicographic order) within this bound;
it does not claim globally minimal counterexamples.

The paired-controller experiment applies `shared_compiler_fault.patch` only to a
disposable LP source copy. It introduces the same three faults into the routine
used by both planning and actual key issuance; it does not alter the source AST,
Lean specification, cryptographic core, or workspace library. Each fault is tested
in Classic/Hybridized and compatibility/strict modes, with two users/two objects:

| Compiler / target condition | Original path: activations/attempts | Lean-gated path |
| --- | ---: | ---: |
| Correct implementation and consistent target | 12/12 | 12/12 |
| Faulty compiler, independently accurate target | 0/12 | 0/12 |
| Faulty compiler and correlated erroneous target, both disagreeing with source contract | 12/12 | 0/12 |

The third row deliberately supplies a matrix agreeing with the faulty compiler
and actual decryptions, but not the unchanged source contract. It demonstrates
independent consistency checking, not inference of operator intent or protection
against malicious approvers. The second row distinguishes errors the original
matrix check already catches. Rejected trials leave the pointer unchanged and
create neither a public export nor an activation receipt. Correct trials check
real persisted keys/ciphertexts; private fixtures and mutant builds are deleted
with the temporary workspace. The patch and exact source snapshot are archived.

The `-final` campaign includes strengthened result-length/rejection-cause checks.
The earlier same-day campaign and interrupted first-attempt log are retained as
development provenance, not pooled with final counts. That campaign does not
measure checker cost; the newer comparison below does.

### Complete compiler-output validation

This opt-in path checks the actual complete encoded right set immediately before
key generation or encapsulation. It is separate from migration's finite-inventory
authorization gate. The ordinary APIs and the earlier measured paths are unchanged.

```sh
bash formal/lean/check.sh
cargo build --locked --release --example checked_compilation
python3 -B -m unittest discover -s benches -p 'test_output_validation.py'
python3 -B benches/run_output_validation.py --prefix output-validation-reproduction
```

The Rust hook compiles once, sends the original resolved tree, registered ID map,
and complete encoded output to the callback, and passes that same set to the core
only on success. The example uses `lp_output_check`, validates its response binding,
and refuses a key-check failure before MSK mutation. A ciphertext-check failure
does not roll back an independently completed key issuance. No secrets are sent
to the checker or retained in its report. Public policy/structure information is
sent to a trusted local checker, not an untrusted remote service.

Lean proves the checker's Cartesian enumeration complete and its membership test
sound and complete against the independent source contract. It checks exact key
rights and exact **minimal** ciphertext requirements, including both extra and
missing rights. A redundant ciphertext right can preserve authorization but still
fails this stricter canonical-output contract. The current adapter also re-encodes
each proposed decoded right through the verified byte-binding gate described below.
JSON, registered-ID/source resolution, external snapshot authenticity, the Rust
handoff, and cryptographic calls remain trusted. The Rust encoder is not verified.
The adapter caps the domain at 4,096 rights, 1--5 dimensions with 1--8 concrete
values each, source depth 128 and 64 branches. Larger inputs fail closed on this
path; the mathematical theorem has no such fixed bounds. The ordinary compiler's
domain is not narrowed by introducing this optional hook.

The current `output-composed-20261207` campaign retains the 2,849 ordered two-operator expressions used by the
rewrite suite. Rust and the independent occurrence oracle agree on 5,390 complete
outputs for 2,695 valid policies in both roles. All 154 invalid policies are rejected
by both compiler paths; 308 forged-output submissions are also refused by Lean.
For each valid output, the suite toggles each of the 16 registered rights, exercising
all 86,240 single-right insertions/deletions; none is accepted. The report stores
original sources/outputs once and compact mutation descriptors, not secret keys.

Actual checked issuance/encapsulation exercises all 49 pairs of seven selected
policies in each uniform encryption mode: 98 decryptions, with no disagreement.
The isolated `output_fault.patch` introduces four final-output faults: extra key
right, missing broadcast key right, extra ciphertext requirement, and missing
ciphertext requirement. For both modes, the current `DPT::DEV` key still decrypts
`DPT::DEV || SEC::LOW` without checking. The whole-output path rejects all eight
mutants before the affected core call. A separate real-decryption witness for each
mutant confirms gained or lost access outside the inventory pair, distinguishing
authority faults from merely redundant ciphertext representation. Thus a correct
inventory-pair decision does not establish authority correctness elsewhere. Mutation switches
exist only in temporary builds, which are removed at the end.

The current cost cells, with the byte-binding gate enabled, cross 2/3/4 dimensions
(16/64/256 rights), sparse/universal key grants,
and both uniform encryption modes. Each cell uses six fresh CPU-pinned processes,
two warm-up call pairs and eight measured call pairs per process. Path order
alternates by process. Summary units are milliseconds; raw units are seconds.
Costs include the actual core call, public output adapter, a new checker process,
JSON/decoding, full-domain validation, and receipt checks. They exclude setup,
source parsing, and result destruction. Means and sample SDs describe process
means. The checker is an additional preflight cost, not a speed optimization;
these numbers do not isolate proof overhead or predict larger-domain cost.

For the 256-right universal-grant cell, the retained means (sample SDs) are:

| Mode / operation | Without output check, ms | With output check, ms |
| --- | ---: | ---: |
| Classic issuance | 0.205 (0.001) | 42.939 (0.136) |
| Classic encapsulation | 0.086 (0.002) | 28.447 (0.099) |
| Hybridized issuance | 2.279 (0.017) | 45.378 (0.157) |
| Hybridized encapsulation | 0.115 (0.003) | 28.538 (0.185) |

The executable is restarted for every checked call; these results do not measure
a persistent checker or amortized startup. The artifact records all 12 cells.

`output-composed-20261207.json` contains all outputs, mutations, core-call
observations and timing samples; its summary, manifest, source archive and log
share the same prefix. It refreshes the earlier `output-validation-20261207-complete`
campaign with the current byte gate and composition proof; the previous pre-byte-gate
timings remain provenance and are not pooled with current measurements. Earlier
same-day runs and the interrupted build log are also development provenance. In the earlier
`-final` run, the extra ciphertext term was subsumed and changed only canonical
representation; the `-complete` run uses an incomparable extra requirement and
records actual outside-inventory authorization witnesses for all eight mutants.
The current runner
checks 61 Rust library tests, the three hook tests again with `test-utils`, 78
Python tests, and the complete Lean proof/axiom audit before measurements.

The new `BoundOutput.checked_authorization` theorem composes the byte-binding and
exact-output results: arbitrary candidate key/ciphertext byte sets accepted on one
registered snapshot intersect iff the independently defined `SpecAuth` holds.
The proof requires bottom coverage and ciphertext source attributes registered in
that universe; branch induction establishes that minimal authorization witnesses
stay inside it. It does not assume compiler or candidate-decoder correctness.
The runtime executes the two gates separately, and external resolution,
source/snapshot authenticity, transport and unchanged handoff remain trusted.
Five kernel-checked concrete cases and a non-vacuous theorem instance accompany
the generic result; a regression rejects unresolved source values with empty outputs.

For `N` registered tuples, `M` candidates and `d` dimensions, the current list-based
membership checks use `O((N+1)(M+1)(d+1))` coordinate comparisons. Full outputs
(`M=N`) make this component quadratic in universe size. Source processing,
coordinate lookup and byte binding add costs; this is not a complete wall-time
model or a measured attribution of the near-limit checker cost. The fresh
16/64/256-right measurements include real issuance/encapsulation; the separately
retained 512/1,024/4,096-right boundary study measures the checker process only.

### Semantic compiler faults through the output checker

```sh
python3 -B benches/run_output_semantic_faults.py --prefix output-semantic-faults-reproduction
```

This follow-up applies the existing `shared_compiler_fault.patch` to an isolated
build, inside key-policy compilation rather than after the output set is produced.
The original resolved source, registered IDs, ciphertext compiler, output hook,
Lean checker, and cryptographic core remain unchanged. The checker therefore
receives a faulty output bound to the original source, not to a rewritten approval.
For each case, a healthy checked build supplies a positive control and the mutant
also runs an unaffected `SEC::MED` / `SEC::LOW` pair through both checks.

| Key-compiler fault | Source key policy | Ciphertext witness | Source / unchecked decryption | Checked issuance |
| --- | --- | --- | --- | --- |
| Broadcast folding | `DPT::DEV || *` | `DPT::DEV` | allow / deny | rejected |
| Absorption | `DPT::DEV || (DPT::DEV && SEC::MED)` | `SEC::LOW` | allow / deny | rejected |
| Cross-branch pooling | `DPT::DEV || SEC::MED` | `DPT::DEV && SEC::LOW` | deny / allow | rejected |

Both Classic and Hybridized runs exercise these three cases: six mismatching
real decryptions without checking (four false denials, two extra accepts), all six
refused before key generation with byte-identical MSK state. All six healthy-build
controls and all six unaffected mutant controls pass. The public evidence records
original and mutated encoded rights, their differences, unchanged source/registry
bindings, and the observations at issuance, encapsulation and decryption. No keys
or ciphertexts are retained; temporary mutant builds are removed automatically.

`output-semantic-faults-20261207*` contains the report, summary, source archive,
manifest and preflight log. Preflight checks 61 Rust library tests, the three hook
tests with `test-utils`, 74 Python tests, and the Lean proof/axiom audit. These are
targeted synthetic faults, not a survey of deployed vulnerabilities or a general
fault-detection rate. The earlier complete-output mutation counts and timing data
are unchanged and are not pooled with this follow-up.

### Verified byte binding and checker limits

```sh
python3 -B benches/run_output_boundary.py --prefix output-boundary-reproduction
```

The output adapter now treats byte decoding as a **candidate generator**. Before
complete-output validation, it invokes `Wire.check` on the supplied bytes and
candidate tuple. This executable gate validates the registry and tuple, selects
non-bottom attribute IDs, sorts them, canonically encodes them as unsigned LEB128,
and requires equality with the original bytes. Lean proves identifier roundtrips,
ID-list and tuple injectivity, uniqueness of accepted bindings, isolation of empty
broadcast bytes, and intersection preservation. A wrongly decoded candidate
cannot pass for another right under the same checked registry. This does not
prove that decoding always succeeds, authenticate the supplied registry, or
verify Rust, JSON extraction, or the handoff to cryptography.

The public wire tests compare the actual production `Right::from_point` encoder
(through a `test-utils`-only helper) with the verified encoder. They agree on all
64 rights over three dimensions under all six dimension orderings (384 checks),
and on 30 identifier cases at unsigned LEB128 boundaries up to `2^64-1`.
The gate accepts the 64 correct
byte/tuple pairings and rejects every one of the 4,032 other pairings and 12
malformed-byte, wrong-coordinate, and invalid-registry cases. Attribute ID zero
is encoded as `[0]`, distinct from the empty broadcast encoding.
The full ID-boundary test requires a 64-bit host because production IDs use `usize`.

With the new gate enabled, the runner repeats all 5,390 valid outputs, 86,240
single-right mutations, 154 invalid policies in both roles, and 98 real checked
cryptographic pairs, with unchanged expected results. Four additional pairs pass
at the 4,096-right / 64-key-branch limits across both encryption modes. Fourteen
over-limit calls refuse: ten before key generation with byte-identical MSKs,
and four before encapsulation (not rolling back the already completed issuance).
The cases cover a 5,000-right universe, 65 branches, six dimensions, nine concrete
values, and expression depth 130. The producer accepts these sources; direct
checker calls record the specific budget error. There is no automatic unchecked
fallback.

The separate cost campaign has 36 cells: 512/1,024/4,096 registered rights,
1/16/64 raw duplicate branches, sparse/universal outputs, and key/ciphertext roles.
Duplicate branches keep the complete output sets fixed. Layouts are `8^3`, `4^5`,
and `8^4` (including bottom and maximum), so this is not a fitted universe-only
scaling law. Sparse keys have two rights, universal keys have the full universe,
and these ciphertexts have one right.

Each cell has one warm-up checker process followed by six fresh CPU-0-pinned
processes in rotated/reversed cell order. The timer includes checker startup,
JSON input/output, candidate decoding, the byte gate, and full-domain checking;
it excludes Python worker startup, fixture generation, packet preparation,
cryptographic setup, issuance, and encapsulation. Linux child `ru_maxrss` records
the checker process's peak resident set, including its runtime; it is neither an
allocation count nor the sum of a process tree. Raw wall/CPU time, peak RSS,
responses, warm-ups, and all 216 measured calls are retained.

Universal-key checks, mean (sample SD) of six process calls:

| Registered universe | 1 branch, ms | 64 branches, ms | Peak RSS at 64 branches, MiB |
| --- | ---: | ---: | ---: |
| 512 (`8^3`) | 67.69 (1.30) | 72.89 (0.35) | 94.51 |
| 1,024 (`4^5`) | 242.11 (4.63) | 260.45 (4.44) | 93.38 |
| 4,096 (`8^4`) | 2,289.35 (25.79) | 2,311.42 (14.21) | 96.37 |

At 4,096 rights and 64 branches, the sparse-key check takes 66.01 (0.81) ms and
94.62 MiB; the universal ciphertext check takes 121.04 (1.19) ms and 95.02 MiB.
These are assurance costs, not cryptographic workflow times, and are not pooled
with the earlier 16--256-right measurements. The serialized source/registry and
output sets are public; no user keys, master secrets, or ciphertexts are retained.

`output-boundary-20261207*` retains the raw report, summary, source archive,
manifest, and preflight log directly in `benchmark-results/`. Preflight checks
the full Lean proof/axiom audit, 61 Rust library tests, three extra-feature hook
tests, and 77 Python tests. The manifest binds source files and all four measured
executables. To verify the retained campaign against its recorded file hashes:

```sh
jq -r '(.sources + .outputs)[] | "\(.sha256)  \(.path)"' \
  benchmark-results/output-boundary-20261207-manifest.json | sha256sum --check
```

### Proof-guided production pruning and checker comparison

```sh
python3 -B -m unittest discover -s benches -p 'test_*.py'
bash formal/lean/check.sh
python3 -B benches/run_pruning_comparison.py --prefix proof-guided-reproduction
```

This campaign binds a new source snapshot, not the earlier clean `d139c21`
performance measurements. The production key compiler now validates every
original branch, deduplicates normalized clauses, retains maximal generators,
then expands their lower closures. `pruned_key_adequacy` proves equality with
the valid source contract in the Lean model. Rust is not extracted or verified.
The ciphertext compiler retains its opposite, minimal-requirement pruning.

`unpruned_key_compiler.patch` restores only the old key compilation path in a
disposable build, under the same release profile/lockfile. Four synthetic
four-dimensional cases compare **complete sorted encoded key and ciphertext
sets**, not just sampled decisions:

| Shape | Original / retained branches | Candidate points before / after | Final key rights |
| --- | ---: | ---: | ---: |
| Single hierarchical grant | 1 / 1 | 6,561 / 6,561 | 6,561 |
| Factorized overlapping hierarchy | 81 / 1 | 194,481 / 6,561 | 6,561 |
| Sixteen duplicate hierarchical branches | 16 / 1 | 104,976 / 6,561 | 6,561 |
| Full anarchic antichain | 256 / 256 | 4,096 / 4,096 | 625 |

Hierarchies have eight concrete values and a maximum; the overlapping source
selects V3/V5/V7 in each dimension. Anarchies have four concrete values and a
maximum; the antichain selects every complete concrete tuple. Bottom is implicit.
The point counts follow these explicit products and exclude duplicates removed
after enumeration. Single/duplicate/overlap final closures are identical; the
antichain contains the 5^4 tuples over four concrete values and bottom.

Six fresh processes per shape/variant run three warm-ups and 20 API calls.
Variant order alternates; shape order rotates. The parent pins timed processes to
the first allowed CPU, recorded in the report. Times include DNF, normalization,
pruning, expansion, encoding and deduplication; parsing, destruction of the
returned set, setup and cryptography are excluded. Reported uncertainty is the
sample SD of six process means. Peak RSS is `/proc/self/status` high-water memory
for the whole process, including structure construction, parsing and warm-ups;
it is not incremental allocator usage. Hints are Classic, but this experiment
performs no cryptography and makes no cryptographic-speed or key-size claim.
The optimized compiler also reruns the 2,849-expression bounded suite.

The retained campaign reports the following means (sample SDs). Time is
milliseconds; memory is whole-process peak RSS in MiB.

| Shape | Unpruned time | Pruned time | Unpruned RSS | Pruned RSS |
| --- | ---: | ---: | ---: | ---: |
| Single | 1.220 (0.062) | 1.301 (0.099) | 3.954 (0.102) | 4.013 (0.019) |
| Overlap | 32.261 (1.750) | 2.010 (0.115) | 12.245 (0.153) | 3.981 (0.037) |
| Duplicates | 18.571 (0.904) | 1.330 (0.083) | 11.835 (0.349) | 4.048 (0.014) |
| Antichain | 0.958 (0.043) | 6.734 (0.130) | 3.028 (0.017) | 3.044 (0.014) |

All four complete encoded key/ciphertext set comparisons pass. Overlap and
duplicates avoid repeated enumeration; the antichain retains all 256 generators
and pays the pairwise comparison cost. Pruning is not a universal speedup or a
key-size improvement. The bounded rerun again agrees on all 86,240 valid
decisions and rejects all 154 invalid inputs. Preflight passes 58 Rust library,
6 migration-driver, and 64 Python tests (including 30 controller/read-check tests);
the Lean build and theorem/axiom audit also pass.

The checker comparison adds an independent, unverified Python occurrence
checker. It consumes the same resolved source trees, validates all occurrence
pairs before finding a dominating occurrence, and compares branch coverage with
the target/observed/old matrices. It does not call the Rust or Lean normalizer.
`activate --reference-checker benches/reference_authorization.py` is an
experimental comparison path; it cannot be combined with `--lean-checker`.
Its result schema and receipt field are distinct from Lean's, so a successful
reference check never masquerades as a machine-verified check.

All three paths undergo the three shared-fault scenarios in both encryption and
admission modes, with two users/two objects: 108 activation attempts in total.
Rejected attempts must preserve the pointer and create no export or receipt.
Accepted receipts must contain the correct checker label. The correlated-error
case tests consistency with the unchanged source contract, not administrator
intent. Matching detection results do not imply that the reference checker is
proved, or that Lean necessarily detects more faults.

| Compiler / target | Original accepts | Reference accepts | Lean accepts |
| --- | ---: | ---: | ---: |
| Correct / accurate | 12/12 | 12/12 | 12/12 |
| Faulty / accurate | 0/12 | 0/12 | 0/12 |
| Faulty / correlated error | 12/12 | 0/12 | 0/12 |

The separate cost study uses preservation/reduction, Classic/Hybridized, and
8-user/9-object or 32-user/36-object cloned inventories with 1 KiB objects. Each
of eight cells has one warm-up stage and six independently generated measured
stages. All six permutations balance the order of original/reference/Lean
activation on the same stage, using distinct private control/export directories.
Strict activation is measured end to end, including complete cryptographic
re-verification, checker/process/JSON overhead where enabled, public export,
publication and fsync. Fixture creation, staging, review, key delivery, network
transfer, post-activation reads and rollback are excluded. Checker-only values
are means of five fresh process invocations per stage and include startup and
JSON handling. They cannot be subtracted directly from end-to-end activation:
checked paths also construct evidence. Larger cloned inventories add work, not
new semantic coverage; host frequency/load remain uncontrolled. Python and Lean
use different runtimes: these measurements compare implementations, not the
isolated runtime cost of adding a proof.

All 144 measured activations across 48 stages succeed; the 24 warm-up
activations are excluded below. Full strict activation, seconds, mean (sample
SD) of six paired stages per row:

| Encryption | Target | Users / objects | Original | Reference | Lean |
| --- | --- | ---: | ---: | ---: | ---: |
| Classic | Preserve | 8 / 9 | 0.319 (0.012) | 0.332 (0.004) | 0.361 (0.025) |
| Classic | Preserve | 32 / 36 | 4.062 (0.153) | 4.003 (0.068) | 4.015 (0.061) |
| Classic | Reduce | 8 / 9 | 0.231 (0.005) | 0.247 (0.007) | 0.261 (0.007) |
| Classic | Reduce | 32 / 36 | 2.596 (0.179) | 2.601 (0.082) | 2.612 (0.078) |
| Hybridized | Preserve | 8 / 9 | 0.563 (0.021) | 0.581 (0.023) | 0.588 (0.012) |
| Hybridized | Preserve | 32 / 36 | 7.272 (0.013) | 7.381 (0.187) | 7.503 (0.287) |
| Hybridized | Reduce | 8 / 9 | 0.370 (0.006) | 0.387 (0.006) | 0.408 (0.007) |
| Hybridized | Reduce | 32 / 36 | 4.490 (0.072) | 4.504 (0.025) | 4.567 (0.076) |

Checker process time and paired added activation time, milliseconds, mean
(sample SD). Added activation is checked minus original on the same stage;
negative means reflect variability, not a claimed benefit from extra checking.

| Encryption | Target | Users / objects | Reference process | Lean process | Reference added | Lean added |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Classic | Preserve | 8 / 9 | 19.178 (0.261) | 28.986 (0.298) | 12.704 (9.748) | 41.634 (21.722) |
| Classic | Preserve | 32 / 36 | 21.134 (0.069) | 30.467 (0.131) | -59.443 (143.218) | -47.176 (182.993) |
| Classic | Reduce | 8 / 9 | 19.277 (0.249) | 29.047 (0.450) | 15.803 (5.922) | 29.465 (9.669) |
| Classic | Reduce | 32 / 36 | 20.891 (0.147) | 30.325 (0.115) | 5.032 (196.052) | 16.008 (204.493) |
| Hybridized | Preserve | 8 / 9 | 19.136 (0.210) | 28.908 (0.222) | 18.220 (40.759) | 25.347 (30.748) |
| Hybridized | Preserve | 32 / 36 | 21.135 (0.108) | 30.520 (0.163) | 109.105 (177.911) | 230.617 (287.560) |
| Hybridized | Reduce | 8 / 9 | 19.185 (0.179) | 28.803 (0.226) | 16.891 (4.609) | 38.325 (5.846) |
| Hybridized | Reduce | 32 / 36 | 20.858 (0.115) | 30.023 (0.106) | 14.710 (81.888) | 77.646 (57.365) |

The raw JSON retains every timing and complete equality witness; the summary
reports means, sample SDs, extrema and paired added activation time. Source and
binary hashes distinguish normal, unpruned and fault-injected builds. All secret
fixtures and copied builds are deleted with their temporary directory.

## Verification and prototype boundaries

The paper keeps compiler pseudocode and concise verification/prototype boundaries
in its appendices. The following sections retain the detailed artifact assumptions
and operational limits alongside the experiment instructions.

### Formal verification coverage and limits

The recorded Lean 4.27.0 verification checks proofs and examples using only
propositional extensionality, classical choice, and quotient soundness. It uses
no project-specific axioms, admitted proofs, or native-evaluation proof shortcuts.
The [Lean documentation](formal/lean/README.md) gives the complete theorem/module
mapping, trusted base, and reproduction commands.

The source contract directly relates one raw requirement branch to one grant
branch; it does not invoke normalization, minimization or compiled right sets.
The source model types values by dimension, with bottom, maximum, and a partial
order. Structural induction connects independent branch semantics to DNF.
Validation checks all same-dimension occurrence pairs before normalization:
neither a maximum nor another valid disjunct can rescue an invalid branch.
The greatest-value fold then matches occurrence-level meaning, with absence
remaining bottom.

For static authorization, finite descent supplies a retained minimal requirement
below every removed ciphertext requirement. Downward closure preserves both
authorization directions, and injective encoding preserves intersection. The
proofs also cover dimension-local expansion, complete-policy preservation,
broadcast identities, and validated maximum completion for the ideal shared-domain
comparator. Expression-level strictness needs a witness not regenerated by another
branch. The validator result concerns unchanged-policy pass/reject gates only.
Compiler right sets are predicates: Rust enumeration, encoding, and complexity
are not verified implementation properties. The separate checker has a proved
finite enumeration and a proved canonical byte/right binding gate.

`Rewriting.lean` additionally characterizes key-grant equality by mutual upper
coverage of branch generators and ciphertext satisfaction by mutual lower
coverage. Finite ascent/descent proves maximal-key/minimal-ciphertext pruning;
source adequacy connects the criterion to valid source policies. These are
role-specific authorization-preserving transformations, not a claim that ordinary
Boolean simplification is valid on both paths. Validation precedes pruning.

The executable migration checker assumes complete finite dimension, user, and
object lists, a correct Boolean order test, and decidable plaintext equality.
It checks valid ciphertext policies, valid issued-key policies, every target
decision including unissued users, and unchanged plaintexts, without enumerating
the right universe. Acceptance is equivalent to the reviewed `PlanOK` predicate.
Target inclusion in old authority remains a caller-supplied context premise.
Static adequacy supplies compiled target equality; induction covers arbitrary
reachable traces. Preparation may introduce any candidate, replacement clears
verification, and only verified plans activate. Successful traces establish
activation in both modes, not progress after external failure. There is no fixed
corpus-size or trace-length bound.

The abstract checker compares plaintext values, not hashes. Its authorization
portion is integrated through the optional gate above; Rust still checks actual
payload equality. Parsing, JSON/tree resolution, external evidence and bindings,
publication, and cryptography remain outside the proof. There is no verified
refinement from the full Rust/Python prototype to the model.

### Persistent identifiers and formats

LP-Covercrypt uses access-structure format V2. A persistent monotone
allocation watermark prevents deleted attribute IDs, including dimension maxima,
from being reassigned along one non-rollback history. It survives structure and
master-key serialization. Failed registration does not consume an ID, and
exhaustion fails closed. Restoring an older snapshot or independently editing
concurrent copies still requires external coordination or a new master-key domain.
Loading rejects duplicate identifiers and live identifiers at or above the
watermark. V1/V2 are access-structure formats, not migration modes, and a format
tag alone cannot identify which compiler issued a key.

V2 uses wire tag 2 and rejects legacy V1 and development snapshots without
allocation history, including their AccessStructure, MSK, and MPK objects.
Live attributes cannot reconstruct retired IDs, so no automatic upgrader is supplied.
User-key and ciphertext wire formats are unchanged, but loading old user keys
does not narrow their producer-defined authority. Existing IDs must not be
rebound to different permission meanings.

The unified runner includes the lifecycle regressions in its complete default
test suite. They cover Classic/Hybridized replacement cases, save/load, both
refresh modes, invalid allocation state, and exhaustion. To run them with the
other default tests independently:

```bash
cargo test --offline --locked
```

The canonical `unit-validation.log` and `unit-validation-metadata.json` record
the results and tested source revision, alongside every other paper experiment.

### Refresh and recoverability

`keep_old_secrets` is inherited from Covercrypt, not introduced by LP. In the
tested deletions, `true` drops components absent from the updated MSK; it does
not remove all historical versions of retained rights. With `false`, missing
rights may produce `KeyError` after consuming USK state without rollback.
The replacement tests observe this expected failure in 16 of 32 cases.
Preventing retired-ID reuse guarantees neither refresh success nor preservation
of the input key after an error.

Refresh adds no new identifiers. Newly available hierarchical or maximum grants
require key regeneration. A failure-atomic wrapper would need protected working
copies of both MSK and USK and commit them together only on success; that is an
additional requirement, not a property established by the current refresh API.
Recovery does not narrow authority held in recipients' copies, and reserializing
a key cannot replace reissuance in a fresh domain. These lifecycle limitations do
not change the fixed-snapshot authorization theorem.

### Observable metadata

In the Hybridized collaboration profile, `*` and `SEC::PUBLIC` each compile to
one ciphertext right under the same MPK, but their 1 KiB payload ciphertexts
occupy 1,169 and 1,937 bytes. Broadcast remains Classic, so the public mode flag
and ciphertext length disclose more than the number of rights. Equal-cardinality
policies alone therefore do not establish cross-mode policy hiding. This is a
serialization observation in the retained Boolean workload, not a separate
performance experiment or a new security theorem.

## Executable fresh-domain migration

This offline prototype is separate from the original compatibility matrix
and full-cost experiment. It does **not** convert V1 state in place: it
creates a fresh LP master-key domain, reissues approved user policies, and
decrypts/re-encrypts historical objects under approved target policies.
Numeric attribute IDs need not survive the domain change.

Run the self-contained demonstration:

```bash
python3 -B benches/run_migration_validation.py --prefix migration-reproduction
```

The runner builds native v15 and LP drivers and crosses Classic/Hybridized,
`preserve`/`reduce` authorization targets, and two reviewed fixtures. The reference
fixture has 4 users and 5 documents; the Boolean extension has 8 users and 9
documents, adding disjunctive keys, overlapping clauses, repeated hierarchical
values, and broadcast-only reissuance. Expected matrices are explicit constants
in `benches/migration_cases.py`, not outputs of the compiler under test.

The current `migration-20261207` run covers 8 scenarios, 368 target decisions,
708 explicitly selected old/LP-domain reads, and 272 expected failure gates
(34 cases per scenario). Per uniform encryption mode, reference authorization
is preserved at 17→17 or reduced to 17→11; the Boolean fixture gives 60→60 or
60→34, with no added access. Reissued-user counts are 4/3 and 8/7 respectively.
Both directions of cross-domain key/ciphertext rejection and all 56 migrated
plaintext instances are checked. These counts are bounded test cases, not
independent statistical trials. Earlier partial migration runs and development smoke archives are not retained.

Public reports, logs, source archives, and manifests remain flat in
`benchmark-results/`; temporary test keys/ciphertexts are removed. The runner
also checks three staging interruption points, safe restart, local cutover and
rollback, invalid target relations, domain-label/key/ciphertext tampering, and
absence of fallback after LP denial. This retained migration run's preflight includes 56 core
tests, 6 driver tests, and 30 controller/read-check tests. Controller tests inject failures just
before/after pointer replacement and race two cooperating local publishers.

For a selected subset, use `--profiles reference` or `--profiles boolean` and
`--relations preserve` or `--relations reduce`; always choose a fresh `--prefix`.

### Preconditions and review

- Freeze issuance and object writes; obtain a consistent, complete inventory
  and recoverable backup. Quiescence and completeness are operator duties,
  not facts established by a hash or command-line acknowledgement.
- Supply serialized USKs and PKE pairs in this artifact's format:
  Serializer.write(XEnc) followed by write_vec(payload). Other envelopes,
  encrypted headers, KMS objects, and remote storage require adapters.
- Use an authoritative policy inventory. Intent and hidden ciphertext
  policies cannot be reconstructed here. Source-policy strings are review
  metadata, not automatically proven to describe old wire objects.
- Review all target policies: omissions, hierarchy, retired users, Boolean
  differences, maxima, and key-side broadcast syntax. Loading or refreshing
  old keys is not policy reissuance.
- Tests use unchanged uniform Classic/Hybridized configurations. Audit
  encryption requirements before choosing the plan's mode; mixed hints and
  security-mode downgrades are outside the validated workflow.
- Use a trusted local filesystem, one administrator, and private 0700
  workspaces. Hashes bind inputs and detect changes; they are not signatures
  or proof of an administrator's approval.

Start from [migration/plan-example.json](migration/plan-example.json).
Each plan must now explicitly set `target_relation` to `preserve` or `reduce`;
older plans without that field are rejected rather than assigned an implicit
contract. `preserve` requires equality with the observed old authorization
matrix; `reduce` permits only a subset (possibly equal). These checks concern
the supplied users, keys, and documents, not unlisted objects or future policies.
Each user has an explicit target_policy; null means no replacement key.
Each document identifies a legacy decryptor and independently reviewed
allowed_users. Inspection rejects target compiler decisions that disagree
with that list, then checks the selected relation against actual old decrypt
decisions. Human review still approves intent and inventory completeness.
The example removes Alice's omission-derived department
access and replaces the administrator's legacy key-side wildcard with
explicit maxima; it does not blindly preserve old behavior.

### Operator commands

Build the LP driver and choose a new, persistent private workspace:

```bash
cargo build --offline --locked --release --example migrate_domain
MIGRATION_BIN="$PWD/target/release/examples/migrate_domain"
MIGRATION_WORKDIR=/absolute/path/to/private-migration-workspace
```

Place the reviewed plan at plan.json and frozen source files at source/,
using the plan's filenames. Do not use the synthetic template unchanged for
real data or a temporary directory for real migration state.

1. Inspect the input snapshot:

   ```bash
   "$MIGRATION_BIN" inspect "$MIGRATION_WORKDIR/plan.json" "$MIGRATION_WORKDIR/source"
   ```

   Review old_accepts versus target_expected, the `target_relation` summary,
   omitted replacement keys, and target policies. After approval, copy
   binding_sha3_256, which binds exact
   plan bytes and all consumed source files. Automatically extracting a hash
   is not a substitute for human review.

   ```bash
   MIGRATION_APPROVAL='paste-the-reviewed-binding_sha3_256-here'
   ```

2. Stage and independently reverify:

   ```bash
   "$MIGRATION_BIN" stage "$MIGRATION_WORKDIR/plan.json" "$MIGRATION_WORKDIR/source" \
     "$MIGRATION_WORKDIR/staged" "$MIGRATION_APPROVAL"
   "$MIGRATION_BIN" verify "$MIGRATION_WORKDIR/plan.json" "$MIGRATION_WORKDIR/source" \
     "$MIGRATION_WORKDIR/staged" "$MIGRATION_APPROVAL"
   ```

   Existing targets are never overwritten. Plaintext is decrypted in memory,
   re-encrypted, and compared byte for byte; no plaintext export file is
   created. Checks cover every listed user/document decision and rejection
   of supplied old keys on new ciphertexts and new keys on old ciphertexts,
   including broadcast. A temporary
   all-maxima audit key is issued on an in-memory MSK copy and never exported.
   The persisted MSK contains actual replacement-user identities.
   The stage.json completion seal is written last, after verification.

3. Deliver each staged/usk-USER.bin only to its authenticated recipient
   through an approved secure channel, labeled with the new domain_id.
   Keep msk.bin in the authority's secret store. Delivery, authentication,
   backups, and real application permissions are external operational steps;
   the tool does not perform or attest them.

4. With writers frozen, inspect the local routing descriptor:

   ```bash
   python3 -B tools/migration_control.py status \
     --pointer "$MIGRATION_WORKDIR/active-domain.json"
   MIGRATION_PREVIOUS='paste-the-current-sha3_256-here'
   ```

   This is a JSON pointer for **cooperating local readers**, not a production
   service or distributed transaction. Existing descriptors use schema
   lp-domain-pointer-1 and fields kind, directory, and domain_id. Production
   use requires a storage/application adapter that honors domain labels.
   For explicit mode activation, this initial descriptor must identify the
   reviewed legacy source directory and MPK, not be absent or point elsewhere.

5. Acknowledge completed delivery and publish a public-only bundle:

   ```bash
   python3 -B tools/migration_control.py activate \
     --tool "$MIGRATION_BIN" \
     --plan "$MIGRATION_WORKDIR/plan.json" --source "$MIGRATION_WORKDIR/source" \
     --stage "$MIGRATION_WORKDIR/staged" --public "$MIGRATION_WORKDIR/public" \
     --approval "$MIGRATION_APPROVAL" \
     --pointer "$MIGRATION_WORKDIR/active-domain.json" \
     --expect-current "$MIGRATION_PREVIOUS" \
     --receipt "$MIGRATION_WORKDIR/cutover-intent.json" \
     --offline-writes-frozen --recipient-keys-delivered --migration-mode strict
   ```

   Activation reruns cryptographic verification, exports only MPK,
   ciphertexts, and their public manifest, then checks the old pointer digest
   under a cooperative lock. A durable recovery intent precedes atomic
   local pointer replacement. MSK, USKs, and private policy inventory are
   never copied into the public bundle. Flags are operator acknowledgements,
   not automated delivery/freeze checks.
   `--migration-mode strict` publishes an LP-only route configuration;
   `--migration-mode compatibility` retains the verified legacy descriptor
   alongside it. Mode-aware reads require `--route lp` or `--route legacy`.
   Strict legacy requests are rejected before accessing key/ciphertext files.
   Omitting `--migration-mode` retains the earlier single-domain pointer
   interface for existing reproduction scripts; it is not a mode comparison.

6. Test routing and recipient access before unfreezing new-domain writes.
   For strict migration, disable all other old-domain issuance/admission paths;
   compatibility keeps only explicitly selected, isolated legacy access.
   Neither mode permits unintended fallback paths.
   Offline holders of old MPKs can still create old-domain ciphertexts;
   the application must enforce its transition. Restrict old material until
   acceptance, then retire it under separate retention/revocation procedures.
   The prototype does not delete real keys or ciphertexts.

### Domain-selected and mode-aware read checks

`check-read` audits one explicitly selected frozen local domain. It checks a
trusted domain descriptor, a delivered-key package, the MPK/domain identity,
and public artifact hashes. An admitted route makes exactly one cryptographic
probe; a closed legacy route rejects before opening the key or ciphertext. A denial
does not retry with legacy keys or another domain. It returns a decision and
plaintext digest, never plaintext. This is a local validation adapter, not an
online storage service or a distributed routing manager.

Keep the pointer and recipient package in private directories. A recipient
package is a JSON file beside its delivered key, with these fields:

```json
{
  "schema": "lp-domain-key-package-1",
  "domain_id": "<SHA3-256 of the selected domain's serialized MPK>",
  "kind": "lp-v2",
  "file": "usk-alice.bin",
  "sha3_256": "<SHA3-256 of the delivered serialized user key>"
}
```

Labels/hashes are trusted operator metadata, not signatures or proof of
delivery. A forged label cannot replace the cross-domain cryptographic check.
The MPK's SHA3-256 digest identifies public-key material, not compiler provenance.
Trusted issuance records must bind the compiler build, access structure,
identifier meanings, MSK/MPK domain, and key/object hashes. Relabelling an old
key cannot change its granted rights.
The LP bundle uses the controller's `public-manifest.json` and `ct-ID.bin`
names; legacy checks use the synthetic fixture's manifest and `legacy-ct-ID.bin`
names. Other storage layouts need an adapter.

```bash
python3 -B tools/migration_control.py check-read \
  --tool "$MIGRATION_BIN" \
  --pointer "$MIGRATION_WORKDIR/active-domain.json" \
  --key-package "$MIGRATION_WORKDIR/recipient/alice.json" \
  --document development --route lp
```

For the legacy single-domain pointer interface only, omit `--route`; route-aware
configurations never infer a route from the supplied key. The earlier breadth
test suite leaves both old and new domains available and checks their full
listed read matrices. In reducing scenarios, Alice can still read the legacy
development object, but the LP-domain read is denied without fallback. This
validates frozen-domain isolation, not concurrent writes or live migration.

### Failure handling and rollback

Approval mismatch, unavailable decryptor, invalid policy, incorrect expected
authorization, corruption, incomplete staging, artifact changes, and stale
pointers block publication. An interrupted stage remains private without a
valid completion seal; inspect it and retry in a **new** directory.
Failed publication may leave an unreferenced public bundle or recovery intent.
Use status to determine whether the pointer changed, particularly after a crash.
The recovery record is written before atomic descriptor replacement; its presence
alone does not prove that activation committed. Frozen inputs and trusted local
storage remain prerequisites, not a distributed transaction guarantee.

Rollback is only appropriate during a quiescent offline acceptance window
while the old snapshot is an acceptable data state. **Do not roll back after
new-domain writes without separately reconciling them.** Pointer rollback
does not back-migrate data or preserve narrowed LP authorization; it can
restore old broad grants.

```bash
python3 -B tools/migration_control.py rollback \
  --pointer "$MIGRATION_WORKDIR/active-domain.json" \
  --receipt "$MIGRATION_WORKDIR/cutover-intent.json" \
  --receipt-sha3 'paste-the-receipt_sha3_256-returned-by-activate' \
  --offline-writes-frozen --acknowledge-legacy-authority
```

Rollback will not overwrite a later switch. If no previous pointer existed,
it removes only the new pointer. All old/new key and data files remain intact.
Retained old key/ciphertext copies and recovered plaintext cannot be recalled.

The prototype caps the universe at 4,096 rights, with 1–5 dimensions, up to
eight concrete values each, 64 users/documents, 64 DNF clauses per policy,
16 MiB per input file, and 64 MiB total consumed input. Bounded end-to-end
tests provide neither new cross-snapshot security theorems nor production-scale
or online migration performance evidence. The `migration-20261207` per-stage wall
times are diagnostic; the separate controlled suite above measures local workflow
costs with explicit repetitions and boundaries.

## Native baseline and full costs

Run the complete native/full-cost suite with:

```bash
python3 -B benches/run_full_cost_evaluation.py --prefix full-cost-reproduction
```

The current run uses prefix `full-cost-20261207`. Existing runs are never overwritten;
choose a different prefix to repeat it. The runner executes the default Rust
tests, driver unit tests, and reporting tests before timing. It builds immutable
temporary snapshots with one locked dependency set and the same
`examples/full_cost_benchmark.rs` driver. Baseline library sources are unchanged;
`stock` and `cc-t` use the same binary.

This suite can measure an uncommitted source snapshot. It explicitly records
that status, parent commit, input hashes, toolchain, binary hashes, and an
archived source snapshot. It checks that measured inputs remain unchanged.
A dirty snapshot must not be described as a clean-commit experiment.

### Comparison domains

| Variant | Reference universe | Policy handling |
| --- | ---: | --- |
| `stock` | 36 rights | Original concrete attributes, no registered maxima or adapter |
| `cc-t` | 80 rights | Registered maxima and key-only `T`, as in the original experiment |
| `lp` | 80 rights | LP structural maxima and default-minimal compiler |

The three-way comparison uses the 35 nonempty, token-free single conjunctions
over the original SEC/DPT/CTR values. `T` is identity on these policies. An
independent coordinate oracle checks all 35 × 35 actual decryption decisions
per mode and variant in the first batch. Expected TP/FP/TN/FN counts, relative
to omission-as-absence, are 214/352/659/0 for stock and CC+T, and 214/0/1011/0
for LP. These are synthetic-corpus results, not deployment error rates.

Reference costs give equal weight to all 35 policies, using each as both the
key grant and ciphertext requirement (`P = E`), so all timed decryptions
succeed. This is separate from the shared 79-policy authorization corpus. A separate
explicit-maxima workload measures key-side translation and compilation for
CC+T/LP only; stock is unsupported, not counted as an authorization rejection.

### Measured boundaries

| Measurement | Included work |
| --- | --- |
| `setup_full` | Structure creation, broadcast setup, and full `update_msk`, including MPK generation |
| Authority storage | Serialized structure, initial MSK/MPK, and MSK growth after 1, 35, and 128 issued users |
| Compilation | Parsing, key compilation from AST/source, ciphertext compilation from source; source key paths include `T` where applicable |
| `keygen_api` / `encaps_api` | Public API on parsed policies, including internal compilation |
| `issue_source_to_bytes` | Source adaptation/parsing, key generation, and USK serialization |
| `encrypt_source_to_bytes` | Source parsing, PKE encryption, and ciphertext serialization |
| `decrypt_prebuilt` / `decrypt_from_bytes` | PKE decryption, without/with key and ciphertext deserialization |
| `source_roundtrip` | Source policies through issuance, encryption, USK/CT serialization/deserialization, and decryption; setup excluded |
| `issue_35_and_serialize_msk` | Sequential issuance of all 35 policies, USK serialization, and final MSK serialization |
| `setup_35_source_roundtrips_and_state_bytes` | Full setup, 35 source roundtrips, and final MSK/MPK serialization |
| Lifecycle | Add/delete/disable and update, rotation, pruning, both refresh modes, and reissuance after extension |
| Memory | Process peak RSS after the cost workload, before batch-1-only semantic validation |

The payload is a fixed 34-byte message. RNG-object initialization, network/disk
I/O, and snapshot restoration for isolated trials are outside timed regions.
Combined workflows include intermediate allocations and cleanup; postcondition
checks are outside timings where possible. Inclusive measurements overlap:
**do not sum them**. RSS is a process high-water mark, not isolated setup/heap
memory; reference CC+T/LP processes also run the maxima-only case.

Lifecycle tests verify behavior, not just return codes. Adding an attribute
does not grant it to a stored/refreshed omitted-dimension key; source reissuance
can grant it under unrestricted stock/CC+T semantics. After deletion, refresh
with `keep_old_secrets=false` can return `KeyError` after changing the USK;
that path is labeled as a **failing refresh**. Retained old key/ciphertext copies
remain usable. Successful rotation refresh is measured separately with and
without history. All variants rotate the same complete policy (12 rights),
and lifecycle state sizes include two issued keys. These tests do not extend
the fixed-snapshot theorem or measure cross-domain migration.

### Repetition, scaling, and storage trade-off

Defaults are six fresh-process batches, both uniform modes, and five shapes
(reference plus 2–5 anarchic dimensions with three concrete attributes each):
**180 processes**. Batches cover all six variant-order permutations; mode and
shape order alternate. Timing uses one pinned logical CPU. The runner records
load, frequency, governor, and temperatures without changing host settings.

Each policy/phase has 10 cryptographic samples after 2 warm-ups; cheap
parse/compile phases have 50 samples. Setup, lifecycle, and batch workflows
have 3 samples after 1 warm-up. Reporting averages calls within each policy,
then policies within a process, and gives mean, sample SD, range, and paired
ratios across six batch means. Calls are not treated as independent
replications. Random right iteration order and host noise remain sources of
variation; the statistics are descriptive for this workload and host.

Synthetic structures use sparse and complete policies. Full universes grow
as `4^d` for stock and `5^d` for CC+T/LP, exposing the authority-side cost of
maxima as dimensions increase. These profiles do not establish performance
for arbitrary Boolean expressions, deployments, mixed per-attribute encryption
hints, or unbounded dimension counts.

The storage model counts one MSK, one MPK, and `N` USKs. Initial MSK sizes
exclude issued users; at tracing level 1, the registry adds
`65*N + LEB128_length(N) - 1` bytes. Measurements at 1, 35, and 128 users
verify identical growth across variants, which cancels for the same user
count. The break-even estimate assumes an equal expected mix of the 35
policies and excludes replication/history/network; it is not universal.
Reduced authority can reduce cryptographic work, so a workflow speed
difference is not attributed solely to faster compiler code.

### Retained full-cost results (2026-12-07)

These are native-35-policy means from the six-batch native/full-cost run, not the
79-policy authorization corpus. Setup entries are mean ± batch SD in milliseconds;
authority bytes are before user issuance.

| Mode | Variant | MSK + MPK bytes | Mean USK bytes | Full setup ms |
| --- | --- | ---: | ---: | ---: |
| Classic | Native Covercrypt | 3,049 | 795.26 | 1.085 ± 0.050 |
| Classic | CC+T | 6,377 | 1,024.03 | 2.348 ± 0.159 |
| Classic | LP | 6,379 | 422.00 | 2.387 ± 0.219 |
| Hybridized | Native Covercrypt | 88,169 | 27,187.03 | 1.948 ± 0.080 |
| Hybridized | CC+T | 198,505 | 37,440.94 | 4.226 ± 0.181 |
| Hybridized | LP | 198,507 | 10,400.51 | 4.118 ± 0.221 |

LP reduces mean native USK bytes relative to stock by 46.94%/61.74%
(Classic/Hybridized), but roughly doubles reference initialization cost and
increases authority storage. In the stated equal-mix storage model, the added
authority bytes are offset at an expected 9/7 users, respectively. This is a
storage calculation, not a latency break-even claim. The measured setup plus
35 source-roundtrip workflow takes 18.81/35.20 ms for Native Covercrypt,
23.76/47.72 ms for CC+T, and 14.44/23.57 ms for LP; detailed batch variability is
in the reports.
At five anarchic dimensions, the universe expansion is 1,024 to 3,125 rights,
showing that the cost multiplier is not fixed at the reference value 80/36.

### Full-cost artifacts

All files are flat in `benchmark-results/`:

- `full-cost-20261207-bNN-<shape>-<mode>-<variant>.json`: raw samples, exact sizes,
  source policies, semantic decisions, and lifecycle checks;
- `full-cost-20261207-run.json` / `full-cost-20261207-run.log`: provenance, order, host traces,
  tests, and build output;
- `full-cost-20261207-source.tar.gz`: exact measured LP/driver/report source snapshot;
- `full-cost-20261207-summary.json` / `full-cost-20261207-summary.txt`: validated costs,
  scaling results, and storage comparisons;
- `full-cost-20261207-tables.tex`: generated table fragments with batch SDs;
- `full-cost-20261207-manifest.json`: artifact hashes, including raw measurements and
  the source archive.

Rebuild reports without rerunning cryptography:

```bash
python3 -B benches/full_cost_report.py --run "$PWD/benchmark-results/full-cost-20261207-run.json"
```

The reporter verifies raw/source checksums, completeness across variants,
modes, shapes, and batches, authorization outcomes, stable sizes, and registry
growth. Regenerating reports does not rerun measurements or change their recorded
source/toolchain provenance.

## Verify or regenerate retained reports

Verify all five current experimental checksum manifests:

```bash
for manifest in evaluation-artifact-manifest full-cost-20261207-manifest \
  migration-20261207-manifest review-20261207-manifest migration-modes-20261207-manifest; do
  python3 -B benches/artifact_manifest.py verify \
    --repo-root "$PWD" --manifest "benchmark-results/$manifest.json"
done
```

The regenerated `evaluation-artifact-manifest.json` binds the current shared
corpus, cross-build results, and default-test evidence to the same clean revision.
The four dated manifests separately bind the complete cost and migration
campaigns, including their exact measured-source archives.

To regenerate only shared semantic reports while preserving their recorded host
and revision metadata:

```bash
for scenario in classic hybridized; do
  python3 -B benches/evaluation_report.py \
    --scenario "$scenario" \
    --covercrypt "benchmark-results/$scenario-covercrypt.csv" \
    --lp "benchmark-results/$scenario-lp-covercrypt.csv" \
    --merged "benchmark-results/$scenario-pairs.csv" \
    --output "benchmark-results/$scenario-summary.json" \
    --environment-from-summary "benchmark-results/$scenario-summary.json" \
    --workers 12 --pinned 1 \
    | tee "benchmark-results/$scenario-summary.stdout.json"
done
```

The reporter verifies complete pair coverage, source/adapted policy strings,
canonical ciphertext encodings, Same-Y/Diff-Y groups, and every LP decision
against an independent coordinate oracle. It accepts both the earlier
historical raw schema and the current authorization-only schema; it never
aggregates historical size or latency columns.

Python reporting/controller checks can be run without new cost measurements:

```bash
python3 -B -m unittest discover -s benches -p 'test_*.py'
```

The executable migration plan and safety prerequisites above remain necessary;
passing these bounded tests is not a production-deployment guarantee.
