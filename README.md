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

Static and migration proofs are separately checked by the dependency-free
[Lean project](formal/lean/README.md); its verification record is
`benchmark-results/lean-verification.log`.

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

## Access-structure format and lifecycle validation

LP-Covercrypt uses access-structure format V2. A persistent monotone
allocation watermark prevents deleted attribute IDs, including dimension maxima,
from being reassigned along one non-rollback history. It survives structure and
master-key serialization. Failed registration does not consume an ID, and
exhaustion fails closed. Restoring an older snapshot or independently editing
concurrent copies still requires external coordination or a new master-key domain.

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
absence of fallback after LP denial. The current run's preflight includes 56 core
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
