# Main-text evaluation

The repository retains the main paper's RQ1–RQ4 evidence. See the root
[README](../README.md) for workloads, boundaries, provenance, and operator
instructions.

| Evidence | Runner | Retained files in `benchmark-results/` |
| --- | --- | --- |
| Shared Full/Token-free authorization | `benches/run_evaluation.sh` | `classic-*`, `hybridized-*` |
| Boolean semantics, encoded rights, compatibility | default Rust tests; `benches/run_cross_version_validation.sh` | `unit-validation.*`, `boolean-cross-build.json`, `key-rights-cross-build.json`, `compatibility-matrix.json` |
| Native authorization, full costs, dimensional scaling | `benches/run_full_cost_evaluation.py` | `full-cost-*` |
| Eight migration scenarios and 272 rejection gates | `benches/run_migration_validation.py` | `migration-breadth.*`, its source archive and manifest |
| Application-inspired Boolean policies and controlled migration costs | `benches/run_review_evaluation.py` | `review-bc-main-*` |
| Paired compatibility-coexistence / strict-cutover comparison | `benches/run_migration_modes.py` | `migration-modes-main-*` |

Run every main-text experiment from a clean committed source state:

```sh
benches/run_all_evaluation.sh
```

The shared stage uses one decryption per pair, without timing loops.
Full costs use a separate driver and six fresh-process batches. The historical
`migration-breadth` wall times are diagnostics, not controlled performance
estimates. The additional `review-bc-main` run makes 6,144 actual Boolean-policy
decisions and measures 24 migration cells with six fresh-domain observations and
one excluded warm-up each. It includes local verification, file I/O, and publication,
not operator review or recipient delivery. All workloads are explicitly synthetic.
The separate mode comparison shares one fresh source and LP stage within each
pair, then measures two independent activations with alternating order. It
compares service admission, residual offline authority, activation and local-read
costs, and admitted versus retained logical material. Preserve/reduce remains an
independent target axis. Its accounted workflow costs share preparation and are
not independent full-pipeline repetitions.
Standalone stratified decrypt timings and compiler-only cost scaling are no
longer collected. Do not restore their result files or scripts.

The four shared-corpus raw CSVs retain their historical extra columns to
preserve evidence integrity. Semantic reports ignore those columns. The
retained full-cost and migration source archives likewise preserve the exact
historical build context, rather than claiming the current sources were measured.

Keep all retained outputs flat in `benchmark-results/`. For repeated native
or migration runs, use a fresh filename prefix. No timing values are pooled
across workloads, source snapshots, or encryption modes.
