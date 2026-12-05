#!/usr/bin/env bash
set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
results_dir="$repo_dir/benchmark-results"
baseline_ref=089a548
lp_head=$(git -C "$repo_dir" rev-parse HEAD)

full_jobs=${FULL_JOBS:-12}
full_pin_workers=${FULL_PIN_WORKERS:-1}
full_cost_prefix=${FULL_COST_PREFIX:-full-cost-reproduction}
migration_prefix=${MIGRATION_PREFIX:-migration-reproduction}
review_prefix=${REVIEW_PREFIX:-review-reproduction}
migration_modes_prefix=${MIGRATION_MODES_PREFIX:-migration-modes-reproduction}

assert_same_clean_head() {
    local current
    current=$(git -C "$repo_dir" rev-parse HEAD)
    if [[ "$current" != "$lp_head" ]]; then
        echo "LP HEAD changed during evaluation: expected $lp_head, found $current" >&2
        exit 2
    fi
    if [[ -n $(git -C "$repo_dir" status --porcelain --untracked-files=all -- \
        . ':(exclude)benchmark-results/**') ]]; then
        echo "all paper experiments require one clean tracked source worktree" >&2
        git -C "$repo_dir" status --short -- . ':(exclude)benchmark-results/**' >&2
        exit 2
    fi
}

assert_same_clean_head
for prefix in "$full_cost_prefix" "$migration_prefix" "$review_prefix" "$migration_modes_prefix"; do
    if ! [[ "$prefix" =~ ^[[:alnum:]][[:alnum:]-]*$ ]]; then
        echo "result prefixes must be alphanumeric with optional hyphens" >&2
        exit 2
    fi
done
for result in "$results_dir/$full_cost_prefix-run.json" "$results_dir/$migration_prefix.json" "$results_dir/$review_prefix-run.json" "$results_dir/$migration_modes_prefix-run.json"; do
    if [[ -e "$result" ]]; then
        echo "choose unused FULL_COST_PREFIX, MIGRATION_PREFIX, REVIEW_PREFIX and MIGRATION_MODES_PREFIX: $result already exists" >&2
        exit 2
    fi
done
mkdir -p "$results_dir"

echo "[1/7] Running the complete default test suite at $lp_head"
cargo test --offline --locked --manifest-path "$repo_dir/Cargo.toml" 2>&1 \
    | tee "$results_dir/unit-validation.log"
assert_same_clean_head
python3 "$repo_dir/benches/artifact_manifest.py" stage \
    --repo-root "$repo_dir" \
    --stage unit-validation \
    --command "cargo test --offline --locked" \
    --data-file "$results_dir/unit-validation.log" \
    --output "$results_dir/unit-validation-metadata.json"

echo "[2/7] Running Boolean, encoded-right, and compatibility cross-build validation"
EXPECTED_LP_HEAD="$lp_head" RESULTS_DIR="$results_dir" \
    "$repo_dir/benches/run_cross_version_validation.sh"
assert_same_clean_head

echo "[3/7] Running the exhaustive shared-domain authorization corpus"
EXPECTED_LP_HEAD="$lp_head" \
JOBS="$full_jobs" PIN_WORKERS="$full_pin_workers" \
RESULTS_DIR="$results_dir" \
    "$repo_dir/benches/run_evaluation.sh"
assert_same_clean_head

python3 "$repo_dir/benches/artifact_manifest.py" all-results \
    --repo-root "$repo_dir" \
    --results-dir "$results_dir" \
    --baseline-ref "$baseline_ref" \
    --output "$results_dir/evaluation-artifact-manifest.json"

python3 "$repo_dir/benches/artifact_manifest.py" verify \
    --repo-root "$repo_dir" \
    --manifest "$results_dir/evaluation-artifact-manifest.json"

echo "[4/7] Running native / CC+T / LP full costs and scaling"
python3 -B "$repo_dir/benches/run_full_cost_evaluation.py" --prefix "$full_cost_prefix"
assert_same_clean_head
python3 "$repo_dir/benches/artifact_manifest.py" verify \
    --repo-root "$repo_dir" --manifest "$results_dir/$full_cost_prefix-manifest.json"

echo "[5/7] Running fresh-domain migration validation"
python3 -B "$repo_dir/benches/run_migration_validation.py" --prefix "$migration_prefix"
assert_same_clean_head
python3 "$repo_dir/benches/artifact_manifest.py" verify \
    --repo-root "$repo_dir" --manifest "$results_dir/$migration_prefix-manifest.json"

echo "[6/7] Running application-inspired policies and controlled migration costs"
python3 -B "$repo_dir/benches/run_review_evaluation.py" --prefix "$review_prefix"
assert_same_clean_head
python3 "$repo_dir/benches/artifact_manifest.py" verify \
    --repo-root "$repo_dir" --manifest "$results_dir/$review_prefix-manifest.json"

echo "[7/7] Running paired compatibility / strict migration-mode comparison"
python3 -B "$repo_dir/benches/run_migration_modes.py" --prefix "$migration_modes_prefix"
assert_same_clean_head
python3 "$repo_dir/benches/artifact_manifest.py" verify \
    --repo-root "$repo_dir" --manifest "$results_dir/$migration_modes_prefix-manifest.json"

echo "Main-text experiments completed at clean LP commit: $lp_head"
echo "Shared-domain, full-cost, migration, review-addition, and mode-comparison results retain separate manifests."
