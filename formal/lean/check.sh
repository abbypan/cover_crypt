#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
task_lean="${LPCOVERCRYPT_LEAN:-lean}"
task_lake="${LPCOVERCRYPT_LAKE:-lake}"
task_expected_version="$(sed -n 's|^leanprover/lean4:v||p' lean-toolchain)"
if [[ -z "$task_expected_version" ]]; then
  printf 'Missing Lean version in lean-toolchain.\n' >&2
  exit 1
fi
task_version="$("$task_lean" --version)"
case "$task_version" in
  "Lean (version $task_expected_version,"*) ;;
  *) printf 'Expected Lean %s from lean-toolchain; got: %s\n' "$task_expected_version" "$task_version" >&2; exit 1 ;;
esac
task_lake_version="$("$task_lake" env lean --version)"
if [[ "$task_lake_version" != "$task_version" ]]; then
  printf 'Lean and Lake resolve different compilers:\n%s\n%s\n' "$task_version" "$task_lake_version" >&2
  exit 1
fi
printf 'Checked at %s\n%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$task_version"
# A proof placeholder must never be accepted as a checked result. Also exclude
# project axioms and alternate native evaluation/trust shortcuts.
if rg -n '\b(sorry|admit|axiom|unsafe|native_decide)\b' LPCovercrypt LPCovercrypt.lean Examples.lean Checks.lean Checker.lean PolicyProbe.lean OutputChecker.lean WireProbe.lean; then
  printf 'Disallowed proof declaration or placeholder.\n' >&2
  exit 1
fi
"$task_lake" build
"$task_lake" env lean -DwarningAsError=true Examples.lean
"$task_lake" env lean -DwarningAsError=true Checks.lean
"$task_lake" env lean -DwarningAsError=true Audit.lean
printf 'Verification completed successfully.\n'
(cd ../.. && sha256sum formal/lean/lean-toolchain formal/lean/lakefile.toml \
  formal/lean/lake-manifest.json formal/lean/LPCovercrypt.lean \
  formal/lean/LPCovercrypt/*.lean formal/lean/Examples.lean \
  formal/lean/Checks.lean formal/lean/Checker.lean formal/lean/PolicyProbe.lean formal/lean/OutputChecker.lean formal/lean/WireProbe.lean formal/lean/Audit.lean formal/lean/check.sh \
  formal/lean/README.md)
