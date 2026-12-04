#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
task_lean="${LPCOVERCRYPT_LEAN:-lean}"
task_lake="${LPCOVERCRYPT_LAKE:-lake}"
task_version="$("$task_lean" --version)"
case "$task_version" in
  'Lean (version 4.19.0,'*) ;;
  *) printf 'Expected pinned Lean 4.19.0; got: %s\n' "$task_version" >&2; exit 1 ;;
esac
# A proof placeholder must never be accepted as a checked result. Also exclude
# project axioms and alternate native evaluation/trust shortcuts.
if rg -n '\b(sorry|admit|axiom|unsafe|native_decide)\b' LPCovercrypt LPCovercrypt.lean Examples.lean; then
  printf 'Disallowed proof declaration or placeholder.\n' >&2
  exit 1
fi
"$task_lake" build
"$task_lake" env lean -DwarningAsError=true Examples.lean
"$task_lake" env lean -DwarningAsError=true Audit.lean
