#!/usr/bin/env python3
"""Connect existing semantic compiler faults to complete-output validation.

Only public observations and source provenance are retained, flat in
benchmark-results. The faulty compiler is built in a private temporary copy.
This follow-up does not rerun or pool the earlier output-checking cost campaign.
"""
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

from run_migration_validation import ROOT, entry, git, save
from run_output_validation import (
    CHECKER, DIMENSIONS, DRIVER, expected, invoke, source_paths as output_sources,
)

CASES = (
    {"fault": "broadcast-fold", "key": "DPT::DEV || *",
     "ciphertext": "DPT::DEV", "permitted": True},
    {"fault": "absorption", "key": "DPT::DEV || (DPT::DEV && SEC::MED)",
     "ciphertext": "SEC::LOW", "permitted": True},
    {"fault": "pooling", "key": "DPT::DEV || SEC::MED",
     "ciphertext": "DPT::DEV && SEC::LOW", "permitted": False},
)
NEUTRAL = {"key": "SEC::MED", "ciphertext": "SEC::LOW"}


def output_delta(original, mutant):
    """Require a changed key output with the same source and registry binding."""
    assert original["role"] == mutant["role"] == "key"
    left, right = deepcopy(original), deepcopy(mutant)
    old, new = set(map(tuple, left.pop("encoded_rights"))), set(map(tuple, right.pop("encoded_rights")))
    assert left == right, "fault changed the checker source or registry"
    assert old == expected(original)[0], "original compiler disagrees with source oracle"
    assert new != old, "fault has no effect on the complete output"
    return {"added": sorted(new - old), "removed": sorted(old - new)}


def verify_trial(original, unchecked, checked, neutral, permitted):
    for row in (original, unchecked, neutral):
        assert row["issued"] and row["encapsulated"]
    for row in (original, neutral):
        assert len(row["attestations"]) == 2
        assert all(a["accepted"] for a in row["attestations"])
    assert original["decrypts"] is permitted
    assert unchecked["decrypts"] is (not permitted)
    assert neutral["decrypts"] is True
    assert checked["issued"] is False and checked["msk_unchanged"] is True
    assert not checked.get("encapsulated", False)
    assert "output checker rejected" in checked["error"]


def trials(binary):
    clean = {k: v for k, v in os.environ.items()
             if k not in ("LP_REWRITE_TEST_MUTANT", "LP_OUTPUT_FAULT")}
    rows = []
    for mode in ("classic", "hybridized"):
        for case in CASES:
            print(f"Checking {case['fault']} before {mode} key generation.", flush=True)
            env = {**clean, "LP_REWRITE_TEST_MUTANT": case["fault"]}
            pair = {k: case[k] for k in ("key", "ciphertext")}
            content = {"dimensions": DIMENSIONS, "mode": mode, "pairs": [pair]}
            probes = {**content, "policies": [case["key"], case["ciphertext"]]}
            original_packets = invoke([DRIVER, "probe"], probes, clean)
            mutant_packets = invoke([binary, "probe"], probes, env)
            original_key, mutant_key = original_packets[0]["key"], mutant_packets[0]["key"]
            delta = output_delta(original_key, mutant_key)
            ciphertext = original_packets[1]["ciphertext"]
            assert ciphertext == mutant_packets[1]["ciphertext"]
            requirements = set(map(tuple, ciphertext["encoded_rights"]))
            assert requirements == expected(ciphertext)[0]
            assert bool(requirements & expected(original_key)[0]) is case["permitted"]
            assert bool(requirements & set(map(tuple, mutant_key["encoded_rights"]))) is (not case["permitted"])
            original = invoke([DRIVER, "run", CHECKER], content, clean)[0]
            unchecked = invoke([binary, "run-unchecked", CHECKER], content, env)[0]
            checked = invoke([binary, "run", CHECKER], content, env)[0]
            neutral = invoke([binary, "run", CHECKER], {**content, "pairs": [NEUTRAL]}, env)[0]
            verify_trial(original, unchecked, checked, neutral, case["permitted"])
            rows.append({"mode": mode, "fault": case["fault"], "source_pair": pair,
                         "source_permits": case["permitted"], "output_delta": delta,
                         "original_key_output": original_key, "mutant_key_output": mutant_key,
                         "ciphertext_output": ciphertext, "original_checked": original,
                         "mutant_unchecked": unchecked, "mutant_checked": checked,
                         "unaffected_control": neutral})
    return rows


def source_paths():
    return sorted(set(output_sources()) | {ROOT/"benches/shared_compiler_fault.patch"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="output-semantic-faults-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase component")
    paths = {ext: ROOT/"benchmark-results"/f"{args.prefix}{ext}" for ext in
             (".json", ".log", "-summary.txt", "-manifest.json", "-source.tar.gz")}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("refusing to overwrite a campaign")
    provenance = [entry(p) for p in source_paths()]
    with paths[".log"].open("w") as log:
        subprocess.run(["bash", "check.sh"], cwd=ROOT/"formal/lean", check=True,
                       stdout=log, stderr=subprocess.STDOUT)
        for command in (["cargo", "test", "--locked", "--lib"],
                        ["cargo", "test", "--locked", "--lib", "--features", "test-utils", "checked_"],
                        ["cargo", "build", "--locked", "--release", "--example", "checked_compilation"],
                        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "benches", "-p", "test_*.py"]):
            subprocess.run(command, cwd=ROOT, check=True, stdout=log, stderr=subprocess.STDOUT)
        with tempfile.TemporaryDirectory(prefix="lp-output-semantic-faults-") as directory:
            copied = Path(directory)/"compiler"
            copied.mkdir()
            shutil.copytree(ROOT/"src", copied/"src")
            shutil.copytree(ROOT/"examples", copied/"examples")
            for name in ("Cargo.toml", "Cargo.lock"):
                shutil.copy2(ROOT/name, copied/name)
            subprocess.run(["patch", "--batch", "-p1", "--forward", "-i",
                            str(ROOT/"benches/shared_compiler_fault.patch")],
                           cwd=copied, check=True, stdout=log, stderr=subprocess.STDOUT)
            subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "--example", "checked_compilation"],
                           cwd=copied, check=True, stdout=log, stderr=subprocess.STDOUT)
            binary = copied/"target/release/examples/checked_compilation"
            rows = trials(binary)
            mutant_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert provenance == [entry(p) for p in source_paths()], "sources changed during campaign"
    report = {"schema": "lp-output-semantic-faults-1",
              "completed_utc": datetime.now(timezone.utc).isoformat(),
              "base_revision": git("rev-parse", "HEAD"), "rows": rows,
              "scope": "Three existing key-compiler semantic rewrites, each in both uniform encryption modes. Source trees, registry bindings, ciphertext compilation, hook, checker and cryptographic core are unchanged. Without checking, real decryptions violate the source contract; checking refuses before key generation and MSK mutation. Unaffected controls also run in every mutant. Targeted synthetic faults, not deployed vulnerabilities, broad fault coverage, or new performance measurements."}
    summary = {"semantic_fault_cases": len(rows), "original_checked_passes": len(rows),
               "mutant_false_accepts_without_check": sum(not r["source_permits"] for r in rows),
               "mutant_false_denials_without_check": sum(r["source_permits"] for r in rows),
               "mutant_stopped_before_key_generation": len(rows),
               "msk_unchanged_on_refusal": len(rows), "unaffected_mutant_controls_pass": len(rows),
               "by_fault": [{"fault": case["fault"], "cases": 2,
                             "source_permits": case["permitted"],
                             "unchecked_decrypts": not case["permitted"], "checked_issues": False}
                            for case in CASES]}
    save(paths[".json"], report)
    save(paths["-summary.txt"], summary)
    with tarfile.open(paths["-source.tar.gz"], "w:gz") as archive:
        for path in source_paths():
            archive.add(path, arcname=str(path.relative_to(ROOT)))
    save(paths["-manifest.json"], {"schema": "lp-output-semantic-faults-manifest-1",
         "sources": provenance, "binaries": {"mutant_checked_compilation": mutant_hash,
             **{p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (DRIVER, CHECKER)}},
         "outputs": [entry(p) for ext, p in paths.items() if ext != "-manifest.json"]})
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
