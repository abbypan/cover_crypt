#!/usr/bin/env python3
"""Targeted semantic ablations and opt-in Lean-gated migration activation.

Retain only flat reports, logs and source provenance in benchmark-results.
Cryptographic fixtures and build trees are private temporary files, not data.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from migration_cases import make_plan
from run_migration_validation import ROOT, build, control, entry, git, run_json, save


def run_checker(binary, evidence, expected=True):
    result = subprocess.run([str(binary)], input=control.encode(evidence),
                            capture_output=True, timeout=120)
    accepted = result.returncode == 0
    assert accepted == expected, result.stderr.decode()
    return {"accepted":accepted, "exit_code":result.returncode,
            "result":json.loads(result.stdout) if accepted else None,
            "reason":result.stderr.decode().strip()}


def check_ablation(binary, checker, log):
    reports = []
    for mode in ("classic", "hybridized"):
        report, _ = run_json([str(binary),mode],log)
        for row in report["rows"]:
            row["lean_check"] = run_checker(checker,row["checker_input"],not row["mismatch"])
        for variant in ("lp","legacy-broadcast-fold","key-absorption","pooled-disjunction"):
            selected = [r for r in report["rows"] if r["variant"]==variant]
            assert len(selected)==10
            assert sum(r["mismatch"] for r in selected)==(0 if variant=="lp" else 2)
        reports.append(report)
    return reports


def negative_inputs(evidence, checker):
    cases = []
    for kind in ("extra-target", "missing-user-row", "missing-object-column",
                 "wrong-observed-decision", "unknown-dimension", "conflicting-branch"):
        changed = deepcopy(evidence)
        if kind=="extra-target":
            changed["target"][0][0] = not changed["target"][0][0]
        elif kind=="missing-user-row":
            changed["target"].pop()
        elif kind=="missing-object-column":
            changed["observed"][0].pop()
        elif kind=="wrong-observed-decision":
            changed["observed"][0][0] = not changed["observed"][0][0]
        elif kind=="unknown-dimension":
            changed["users"][0]["policy"] = {"op":"atom","dimension":99,"value":1}
        else:
            d = next(i for i,x in enumerate(changed["dimensions"]) if not x["hierarchy"])
            changed["users"][0]["policy"] = {"op":"and",
                "left":{"op":"atom","dimension":d,"value":1},
                "right":{"op":"atom","dimension":d,"value":2}}
        cases.append({"case":kind, **run_checker(checker,changed,False)})
    return cases


def migration_trial(root, stock, lp, checker, mode, relation, log):
    root.mkdir(mode=0o700)
    plan = make_plan(json.loads((ROOT/"migration/plan-example.json").read_text()),mode,"boolean",relation)
    path, source, stage = root/"plan.json", root/"source", root/"stage"
    save(path,plan)
    run_json([str(stock),"fixture",str(path),str(source),"--payload-bytes","1024"],log)
    inspection,_ = run_json([str(lp),"inspect",str(path),str(source)],log)
    approval = inspection["binding_sha3_256"]
    run_json([str(lp),"stage",str(path),str(source),str(stage),approval],log)
    verified,_ = run_json([str(lp),"verify-model",str(path),str(source),str(stage),approval],log)
    evidence = verified["lean_input"]
    checked = run_checker(checker,evidence)
    failures = negative_inputs(evidence,checker)
    replay = []
    for field in ("binding_sha3_256","stage_sha3_256"):
        stale = deepcopy(checked["result"])
        stale[field] = "c"*64 if stale[field]!="c"*64 else "d"*64
        # The mutation keeps only the cached success flag, deliberately omitting
        # approval/candidate binding. It is not a full controller exploit.
        cached_flag_mutant = stale["accepted"] is True
        try:
            control.validate_lean_result(stale,approval,verified["stage_sha3_256"],72)
        except ValueError:
            guarded = False
        else:
            guarded = True
        assert cached_flag_mutant and not guarded
        replay.append({"changed":field,"cached_success_mutant_accepts":True,
                       "bound_gate_accepts":False})
    old = {"schema":"lp-domain-pointer-1","kind":"stock-v15","directory":str(source),
           "domain_id":control.digest((source/"legacy-mpk.bin").read_bytes())}
    activations = []
    for admission in ("compatibility","strict"):
        branch = root/admission
        branch.mkdir(mode=0o700)
        pointer,receipt,public = branch/"active.json",branch/"intent.json",branch/"public"
        control.write_new(pointer,control.encode(old))
        before = pointer.read_bytes()
        command = [sys.executable,"-B",str(ROOT/"tools/migration_control.py"),"activate",
                   "--tool",str(lp),"--plan",str(path),"--source",str(source),"--stage",str(stage),
                   "--public",str(public),"--pointer",str(pointer),"--receipt",str(receipt),
                   "--approval",approval,"--expect-current",control.digest(before),
                   "--offline-writes-frozen","--recipient-keys-delivered",
                   "--migration-mode",admission,"--lean-checker",str(checker)]
        failure_command = command.copy()
        failure_command[-1] = "/usr/bin/false"
        refusal,_ = run_json(failure_command,log,rejected=True)
        assert pointer.read_bytes()==before and not public.exists() and not receipt.exists()
        result,_ = run_json(command,log)
        selected = control.status(pointer)["descriptor"]
        assert selected["migration_mode"]==admission
        audit = json.loads(receipt.read_text())["verification"]["lean_authorization"]
        assert audit["accepted"] and audit["checked_pairs"]==72
        assert audit["binding_sha3_256"]==approval
        assert audit["stage_sha3_256"]==verified["stage_sha3_256"]
        activations.append({"mode":admission,"activated":result["activated"],
                            "checker_failure_refused_before_publication":refusal["rejected"],
                            "attestation":audit})
    return {"mode":mode,"relation":relation,"users":8,"objects":9,
            "evidence":evidence,"check":checked,"negative_inputs":failures,
            "cached_success_ablation":replay,"activations":activations}


def source_paths():
    paths = [ROOT/"Cargo.toml",ROOT/"Cargo.lock",ROOT/"tools/migration_control.py",
             ROOT/"examples/migrate_domain.rs",ROOT/"examples/semantic_ablation.rs",
             ROOT/"migration/plan-example.json"]
    paths += sorted((ROOT/"src").rglob("*.rs"))
    paths += sorted((ROOT/"formal/lean/LPCovercrypt").glob("*.lean"))
    paths += [p for p in (ROOT/"formal/lean").iterdir() if p.is_file()]
    paths += [ROOT/"benches"/name for name in ("run_semantic_assurance.py",
              "run_migration_validation.py","migration_cases.py","test_migration_control.py",
              "test_semantic_assurance.py")]
    return sorted(set(paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix",default="semantic-assurance-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase filename component")
    outputs = ROOT/"benchmark-results"
    log_path = outputs/f"{args.prefix}.log"
    report_path = outputs/f"{args.prefix}.json"
    archive_path = outputs/f"{args.prefix}-source.tar.gz"
    summary_path = outputs/f"{args.prefix}-summary.txt"
    manifest_path = outputs/f"{args.prefix}-manifest.json"
    for p in (log_path,report_path,archive_path,summary_path,manifest_path):
        if p.exists():
            raise SystemExit(f"refusing to overwrite an existing campaign: {p}")
    provenance = [entry(p) for p in source_paths()]
    base = git("rev-parse","HEAD")
    dirty = bool(git("status","--porcelain"))
    checker = ROOT/"formal/lean/.lake/build/bin/lp_policy_check"
    with log_path.open("w") as log:
        subprocess.run(["lake","build"],cwd=ROOT/"formal/lean",stdout=log,stderr=subprocess.STDOUT,check=True)
        with tempfile.TemporaryDirectory(prefix="lp-semantic-assurance-") as directory:
            temporary = Path(directory)
            print("Building isolated native and LP drivers; checking regressions.",flush=True)
            stock,lp,preflight = build(temporary,log)
            subprocess.run(["cargo","build","--offline","--locked","--release","--manifest-path",
                            str(temporary/"lp/Cargo.toml"),"--example","semantic_ablation"],
                           cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,check=True)
            ablation = check_ablation(temporary/"lp/target/release/examples/semantic_ablation",checker,log)
            migrations = []
            for mode in ("classic","hybridized"):
                for relation in ("preserve","reduce"):
                    print(f"Checking {mode}/{relation} with both activation modes.",flush=True)
                    migrations.append(migration_trial(temporary/f"{mode}-{relation}",stock,lp,checker,mode,relation,log))
    assert provenance==[entry(p) for p in source_paths()], "source changed during experiment"
    report = {"schema":"lp-semantic-assurance-campaign-1",
              "completed_utc":datetime.now(timezone.utc).isoformat(),"base_revision":base,
              "dirty_source_snapshot":dirty,"preflight":preflight,
              "scope":"targeted synthetic counterexamples; no prevalence or performance inference",
              "ablation":ablation,"migration":migrations}
    save(report_path,report)
    with tarfile.open(archive_path,"w:gz") as archive:
        for p in source_paths():
            archive.add(p,arcname=str(p.relative_to(ROOT)))
    rows = [r for mode in ablation for r in mode["rows"]]
    mismatches = {v:sum(r["mismatch"] for r in rows if r["variant"]==v)
                  for v in sorted({r["variant"] for r in rows})}
    summary_path.write_text(
        "Targeted semantic assurance (not statistical sampling)\n"
        f"Actual decryptions: {len(rows)}; mismatches per variant: {json.dumps(mismatches,sort_keys=True)}\n"
        f"Lean detected every mismatch: {all(r['lean_check']['accepted'] != r['mismatch'] for r in rows)}\n"
        "Migration: 4 fresh stages, 288 independently checked source/observed decisions, 8 checked activations.\n"
        "Negative inputs: 24 rejected; cached-success replay witnesses: 8 rejected by the bound gate.\n"
        "Checker process failures: 8 blocked before public export or publication.\n"
        "Authorization-only bridge: Rust checks payload equality and cryptographic domain isolation.\n"
        "Sources are a hashed working-tree snapshot, not a new clean commit; earlier performance results are unchanged.\n")
    save(manifest_path,{"schema":"lp-semantic-assurance-manifest-1","base_revision":base,
        "dirty_source_snapshot":dirty,"sources":provenance,
        "outputs":[entry(p) for p in (report_path,log_path,summary_path,archive_path)],
        "lean_executable_sha256":hashlib.sha256(checker.read_bytes()).hexdigest()})
    print(summary_path.read_text(),end="")


if __name__=="__main__":
    main()
