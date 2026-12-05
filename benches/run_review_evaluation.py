#!/usr/bin/env python3
"""Additional review B/C evidence, with all retained results in one flat folder."""
from __future__ import annotations

import argparse
import itertools
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from review_cases import MIGRATION_SHAPES, PROFILES, migration_plan, workload
from run_full_cost_evaluation import ROOT, digest, entry, machine_sample, output, save
from run_migration_validation import BASELINE, build, control

DRIVER = "examples/review_policy_benchmark.rs"
SCRIPTS = ["benches/review_cases.py", "benches/review_report.py", "benches/test_review_evaluation.py",
           "benches/run_review_evaluation.py", "benches/run_migration_validation.py",
           "benches/migration_cases.py", "benches/run_full_cost_evaluation.py", "benches/full_cost_report.py",
           "benches/test_migration_control.py", "tools/migration_control.py", "migration/plan-example.json"]


def invoke(command, log, cpu, timeout=600):
    command = ["taskset", "-c", str(cpu), *map(str, command)]
    begin = time.perf_counter_ns()
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    seconds = (time.perf_counter_ns() - begin) / 1e9
    log.write("$ " + " ".join(command) + "\n" + completed.stderr)
    log.flush()
    if completed.returncode:
        raise RuntimeError(f"command failed: {completed.stderr}")
    return json.loads(completed.stdout), seconds


def storage(source, stage, public):
    def total(directory):
        return sum(p.stat().st_size for p in directory.iterdir() if p.is_file())
    values = {"source_bytes":total(source), "stage_bytes":total(stage), "public_bytes":total(public),
              "recipient_key_bytes":sum(p.stat().st_size for p in stage.glob("usk-*.bin"))}
    values["resident_files_bytes"] = values["source_bytes"] + values["stage_bytes"] + values["public_bytes"]
    return values


def migration_trial(root, stock, lp, mode, relation, shape, batch, cpu, log):
    root.mkdir(mode=0o700)
    plan, payload = migration_plan(json.loads((ROOT / "migration/plan-example.json").read_text()), mode, relation, shape)
    plan_path, source, stage, public = (root / name for name in ("plan.json", "legacy", "stage", "public"))
    save(plan_path, plan)
    invoke([stock, "fixture", plan_path, source, "--payload-bytes", payload], log, cpu)
    pointer, receipt = root / "active.json", root / "intent.json"
    old_pointer = {"schema":"lp-domain-pointer-1", "kind":"stock-v15", "directory":str(source),
                   "domain_id":control.digest((source / "legacy-mpk.bin").read_bytes())}
    old_bytes = control.encode(old_pointer)
    control.write_new(pointer, old_bytes)
    before = machine_sample(cpu)
    # Only the real inspect -> stage -> activate sequence is timed. Source
    # construction, operator review/delivery, warm-up, and postchecks are outside.
    begin = time.perf_counter_ns()
    inspected, inspect_s = invoke([lp, "inspect", plan_path, source], log, cpu)
    approval = inspected["binding_sha3_256"]
    staged, stage_s = invoke([lp, "stage", plan_path, source, stage, approval], log, cpu)
    activation, activate_s = invoke([
        sys.executable, "-B", ROOT / "tools/migration_control.py", "activate",
        "--tool", lp, "--plan", plan_path, "--source", source, "--stage", stage,
        "--public", public, "--pointer", pointer, "--receipt", receipt, "--approval", approval,
        "--expect-current", control.digest(old_bytes), "--offline-writes-frozen", "--recipient-keys-delivered"
    ], log, cpu)
    elapsed = (time.perf_counter_ns() - begin) / 1e9
    after = machine_sample(cpu)
    active = control.status(pointer)["descriptor"]
    assert active["kind"] == "lp-v2" and active["domain_id"] == staged["checks"]["domain_id"]
    assert not any(p.name.startswith(("usk-", "msk")) for p in public.iterdir())
    assert staged["complete"] and inspected["target_relation"]["added"] == 0
    return {"schema":"lp-review-migration-result-1", "batch":batch, "warmup":batch == 0,
            "shape":shape, "mode":mode, "relation":relation, "payload_bytes":payload,
            "users":len(plan["users"]), "objects":len(plan["documents"]),
            "seconds":{"inspect":inspect_s, "stage":stage_s, "activate":activate_s, "workflow":elapsed},
            "inspection":inspected, "stage":staged, "activation":activation, "activated":True,
            "storage":storage(source, stage, public), "host_before":before, "host_after":after}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="review-bc")
    parser.add_argument("--batches", type=int, default=6)
    parser.add_argument("--cpu", type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument("--workspace-parent", default=str(ROOT / "tmp"),
                        help="Filesystem for private, automatically removed migration workspaces")
    parser.add_argument("--shapes", default=",".join(MIGRATION_SHAPES))
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    args.shapes = args.shapes.split(",")
    args.workspace_parent = str(Path(args.workspace_parent).resolve())
    Path(args.workspace_parent).mkdir(parents=True, exist_ok=True)
    args.warmup = not args.smoke
    if args.smoke:
        if args.prefix == "review-bc":
            args.prefix = "review-bc-smoke"
        args.shapes, args.batches = ["u8-o9-k1"], 1
    if (not args.prefix.replace("-", "").isalnum() or args.batches < 1
            or len(set(args.shapes)) != len(args.shapes) or not args.shapes
            or any(s not in MIGRATION_SHAPES for s in args.shapes)
            or args.cpu not in os.sched_getaffinity(0)):
        parser.error("invalid prefix, repetition count, shapes or CPU")
    folder = ROOT / "benchmark-results"
    folder.mkdir(exist_ok=True)
    if list(folder.glob(f"{args.prefix}-*")):
        parser.error("prefix is already in use; choose a fresh one")
    source_paths = sorted({ROOT / p for p in ("Cargo.toml", "Cargo.lock", *SCRIPTS)}
                          | set(ROOT.glob("src/**/*.rs")) | set(ROOT.glob("examples/*.rs")))
    sources = [entry(p) for p in source_paths]
    source_archive = folder / f"{args.prefix}-source.tar.gz"
    with tarfile.open(source_archive, "w:gz") as archive:
        for p in source_paths:
            archive.add(p, arcname=str(p.relative_to(ROOT)))
    run_path, log_path = folder / f"{args.prefix}-run.json", folder / f"{args.prefix}-run.log"
    run = {"schema":"lp-review-run-1", "status":"running", "arguments":vars(args),
        "started_utc":datetime.now(timezone.utc).isoformat(), "baseline_commit":BASELINE,
        "lp_git_head":output(["git", "rev-parse", "HEAD"]),
        "source_worktree_status":output(["git", "status", "--porcelain", "--untracked-files=all", "--", ".", ":(exclude)benchmark-results/**"]),
        "source_files":sources, "source_archive":entry(source_archive),
        "environment":{"platform":platform.platform(), "rustc":output(["rustc", "--version"]),
                       "cargo":output(["cargo", "--version"]), "python":sys.version,
                       "cpu":args.cpu, "allowed_cpus":sorted(os.sched_getaffinity(0)),
                       "filesystem":output(["findmnt", "-T", args.workspace_parent, "-n", "-o", "FSTYPE,SOURCE,OPTIONS"])},
        "design":{
            "application":"Two authored four-dimensional profiles, 16 key policies and 32 ciphertext policies each; native syntax, T identity; all actual serialized encrypt/decrypt decisions.",
            "repetitions":"One excluded full-workflow warm-up per cell; six fresh-domain observations per cell, fresh stock/LP keys and processes, pinned CPU. Reverse cell order and alternate preserve/reduce and mode order.",
            "boundaries":"Timed inspect + stage (including internal target verification) + activate (including re-verification, public export and pointer switch). Includes process startup, local reads/writes/fsync and JSON handling. Excludes fixture creation, human review, recipient delivery, rollback and postchecks. Reported phase times are non-overlapping command durations, not inner cryptographic phase costs.",
            "storage":"Logical bytes of source, staged and public files simultaneously retained after activation; excludes filesystem allocation overhead, control files, caches and RAM. Not measured peak RSS or secure-erasure cost.",
            "limits":"Synthetic scenarios and cloned Boolean inventories, not real deployments or independent security observations. Warm filesystem-cache regime; no cache flushing, power-loss guarantee, remote delivery, network, live writes or distributed cutover. Governor/load are observed, not controlled. No performance inference across old campaigns."
        }, "workloads":{}, "policies":[], "migration":[]}
    save(run_path, run)
    try:
        with log_path.open("w") as log, tempfile.TemporaryDirectory(prefix="lp-review-build-") as temporary:
            tmp = Path(temporary)
            print("Checking new workloads and reports, then building stock and LP snapshots", flush=True)
            subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "benches", "-p", "test_review_evaluation.py"],
                           check=True, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            stock, lp, preflight = build(tmp, log)
            for tree in (tmp / "stock", tmp / "lp"):
                shutil.copy2(ROOT / DRIVER, tree / DRIVER)
                subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--manifest-path", tree / "Cargo.toml",
                                "--example", "review_policy_benchmark"], check=True, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            run["preflight"] = preflight
            policy_binaries = {"stock":tmp / "stock/target/release/examples/review_policy_benchmark",
                               "cc-t":tmp / "stock/target/release/examples/review_policy_benchmark",
                               "lp":tmp / "lp/target/release/examples/review_policy_benchmark"}
            run["binary_sha256"] = {"migration_stock":digest(stock), "migration_lp":digest(lp),
                                    **{f"policy_{v}":digest(p) for v, p in policy_binaries.items()}}
            if sources != [entry(p) for p in source_paths]:
                raise RuntimeError("source changed during build")
            for profile in PROFILES:
                path = folder / f"{args.prefix}-workload-{profile}.json"
                save(path, workload(profile))
                run["workloads"][profile] = entry(path)
                for mode, variant in itertools.product(("classic", "hybridized"), ("stock", "cc-t", "lp")):
                    print(f"Application decisions: {profile}/{mode}/{variant}", flush=True)
                    raw, _ = invoke([policy_binaries[variant], path, variant, mode], log, args.cpu)
                    result = folder / f"{args.prefix}-policy-{profile}-{mode}-{variant}.json"
                    save(result, raw)
                    run["policies"].append({"file":entry(result)})
                    save(run_path, run)
            first = 0 if args.warmup else 1
            for batch in range(first, args.batches + 1):
                shapes = args.shapes if batch % 2 else list(reversed(args.shapes))
                modes = ("classic", "hybridized") if batch % 2 else ("hybridized", "classic")
                relations = ("preserve", "reduce") if batch % 2 else ("reduce", "preserve")
                for shape, mode, relation in itertools.product(shapes, modes, relations):
                    name = f"b{batch:02d}-{shape}-{mode}-{relation}"
                    print(f"Migration {'warm-up' if batch == 0 else 'measurement'}: {name}", flush=True)
                    with tempfile.TemporaryDirectory(prefix="lp-review-trial-", dir=args.workspace_parent) as trial:
                        result = migration_trial(Path(trial) / "workspace", stock, lp, mode, relation,
                                                 shape, batch, args.cpu, log)
                    path = folder / f"{args.prefix}-migration-{name}.json"
                    save(path, result)
                    run["migration"].append({"file":entry(path)})
                    save(run_path, run)
        if sources != [entry(p) for p in source_paths]:
            raise RuntimeError("source changed during measurements")
        run["status"] = "complete"
        run["temporary_key_material_removed"] = True
        run["finished_utc"] = datetime.now(timezone.utc).isoformat()
        save(run_path, run)
        from review_report import write_report
        write_report(run_path)
        print(f"Completed; reports in benchmark-results/{args.prefix}-summary.*", flush=True)
    except BaseException as error:
        run["status"] = "failed"
        run["error"] = repr(error)
        save(run_path, run)
        raise


if __name__ == "__main__":
    main()
