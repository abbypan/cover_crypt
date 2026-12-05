#!/usr/bin/env python3
"""Paired, offline compatibility/strict admission experiments; flat artifacts."""
from __future__ import annotations

import argparse
import itertools
import json
import os
import platform
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from migration_cases import ALLOWED
from review_cases import MIGRATION_SHAPES, migration_plan
from run_full_cost_evaluation import ROOT, digest, entry, machine_sample, output, save
from run_migration_validation import BASELINE, build, control
from run_review_evaluation import invoke

MODES = ("compatibility", "strict")
SUPPORT = ("tools/migration_control.py", "migration/plan-example.json",
           "benches/run_migration_modes.py", "benches/migration_modes_report.py",
           "benches/test_migration_modes.py", "benches/test_migration_control.py",
           "benches/run_migration_validation.py", "benches/migration_cases.py",
           "benches/run_review_evaluation.py", "benches/review_cases.py",
           "benches/run_full_cost_evaluation.py", "benches/full_cost_report.py")


def expected_old(user, document):
    return document.rsplit("-", 1)[0] in ALLOWED["preserve"][user.rsplit("-", 1)[0]]


def plaintext_digest(document, size):
    seed = f"Synthetic migration fixture: {document}".encode()
    return control.digest((seed * ((size + len(seed) - 1) // len(seed)))[:size])


def recipient_packages(root, plan, source, stage, old, lp_id):
    root.mkdir(mode=0o700)
    packages = {}
    for route, directory, kind, domain_id in (
        ("legacy", source, "stock-v15", old["domain_id"]), ("lp", stage, "lp-v2", lp_id)
    ):
        for user in plan["users"]:
            if route == "lp" and user["target_policy"] is None:
                continue
            name = user["old_key"] if route == "legacy" else f"usk-{user['id']}.bin"
            data = (directory/name).read_bytes()
            filename = f"{route}-{user['id']}.bin"
            control.write_new(root/filename, data)
            package = root/f"{route}-{user['id']}.json"
            control.write_new(package, control.encode({"schema":"lp-domain-key-package-1",
                "kind":kind, "domain_id":domain_id, "file":filename, "sha3_256":control.digest(data)}))
            packages[route, user["id"]] = package
    return packages


def footprints(source, stage, public, recipients, pointer, receipt, mode):
    def total(directory):
        return sum(p.stat().st_size for p in directory.iterdir() if p.is_file())
    def bundle_bytes(directory):
        manifest = json.loads((directory/"public-manifest.json").read_text())
        return sum(f["bytes"] for f in manifest["files"])
    old_public, lp_public = bundle_bytes(source), bundle_bytes(public)
    old_keys = sum(p.stat().st_size for p in recipients.glob("legacy-*.bin"))
    lp_keys = sum(p.stat().st_size for p in recipients.glob("lp-*.bin"))
    values = {"source_bytes":total(source), "stage_bytes":total(stage),
              "lp_public_files_bytes":total(public), "recipient_package_files_bytes":total(recipients)}
    values.update(retained_material_bytes=sum(values.values()),
                  control_bytes=pointer.stat().st_size + receipt.stat().st_size,
                  legacy_public_bytes=old_public, lp_public_bytes=lp_public,
                  admitted_public_bytes=lp_public + (old_public if mode == "compatibility" else 0),
                  admitted_recipient_key_bytes=lp_keys + (old_keys if mode == "compatibility" else 0))
    return values


def route_matrix(pointer, packages, plan, tool, mode, size):
    rows = []
    for user, document in itertools.product(plan["users"], plan["documents"]):
        for route in ("legacy", "lp"):
            expected = (expected_old(user["id"], document["id"]) and mode == "compatibility"
                        if route == "legacy" else user["id"] in document["allowed_users"])
            package = packages.get((route, user["id"]))
            if package is None:
                # Unreissued users possess an old key, not an invented LP key.
                try:
                    control.check_read(pointer, packages["legacy", user["id"]], document["id"], tool, "lp")
                except ValueError as error:
                    assert "key package belongs to another domain" in str(error)
                    outcome = {"accepted":False, "admitted":False, "cryptographic_attempts":0,
                               "plaintext_sha3_256":None, "reason":"no issued LP key; old key rejected"}
                else:
                    raise AssertionError("unreissued old key admitted to LP")
            else:
                outcome = control.check_read(pointer, package, document["id"], tool, route)
                attempts = 0 if route == "legacy" and mode == "strict" else 1
                assert outcome["cryptographic_attempts"] == attempts
            assert outcome["accepted"] == expected
            if expected:
                assert outcome["plaintext_sha3_256"] == plaintext_digest(document["id"], size)
            rows.append({"route":route, "user":user["id"], "document":document["id"],
                         "expected":expected, **outcome})
    combined = {(r["user"],r["document"]) for r in rows if r["accepted"]}
    expected_union = {(u["id"],d["id"]) for u,d in itertools.product(plan["users"],plan["documents"])
                      if (expected_old(u["id"],d["id"]) if mode == "compatibility" else u["id"] in d["allowed_users"])}
    assert combined == expected_union
    return {"rows":rows, "combined_accepts":len(combined),
            "legacy_accepts":sum(r["accepted"] for r in rows if r["route"] == "legacy"),
            "lp_accepts":sum(r["accepted"] for r in rows if r["route"] == "lp")}


def rejected_activation(command, pointer, before, receipt, cpu, log):
    completed = subprocess.run(["taskset", "-c", str(cpu), *map(str, command)],
                               cwd=ROOT, capture_output=True, text=True, timeout=180)
    log.write("Expected rejection: " + " ".join(map(str, command)) + "\n" + completed.stderr)
    log.flush()
    assert completed.returncode and "cutover refused or interrupted:" in completed.stderr
    assert pointer.read_bytes() == before and not receipt.exists()
    return {"rejected":True, "pointer_unchanged":True, "reason":completed.stderr.strip()}


def paired_trial(root, stock, lp, encryption, relation, shape, batch, cpu, log):
    root.mkdir(mode=0o700)
    plan, size = migration_plan(json.loads((ROOT/"migration/plan-example.json").read_text()), encryption, relation, shape)
    plan_path, source, stage = root/"plan.json", root/"source", root/"stage"
    save(plan_path, plan)
    invoke([stock, "fixture", plan_path, source, "--payload-bytes", size], log, cpu)
    old = {"schema":"lp-domain-pointer-1", "kind":"stock-v15", "directory":str(source),
           "domain_id":control.digest((source/"legacy-mpk.bin").read_bytes())}
    old_bytes = control.encode(old)
    before = machine_sample(cpu)
    inspected, inspect_s = invoke([lp, "inspect", plan_path, source], log, cpu)
    approval = inspected["binding_sha3_256"]
    assert all(r["old_accepts"] == expected_old(r["user"],r["document"]) for r in inspected["decisions"])
    staged, stage_s = invoke([lp, "stage", plan_path, source, stage, approval], log, cpu)
    assert staged["complete"] and inspected["target_relation"]["added"] == 0
    recipients = root/"recipients"
    packages = recipient_packages(recipients, plan, source, stage, old, staged["checks"]["domain_id"])
    complete_matrix = shape == "u8-o9-k1" and batch == 1
    mode_order = MODES if batch % 2 else tuple(reversed(MODES))
    observations = []
    for mode in mode_order:
        print(f"  {mode}: {shape}/{encryption}/{relation}/b{batch:02d}", flush=True)
        # Keep only one exported public copy at a time. The shared stage is
        # immutable; each mode starts from an independent copy of the old pointer.
        with tempfile.TemporaryDirectory(prefix=f"{mode}-", dir=root) as branch:
            branch = Path(branch)
            pointer, receipt, public = branch/"active.json", branch/"intent.json", branch/"public"
            control.write_new(pointer, old_bytes)
            command = [sys.executable, "-B", ROOT/"tools/migration_control.py", "activate",
                       "--tool", lp, "--plan", plan_path, "--source", source, "--stage", stage,
                       "--public", public, "--pointer", pointer, "--receipt", receipt,
                       "--approval", approval, "--expect-current", control.digest(old_bytes),
                       "--offline-writes-frozen", "--recipient-keys-delivered", "--migration-mode", mode]
            failures = []
            if complete_matrix:
                for flag, value in (("--approval", "invalid"), ("--expect-current", "absent")):
                    changed = command.copy()
                    changed[changed.index(flag) + 1] = value
                    failures.append({"case":flag, **rejected_activation(changed,pointer,old_bytes,receipt,cpu,log)})
                seal = stage/"stage.json"
                original = seal.read_bytes()
                try:
                    seal.write_bytes(original + b"\x00")
                    failures.append({"case":"tampered-stage", **rejected_activation(command,pointer,old_bytes,receipt,cpu,log)})
                finally:
                    seal.write_bytes(original)
            activation, activation_s = invoke(command, log, cpu)
            current = control.status(pointer)["descriptor"]
            assert current["migration_mode"] == mode
            assert set(current["routes"]) == ({"lp", "legacy"} if mode == "compatibility" else {"lp"})
            assert current["routes"]["lp"]["domain_id"] == staged["checks"]["domain_id"]
            measurements, witnesses = {}, {}
            for route, document in (("lp", "low-0"), ("legacy", "development-0"), ("lp", "development-0")):
                name = f"{route}-{document}"
                result, seconds = invoke([sys.executable, "-B", ROOT/"tools/migration_control.py", "check-read",
                    "--pointer", pointer, "--key-package", packages[route,"alice-0"],
                    "--document", document, "--tool", lp, "--route", route], log, cpu)
                expected = (mode == "compatibility" if route == "legacy" else document == "low-0" or relation == "preserve")
                assert result["accepted"] == expected
                assert result["cryptographic_attempts"] == (0 if route == "legacy" and mode == "strict" else 1)
                if expected:
                    assert result["plaintext_sha3_256"] == plaintext_digest(document,size)
                measurements[name] = seconds
                witnesses[name] = result
            offline, _ = invoke([lp, "probe", source/"legacy-usk-alice-0.bin", source/"legacy-ct-development-0.bin"], log, cpu)
            assert offline["accepted"] and offline["plaintext_sha3_256"] == plaintext_digest("development-0", size)
            matrix = route_matrix(pointer,packages,plan,lp,mode,size) if complete_matrix else None
            footprint = footprints(source,stage,public,recipients,pointer,receipt,mode)
            undo = control.rollback(pointer,receipt,activation["receipt_sha3_256"])
            assert undo["rolled_back"] and pointer.read_bytes() == old_bytes
            observations.append({"migration_mode":mode, "activation":activation,
                "active_configuration":current,
                "seconds":{"activate":activation_s, **activation["phase_seconds"],
                           "workflow_accounted":inspect_s+stage_s+activation_s},
                "read_seconds":measurements, "witnesses":witnesses,
                "offline_legacy_witness":offline, "matrix":matrix, "negative_checks":failures,
                "storage":footprint, "exact_legacy_pointer_rollback":True})
    footprints_seen = [v["storage"]["retained_material_bytes"] for v in observations]
    assert footprints_seen[0] == footprints_seen[1]
    return {"schema":"lp-migration-modes-pair-1", "batch":batch, "warmup":batch == 0,
            "shape":shape, "encryption_mode":encryption, "target_relation":relation,
            "users":len(plan["users"]), "objects":len(plan["documents"]), "payload_bytes":size,
            "mode_order":list(mode_order), "inspection":inspected, "stage":staged,
            "common_seconds":{"inspect":inspect_s,"stage":stage_s}, "modes":observations,
            "host_before":before, "host_after":machine_sample(cpu)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="migration-modes")
    parser.add_argument("--batches", type=int, default=6)
    parser.add_argument("--cpu", type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument("--shapes", default=",".join(MIGRATION_SHAPES))
    parser.add_argument("--workspace-parent", type=Path, default=ROOT/"tmp")
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    args.shapes = args.shapes.split(",")
    args.workspace_parent = str(args.workspace_parent.resolve())
    Path(args.workspace_parent).mkdir(parents=True,exist_ok=True)
    args.warmup = not args.smoke
    if args.smoke:
        args.shapes, args.batches = ["u8-o9-k1"], 1
    if (not args.prefix.replace("-", "").isalnum() or args.batches < 1
            or not args.shapes or len(set(args.shapes)) != len(args.shapes)
            or "u8-o9-k1" not in args.shapes or any(s not in MIGRATION_SHAPES for s in args.shapes)
            or args.cpu not in os.sched_getaffinity(0)):
        parser.error("invalid prefix, batches, shapes (base fixture required), or CPU")
    folder = ROOT/"benchmark-results"
    folder.mkdir(exist_ok=True)
    if list(folder.glob(f"{args.prefix}-*")):
        parser.error("prefix already used; choose a new one")
    paths = sorted({ROOT/p for p in ("Cargo.toml", "Cargo.lock", *SUPPORT)}
                   | set(ROOT.glob("src/**/*.rs")) | set(ROOT.glob("examples/*.rs")))
    sources = [entry(p) for p in paths]
    archive_path = folder/f"{args.prefix}-source.tar.gz"
    with tarfile.open(archive_path,"w:gz") as archive:
        for path in paths:
            archive.add(path,arcname=str(path.relative_to(ROOT)))
    run_path, log_path = folder/f"{args.prefix}-run.json", folder/f"{args.prefix}-run.log"
    run = {"schema":"lp-migration-modes-run-1", "status":"running", "arguments":vars(args),
        "started_utc":datetime.now(timezone.utc).isoformat(), "baseline_commit":BASELINE,
        "lp_git_head":output(["git","rev-parse","HEAD"]),
        "source_worktree_status":output(["git","status","--porcelain","--untracked-files=all","--",".",":(exclude)benchmark-results/**"]),
        "source_files":sources,"source_archive":entry(archive_path),
        "environment":{"platform":platform.platform(),"rustc":output(["rustc","--version"]),
                       "python":sys.version,"cpu":args.cpu,"allowed_cpus":sorted(os.sched_getaffinity(0)),
                       "filesystem":output(["findmnt","-T",args.workspace_parent,"-n","-o","FSTYPE,SOURCE,OPTIONS"])},
        "design":{
            "pairing":"One fresh source and LP stage per shape/encryption/target/repetition. Both modes activate identical cryptographic material; independent old pointer and public-export directory. Mode order alternates across batches; six measured pairs and one excluded warm-up per cell.",
            "timing":"Common inspect/stage measured once per pair. Mode activation includes verification, public export, route descriptor publication and process startup. Accounted workflow sums common preparation and that mode's activation; it is not an independently repeated full pipeline. Read timings include one local Python command, hashes and at most one cryptographic probe; no network/throughput claim.",
            "security":"Exhaustive explicit-route decisions only for base 8-user/9-object fixture in batch 1, across encryption/target/migration modes; expected old and target matrices independently authored. Every activation also checks LP allow and development decisions, legacy admission, retained-copy decryption and exact pointer rollback.",
            "storage":"Mode-specific logical footprint of shared source/stage, one LP public export and both recipient packages; excludes plan, locks, controls and allocation/RAM. Control bytes separately reported. Admitted public/key bytes are logical referenced cryptographic materials, not physical erasure or reduced retained storage.",
            "limits":"Synthetic cloned inventories, frozen local private filesystem; no live writes, network, secure erasure, remote delivery, distributed cutover, power-loss or production-throughput claims. Human approval/delivery simulated and excluded. Warm caches; load/governor observed, not controlled. No pooling with older timings. Strict closure applies only to cooperating readers, never retained offline copies."
        },"pairs":[]}
    save(run_path,run)
    try:
        with log_path.open("w") as log, tempfile.TemporaryDirectory(prefix="lp-modes-build-") as tmp:
            subprocess.run([sys.executable,"-B","-m","unittest","discover","-s","benches","-p","test_migration_modes.py"],
                           cwd=ROOT,check=True,stdout=log,stderr=subprocess.STDOUT)
            print("Building native and LP snapshots; running preflight tests",flush=True)
            stock,lp,preflight = build(Path(tmp),log)
            run["preflight"] = preflight
            run["binary_sha256"] = {"stock":digest(stock),"lp":digest(lp)}
            if sources != [entry(p) for p in paths]:
                raise RuntimeError("sources changed during build")
            affinity = os.sched_getaffinity(0)
            os.sched_setaffinity(0,{args.cpu})
            try:
                for batch in range(0 if args.warmup else 1,args.batches+1):
                    shapes = args.shapes if batch % 2 else list(reversed(args.shapes))
                    encryptions = ("classic","hybridized") if batch % 2 else ("hybridized","classic")
                    relations = ("preserve","reduce") if batch % 2 else ("reduce","preserve")
                    for shape,encryption,relation in itertools.product(shapes,encryptions,relations):
                        name = f"b{batch:02d}-{shape}-{encryption}-{relation}"
                        print(f"Paired {'warm-up' if batch == 0 else 'measurement'} {name}",flush=True)
                        with tempfile.TemporaryDirectory(prefix="lp-modes-trial-",dir=args.workspace_parent) as trial:
                            result = paired_trial(Path(trial)/"workspace",stock,lp,encryption,relation,shape,batch,args.cpu,log)
                        path = folder/f"{args.prefix}-{name}.json"
                        save(path,result)
                        run["pairs"].append({"file":entry(path)})
                        save(run_path,run)
            finally:
                os.sched_setaffinity(0,affinity)
        if sources != [entry(p) for p in paths]:
            raise RuntimeError("sources changed during measurements")
        run.update(status="complete",temporary_key_material_removed=True,finished_utc=datetime.now(timezone.utc).isoformat())
        save(run_path,run)
        from migration_modes_report import write_report
        write_report(run_path)
        print(f"Completed benchmark-results/{args.prefix}-summary.*",flush=True)
    except BaseException as error:
        run.update(status="failed",error=repr(error))
        save(run_path,run)
        raise


if __name__ == "__main__":
    main()
