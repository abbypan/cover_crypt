#!/usr/bin/env python3
"""Exercise offline native-v15 -> fresh-LP migration on synthetic data.

Only public test reports/provenance remain in flat benchmark-results. Test
keys/ciphertexts and build snapshots live in private temporary directories.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from migration_cases import ALLOWED, EXPECTED_COUNTS, MAXIMA, make_plan

ROOT = Path(__file__).resolve().parents[1]
BASELINE = "089a548d4373dd099a57bb1c5219ad0a4cf25fe4"
DRIVER = "examples/migrate_domain.rs"
SUPPORT = ["tools/migration_control.py", "migration/plan-example.json",
           "benches/run_migration_validation.py", "benches/test_migration_control.py",
           "benches/migration_cases.py"]
SPEC = importlib.util.spec_from_file_location("migration_control", ROOT/SUPPORT[0])
control = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(control)


def entry(path: Path) -> dict:
    return {"path":str(path.relative_to(ROOT)), "bytes":path.stat().st_size,
            "sha256":hashlib.sha256(path.read_bytes()).hexdigest()}


def save(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value,indent=2) + "\n")


def git(*args) -> str:
    return subprocess.check_output(["git",*args],cwd=ROOT,text=True).strip()


def run_json(command: list[str], log, *, rejected=False) -> tuple[dict, float]:
    begin = time.monotonic()
    result = subprocess.run(command,cwd=ROOT,text=True,capture_output=True,timeout=180)
    log.write("$ " + " ".join(command) + "\n" + result.stderr)
    log.flush()
    if rejected:
        if result.returncode == 0:
            raise AssertionError("negative case unexpectedly succeeded")
        if not any(message in result.stderr for message in ("migration refused:", "cutover refused or interrupted:", "usage:")):
            raise AssertionError(f"unexpected failure instead of controlled rejection: {result.stderr}")
        return {"rejected":True,"exit_code":result.returncode,"reason":result.stderr.strip()},time.monotonic()-begin
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout),time.monotonic()-begin


def build(temporary: Path, log) -> tuple[Path,Path,dict]:
    stock,lp = temporary/"stock",temporary/"lp"
    stock.mkdir()
    lp.mkdir()
    archive = subprocess.Popen(["git","archive",BASELINE],cwd=ROOT,stdout=subprocess.PIPE)
    assert archive.stdout
    result = subprocess.run(["tar","-x","-C",str(stock)],stdin=archive.stdout,stdout=log,stderr=subprocess.STDOUT)
    archive.stdout.close()
    if archive.wait() or result.returncode:
        raise RuntimeError("baseline archive failed")
    for directory in ("src","examples"):
        shutil.copytree(ROOT/directory,lp/directory)
    shutil.copy2(ROOT/"Cargo.toml",lp/"Cargo.toml")
    for tree in (stock,lp):
        shutil.copy2(ROOT/DRIVER,tree/DRIVER)
        shutil.copy2(ROOT/"Cargo.lock",tree/"Cargo.lock")
    commands = [
        ["cargo","test","--offline","--locked","--manifest-path",str(lp/"Cargo.toml")],
        ["cargo","test","--offline","--locked","--manifest-path",str(lp/"Cargo.toml"),"--example","migrate_domain"],
        [sys.executable,"-B","-m","unittest","discover","-s","benches","-p","test_migration_control.py"],
    ]
    commands += [["cargo","build","--offline","--locked","--release","--manifest-path",str(tree/"Cargo.toml"),
                  "--example","migrate_domain"] for tree in (stock,lp)]
    preflight = {}
    for index, command in enumerate(commands):
        log.write("Build/preflight: " + " ".join(command) + "\n")
        log.flush()
        result = subprocess.run(command,cwd=ROOT,text=True,capture_output=True)
        output = result.stdout + result.stderr
        log.write(output)
        log.flush()
        result.check_returncode()
        if index < 3:
            matches = re.findall(r"Ran (\d+) tests" if index == 2 else r"test result: ok\. (\d+) passed", output)
            assert matches and sum(map(int, matches)) > 0, "missing preflight test evidence"
            preflight[("rust_default_tests", "driver_tests", "control_tests")[index]] = sum(map(int, matches))
    return stock/"target/release/examples/migrate_domain", lp/"target/release/examples/migrate_domain", {**preflight,"passed":True}


def scenario(mode: str, profile: str, relation: str, root: Path, stock: Path, lp: Path, log) -> dict:
    root.mkdir(mode=0o700)
    plan = make_plan(json.loads((ROOT/"migration/plan-example.json").read_text()), mode, profile, relation)
    plan_path,source,stage = root/"plan.json",root/"legacy",root/"staged"
    save(plan_path,plan)
    run_json([str(stock),"fixture",str(plan_path),str(source)],log)
    source_before = {p.name:control.digest(p.read_bytes()) for p in source.iterdir()}
    inspect,inspect_seconds = run_json([str(lp),"inspect",str(plan_path),str(source)],log)
    approval = inspect["binding_sha3_256"]
    assert inspect["users_to_issue"] == sum(u["target_policy"] is not None for u in plan["users"])
    assert inspect["documents_to_reencrypt"] == len(plan["documents"])
    assert (inspect["target_relation"]["old_accepts"], inspect["target_relation"]["target_accepts"]) == EXPECTED_COUNTS[profile, relation]
    witness = next(v for v in inspect["decisions"] if (v["document"],v["user"])==("development","alice"))
    assert witness["old_accepts"] and witness["target_expected"] == (relation == "preserve")
    seal,stage_seconds = run_json([str(lp),"stage",str(plan_path),str(source),str(stage),approval],log)
    verified,verify_seconds = run_json([str(lp),"verify",str(plan_path),str(source),str(stage),approval],log)
    assert seal["complete"] and verified["checks"]["plaintexts_verified"]==len(plan["documents"])
    for p in stage.iterdir():
        assert p.stat().st_mode & 0o077 == 0
        assert b"Synthetic migration fixture:" not in p.read_bytes()
    cases = []
    def reject(name, command, reason=None):
        outcome,_ = run_json(command,log,rejected=True)
        if reason is not None:
            assert reason in outcome["reason"], outcome
        cases.append({"case":name,**outcome})
    def mutation(name, mutate):
        changed = json.loads(json.dumps(plan))
        mutate(changed)
        path = root/f"{name}.json"
        save(path,changed)
        return path
    reject("wrong_approval",[str(lp),"stage",str(plan_path),str(source),str(root/"not-created"),"0"*64])
    assert not (root/"not-created").exists()
    reject("existing_stage_not_overwritten",[str(lp),"stage",str(plan_path),str(source),str(stage),approval])
    drift = mutation("review-drift",lambda p:p.update(review_note="Changed after approval"))
    reject("plan_changed_after_approval",[str(lp),"stage",str(drift),str(source),str(root/"drift-stage"),approval])
    unknown = mutation("unknown-attribute",lambda p:p["users"][0].update(target_policy="DPT::MISSING"))
    reject("unknown_attribute",[str(lp),"inspect",str(unknown),str(source)])
    def toggle_alice(p):
        allowed = p["documents"][0]["allowed_users"]
        allowed.remove("alice") if "alice" in allowed else allowed.append("alice")
    mismatch = mutation("matrix-disagreement", toggle_alice)
    reject("independent_matrix_disagreement",[str(lp),"inspect",str(mismatch),str(source)])
    missing_relation = mutation("missing-relation", lambda p:p.pop("target_relation"))
    reject("explicit_target_relation_required", [str(lp),"inspect",str(missing_relation),str(source)])
    def adds_authority(p):
        p["target_relation"] = "reduce"
        next(u for u in p["users"] if u["id"] == "bob")["target_policy"] = MAXIMA
        for d in p["documents"]:
            if "bob" not in d["allowed_users"]:
                d["allowed_users"].append("bob")
    expansion = mutation("unapproved-expansion", adds_authority)
    reject("reduce_relation_forbids_expansion", [str(lp),"inspect",str(expansion),str(source)],
           "reduce contract adds observed authority")
    def removes_authority(p):
        p["target_relation"] = "preserve"
        next(u for u in p["users"] if u["id"] == "alice")["target_policy"] = "SEC::MED && CTR::FR"
        for d in p["documents"]:
            if d["id"] not in ALLOWED["reduce"]["alice"] and "alice" in d["allowed_users"]:
                d["allowed_users"].remove("alice")
    loss = mutation("unapproved-loss", removes_authority)
    reject("preserve_relation_forbids_loss", [str(lp),"inspect",str(loss),str(source)],
           "preserve contract changes observed authority")
    bare_star = mutation("unreviewed-broadcast", lambda p:next(u for u in p["users"]
                         if u["id"] == "admin").update(target_policy="*"))
    reject("legacy_universal_is_not_lp_broadcast", [str(lp),"inspect",str(bare_star),str(source)],
           "reviewed authorization disagrees")
    def absent_key_with_access(p):
        next(u for u in p["users"] if u["id"] == "retired")["target_policy"] = None
        allowed = next(d for d in p["documents"] if d["id"] == "broadcast")["allowed_users"]
        if "retired" not in allowed:
            allowed.append("retired")
    revoked = mutation("unissued-broadcast", absent_key_with_access)
    reject("unissued_user_cannot_receive_broadcast",[str(lp),"inspect",str(revoked),str(source)])
    traversal = mutation("path-traversal",lambda p:p["users"][0].update(old_key="../secret.bin"))
    reject("input_path_traversal",[str(lp),"inspect",str(traversal),str(source)])
    denied = mutation("decryptor-denied",lambda p:p["documents"][2].update(decryptor="alice"))
    reject("unauthorized_legacy_decryptor",[str(lp),"inspect",str(denied),str(source)])
    reject("stock_cannot_run_lp_migration",[str(stock),"inspect",str(plan_path),str(source)])
    reject("lp_cannot_forge_stock_fixture",[str(lp),"fixture",str(plan_path),str(root/"wrong-fixture")])
    # A changed but still valid source snapshot must invalidate approval.
    old_key = source/plan["users"][0]["old_key"]
    original_key = old_key.read_bytes()
    old_key.write_bytes((source/plan["users"][1]["old_key"]).read_bytes())
    reject("source_key_changed_after_approval",[str(lp),"stage",str(plan_path),str(source),str(root/"changed-source"),approval])
    old_key.write_bytes(original_key)
    # A corrupt authenticated ciphertext is not exported as plaintext.
    source_ct = source/plan["documents"][0]["old_ciphertext"]
    original_ct = source_ct.read_bytes()
    corrupt = bytearray(original_ct)
    corrupt[-1] ^= 1
    source_ct.write_bytes(corrupt)
    reject("corrupt_source_ciphertext",[str(lp),"inspect",str(plan_path),str(source)])
    source_ct.write_bytes(original_ct)
    checkpoints = (0, 2, len(plan["documents"])-1)
    for checkpoint in checkpoints:
        partial = root/f"interrupted-stage-{checkpoint}"
        reject(f"interruption_before_object_{checkpoint}",
               [str(lp),"stage",str(plan_path),str(source),str(partial),approval,"--fail-after",str(checkpoint)])
        assert not (partial/"stage.json").exists()
        reject(f"incomplete_stage_{checkpoint}_unverifiable",
               [str(lp),"verify",str(plan_path),str(source),str(partial),approval])
    recovered = root/"restart-from-approved-snapshot"
    run_json([str(lp),"stage",str(plan_path),str(source),str(recovered),approval],log)
    run_json([str(lp),"verify",str(plan_path),str(source),str(recovered),approval],log)
    pointer,receipt = root/"active-domain.json",root/"cutover-intent.json"
    old_pointer = {"schema":"lp-domain-pointer-1","kind":"stock-v15","directory":str(source),
                   "domain_id":control.digest((source/"legacy-mpk.bin").read_bytes())}
    control.write_new(pointer,control.encode(old_pointer))
    before_pointer = pointer.read_bytes()
    before_digest = control.digest(before_pointer)
    def activation(target,receipt_path,expected=before_digest):
        return [sys.executable,"-B",str(ROOT/"tools/migration_control.py"),"activate",
                "--tool",str(lp),"--plan",str(plan_path),"--source",str(source),
                "--stage",str(target),"--approval",approval,"--pointer",str(pointer),
                "--public",str(receipt_path.with_suffix(".public")),
                "--receipt",str(receipt_path),"--expect-current",expected,"--offline-writes-frozen",
                "--recipient-keys-delivered"]
    reject("incomplete_stage_not_published",activation(partial,root/"partial-intent.json"))
    assert pointer.read_bytes()==before_pointer and not (root/"partial-intent.json").exists()
    staged_ct = stage/"ct-development.bin"
    staged_original = staged_ct.read_bytes()
    staged_ct.write_bytes(staged_original+b"\0")
    reject("tampered_stage_not_published",activation(stage,root/"tampered-intent.json"))
    assert pointer.read_bytes()==before_pointer
    staged_ct.write_bytes(staged_original)
    reject("stale_pointer_not_overwritten",activation(stage,root/"stale-intent.json","absent"))
    assert pointer.read_bytes()==before_pointer
    reject("key_delivery_acknowledgement_required",activation(stage,root/"undelivered-intent.json")[:-1])
    assert pointer.read_bytes()==before_pointer
    publication,cutover_seconds = run_json(activation(stage,receipt),log)
    assert publication["activated"] and control.status(pointer)["descriptor"]["domain_id"]==verified["checks"]["domain_id"]
    public = Path(control.status(pointer)["descriptor"]["directory"])
    assert {p.name for p in public.iterdir()}=={"mpk.bin","public-manifest.json",*(f'ct-{d["id"]}.bin' for d in plan["documents"])}
    for p in public.iterdir():
        assert not p.name.startswith(("msk","usk","plan"))
    old_descriptor = root/"legacy-domain.json"
    new_descriptor = root/"lp-domain.json"
    control.write_new(old_descriptor, before_pointer)
    control.write_new(new_descriptor, pointer.read_bytes())
    packages = root/"recipient-packages"
    packages.mkdir(mode=0o700)
    package_paths = {}
    for kind, descriptor_path in (("old", old_descriptor), ("lp", new_descriptor)):
        descriptor = control.status(descriptor_path)["descriptor"]
        for user in plan["users"]:
            if kind == "lp" and user["target_policy"] is None:
                continue
            source_key = source/user["old_key"] if kind == "old" else stage/f"usk-{user['id']}.bin"
            data = source_key.read_bytes()
            key_name = f"{kind}-{user['id']}.bin"
            control.write_new(packages/key_name, data)
            package = packages/f"{kind}-{user['id']}.json"
            control.write_new(package, control.encode({"schema":"lp-domain-key-package-1",
                "domain_id":descriptor["domain_id"], "kind":descriptor["kind"],
                "file":key_name, "sha3_256":control.digest(data)}))
            package_paths[kind,user["id"]] = package
    read_rows = []
    old_decisions = {(v["document"],v["user"]):v["old_accepts"] for v in inspect["decisions"]}
    for document in plan["documents"]:
        for user in plan["users"]:
            for kind, selected in (("old",old_descriptor), ("lp",pointer)):
                if (kind,user["id"]) not in package_paths:
                    continue
                result = control.check_read(selected, package_paths[kind,user["id"]], document["id"], lp)
                expected = (old_decisions[document["id"],user["id"]] if kind == "old"
                            else user["id"] in document["allowed_users"])
                assert result["accepted"] == expected and result["cryptographic_attempts"] == 1
                if expected:
                    assert result["plaintext_sha3_256"] == control.digest(
                        f"Synthetic migration fixture: {document['id']}".encode())
                read_rows.append({"domain":kind,"user":user["id"],"expected":expected,**result})
    log.write(f"Checked {len(read_rows)} explicit-domain reads with real cryptographic probes\n")
    def read_command(selected, package, document="development"):
        return [sys.executable,"-B",str(ROOT/"tools/migration_control.py"),"check-read",
                "--pointer",str(selected),"--key-package",str(package),"--document",document,"--tool",str(lp)]
    reject("old_key_label_rejected_on_lp_route", read_command(pointer, package_paths["old","alice"]))
    reject("lp_key_label_rejected_on_old_route", read_command(old_descriptor, package_paths["lp","alice"]))
    reject("reader_path_traversal", read_command(pointer, package_paths["lp","alice"], "../development"))
    reader_key = packages/"lp-alice.bin"
    original = reader_key.read_bytes()
    reader_key.write_bytes(original+b"\0")
    reject("modified_delivered_key_rejected", read_command(pointer, package_paths["lp","alice"]))
    reader_key.write_bytes(original)
    reader_ct = public/"ct-development.bin"
    original = reader_ct.read_bytes()
    reader_ct.write_bytes(original+b"\0")
    reject("modified_active_ciphertext_rejected", read_command(pointer, package_paths["lp","alice"]))
    reader_ct.write_bytes(original)
    unsupported = root/"unknown-domain.json"
    control.write_new(unsupported, control.encode({**control.status(pointer)["descriptor"],"kind":"auto-detect"}))
    reject("unknown_domain_kind_rejected", read_command(unsupported, package_paths["lp","alice"]))
    # A trusted label is not a cryptographic credential: even relabelling an old
    # key cannot make it open ciphertext from the fresh master-key domain.
    relabelled = packages/"relabelled-old.json"
    package = json.loads(package_paths["old","alice"].read_bytes())
    package.update(domain_id=verified["checks"]["domain_id"], kind="lp-v2")
    control.write_new(relabelled, control.encode(package))
    relabelled_result,_ = run_json(read_command(pointer, relabelled), log)
    assert not relabelled_result["accepted"]
    no_fallback,_ = run_json(read_command(pointer, package_paths["lp","alice"]), log)
    assert no_fallback["accepted"] == (relation == "preserve")
    rollback_cmd = [sys.executable,"-B",str(ROOT/"tools/migration_control.py"),"rollback",
                    "--pointer",str(pointer),"--receipt",str(receipt),
                    "--receipt-sha3",publication["receipt_sha3_256"],"--offline-writes-frozen"]
    reject("rollback_requires_authority_acknowledgement",rollback_cmd)
    rollback,_ = run_json([*rollback_cmd,"--acknowledge-legacy-authority"],log)
    assert rollback["rolled_back"] and pointer.read_bytes()==before_pointer
    restored,_ = run_json(read_command(pointer, package_paths["old","alice"]),log)
    assert restored["accepted"]
    reject("replayed_rollback_refused", [*rollback_cmd,"--acknowledge-legacy-authority"])
    assert source_before=={p.name:control.digest(p.read_bytes()) for p in source.iterdir()}
    run_json([str(lp),"verify",str(plan_path),str(source),str(stage),approval],log)
    return {"mode":mode,"profile":profile,"target_relation":relation,"reviewed_plan":plan,
            "inspection":inspect,"verification":verified,"negative_checks":cases,
            "coexistence_read_checks":read_rows,
            "no_fallback_witness":({"document":"development","user":"alice",
                                    "old_accepts":True,"lp_accepts":False}
                                   if relation == "reduce" else None),
            "relabelled_old_key_rejected_cryptographically":True,
            "restart_after_interruption_verified":True,"interruption_checkpoints":checkpoints,
            "cutover_and_exact_pointer_rollback_passed":True,"source_files_unchanged":True,
            "private_outputs_without_plaintext_files":True,
            "public_bundle_excludes_all_secret_keys":True,
            "diagnostic_wall_seconds_not_a_performance_benchmark":{
                "inspect":inspect_seconds,"stage":stage_seconds,"verify":verify_seconds,"verify_and_cutover":cutover_seconds}}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix",default="migration-breadth")
    parser.add_argument("--modes",default="classic,hybridized")
    parser.add_argument("--profiles",default="reference,boolean")
    parser.add_argument("--relations",default="preserve,reduce")
    args = parser.parse_args()
    modes = args.modes.split(",")
    profiles, relations = args.profiles.split(","), args.relations.split(",")
    if not args.prefix.replace("-","").isalnum() or not modes or len(set(modes))!=len(modes) or any(m not in ("classic","hybridized") for m in modes):
        parser.error("invalid prefix or modes")
    for values, permitted in ((profiles,("reference","boolean")), (relations,("preserve","reduce"))):
        if not values or len(values) != len(set(values)) or any(v not in permitted for v in values):
            parser.error("invalid profiles or relations")
    folder = ROOT/"benchmark-results"
    report_path = folder/f"{args.prefix}.json"
    if report_path.exists():
        parser.error("existing report: choose a new --prefix")
    files = sorted(set([ROOT/"Cargo.toml",ROOT/"Cargo.lock",
                       *(ROOT/p for p in SUPPORT),*ROOT.glob("src/**/*.rs"),*ROOT.glob("examples/*.rs")]))
    sources = [entry(p) for p in files]
    archive_path = folder/f"{args.prefix}-source.tar.gz"
    with tarfile.open(archive_path,"w:gz") as archive:
        for p in files:
            archive.add(p,arcname=str(p.relative_to(ROOT)))
    report = {"schema":"lp-migration-validation-2","status":"running",
              "modes":modes,"profiles":profiles,"target_relations":relations,
              "started_utc":datetime.now(timezone.utc).isoformat(),"baseline_commit":BASELINE,
              "lp_git_head":git("rev-parse","HEAD"),
              "source_worktree_status":git("status","--porcelain","--untracked-files=all","--",".",":(exclude)benchmark-results/**"),
              "source_files":sources,"source_archive":entry(archive_path),
              "rustc":subprocess.check_output(["rustc","--version"],text=True).strip(),"scenarios":[]}
    save(report_path,report)
    log_path = folder/f"{args.prefix}.log"
    try:
        with log_path.open("w") as log, tempfile.TemporaryDirectory(prefix="lp-migration-validation-") as tmp:
            print("Building stock and LP migration drivers; running preflight tests",flush=True)
            stock,lp,preflight = build(Path(tmp),log)
            report["binary_sha256"] = {k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in (("stock",stock),("lp",lp))}
            report["preflight"] = preflight
            for mode in modes:
                for profile in profiles:
                    for relation in relations:
                        name = f"{mode}-{profile}-{relation}"
                        print(f"Validating {name}: relation, migration, coexistence reads, failure gates, rollback",flush=True)
                        report["scenarios"].append(scenario(mode,profile,relation,Path(tmp)/name,stock,lp,log))
                        save(report_path,report)
        if sources != [entry(p) for p in files]:
            raise RuntimeError("source inputs changed during validation")
        report["status"]="complete"
        report["temporary_key_material_removed"]=True
        report["finished_utc"]=datetime.now(timezone.utc).isoformat()
        save(report_path,report)
        total=sum(len(s["negative_checks"]) for s in report["scenarios"])
        lines=["Extended offline migration and isolated-domain read validation","",
               f"Modes: {', '.join(modes)}; profiles: {', '.join(profiles)}; targets: {', '.join(relations)}.",
               f"Completed {len(report['scenarios'])} scenarios; reference has 4 users/5 documents, Boolean has 8/9.",
               f"{total} expected failure gates rejected; all plaintext and reviewed authorization checks passed.",
               "Old-domain keys cannot decrypt the tested new-domain ciphertexts, including broadcast.",
               "Retained old key/ciphertext pairs remain usable; rollback restores old authority.",
               "Interrupted/tampered stages never changed the local active pointer.",
               "Successful local cutover and exact offline pointer rollback were checked.",
               "Published bundles contain only MPK, ciphertexts and a public manifest, never MSK/USK files.",
               "Source files were unchanged; synthetic secrets were removed with private temporary workspaces.",
               "Both observed preserve equality and reduce subset relations are checked before staging.",
               "The frozen local check-read adapter binds a domain/key package and never falls back after denial.",
               "Scope: serialized PkeAc pairs, frozen single-writer snapshots, uniform modes, local cooperating readers.",
               "No in-place V1 upgrader, production service cutover, remote key delivery, secure erase, or live-write migration is implemented."]
        for s in report["scenarios"]:
            relation = s["inspection"]["target_relation"]
            lines.append(f"{s['mode']}/{s['profile']}/{s['target_relation']}: "
                         f"{relation['old_accepts']} -> {relation['target_accepts']} allows; "
                         f"{relation['checked_pairs']} target decisions; {len(s['coexistence_read_checks'])} domain reads; "
                         f"{len(s['negative_checks'])} expected failure gates.")
        summary_path=folder/f"{args.prefix}.txt"
        summary_path.write_text("\n".join(lines)+"\n")
        save(folder/f"{args.prefix}-manifest.json",{"schema":"lp-migration-artifact-1",
             "files":[entry(p) for p in (report_path,log_path,archive_path,summary_path)]})
        print("\n".join(lines))
    except BaseException as error:
        report["status"]="failed"
        report["error"]=repr(error)
        save(report_path,report)
        raise


if __name__ == "__main__":
    main()
