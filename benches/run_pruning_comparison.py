#!/usr/bin/env python3
"""Equal-authority pruning and original/reference/Lean migration comparison.

Reports/provenance remain flat under benchmark-results; builds and secret
fixtures are private temporary directories removed after the campaign.
"""
from datetime import datetime, timezone
from itertools import permutations
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time

from review_cases import migration_plan
from run_migration_validation import ROOT, build, control, entry, git, save
from run_rewrite_validation import (activation, bounded_experiment, paired_faults,
                                    run, source_paths as rewrite_sources)

SHAPES = {
    "single": (1, 1, 6561, 6561, 6561),
    "overlap": (81, 1, 194481, 6561, 6561),
    "duplicates": (16, 1, 104976, 6561, 6561),
    "antichain": (256, 256, 4096, 4096, 625),
}


def stats(values):
    return {"mean":statistics.mean(values), "sample_sd":statistics.stdev(values),
            "min":min(values), "max":max(values), "n":len(values)}


def pruning_cost(old, new, log):
    equality = {}
    for shape, expected in SHAPES.items():
        a, b = [run([binary,shape,"rights"],log) for binary in (old,new)]
        assert a == b, f"complete encoded right-set difference: {shape}"
        assert len(a["key"]) == expected[-1]
        equality[shape] = {"equal_key_and_ciphertext_sets":True, "rights":a,
            "clauses_before_after":expected[:2],"candidate_points_before_after":expected[2:4]}
    rows = []
    shapes = list(SHAPES)
    for batch in range(6):
        for shape in shapes[batch % 4:] + shapes[:batch % 4]:
            variants = [("unpruned",old),("pruned",new)]
            if batch % 2:
                variants.reverse()
            for variant,binary in variants:
                print(f"Compiler timing batch {batch+1}/6: {shape}/{variant}",flush=True)
                report = run([binary,shape,"measure",20],log)
                assert report["rights"] == SHAPES[shape][-1]
                rows.append({"batch":batch,"variant":variant,**report})
    summary = {}
    for shape in shapes:
        summary[shape] = {variant:{
            "compile_us":stats([statistics.mean(r["samples_us"]) for r in rows
                               if r["shape"]==shape and r["variant"]==variant]),
            "peak_rss_kib":stats([r["peak_rss_kib"] for r in rows
                               if r["shape"]==shape and r["variant"]==variant])}
            for variant in ("unpruned","pruned")}
    return {"equality":equality,"runs":rows,"summary":summary,
            "scope":"Six fresh-process batch means, 3 warmups and 20 API calls per process. Parsing, result destruction, setup and cryptography excluded. RSS is process high-water, not allocator-only memory."}


def check_process(binary, evidence):
    begin = time.perf_counter()
    result = subprocess.run([str(binary)],input=control.encode(evidence),capture_output=True,
                            timeout=120,check=True)
    elapsed = time.perf_counter()-begin
    attestation = json.loads(result.stdout)
    assert attestation["accepted"] and attestation["checked_pairs"] == len(evidence["users"])*len(evidence["objects"])
    return elapsed


def checker_cost(temporary, stock, normal, lean, reference, log):
    base = json.loads((ROOT/"migration/plan-example.json").read_text())
    orders = list(permutations(("original","reference","lean")))
    rows = []
    for mode in ("classic","hybridized"):
        for relation in ("preserve","reduce"):
            for shape in ("u8-o9-k1","u32-o36-k1"):
                for batch in range(-1,6):
                    print(f"Checker cost: {mode}/{relation}/{shape}, batch {batch+1}/6",flush=True)
                    root = temporary/f"cost-{mode}-{relation}-{shape}-{batch}"
                    root.mkdir(mode=0o700)
                    plan,source,stage = root/"plan.json",root/"source",root/"stage"
                    content,payload = migration_plan(base,mode,relation,shape)
                    save(plan,content)
                    run([stock,"fixture",plan,source,"--payload-bytes",payload],log)
                    approval = run([normal,"inspect",plan,source],log)["binding_sha3_256"]
                    run([normal,"stage",plan,source,stage,approval],log)
                    model = run([normal,"verify-model",plan,source,stage,approval],log)["lean_input"]
                    record = {"mode":mode,"relation":relation,"shape":shape,"batch":batch,
                              "users":len(content["users"]),"objects":len(content["documents"]),
                              "checker_process_seconds":{},"activations":{}}
                    for kind in orders[batch % 6]:
                        if kind != "original":
                            binary = lean if kind == "lean" else reference
                            record["checker_process_seconds"][kind] = [check_process(binary,model) for _ in range(5)]
                        else:
                            binary = lean  # Not used on the original path.
                        record["activations"][kind] = activation(root/kind,normal,binary,
                            plan,source,stage,approval,"strict",kind!="original",None,log,True,
                            "reference" if kind=="reference" else "lean")
                    rows.append(record)
    summary = []
    for mode in ("classic","hybridized"):
        for relation in ("preserve","reduce"):
            for shape in ("u8-o9-k1","u32-o36-k1"):
                selected = [r for r in rows if r["batch"]>=0 and
                            (r["mode"],r["relation"],r["shape"])==(mode,relation,shape)]
                result = {"mode":mode,"relation":relation,"shape":shape,"paths":{}}
                for kind in ("original","reference","lean"):
                    path = {"activation_seconds":stats([r["activations"][kind]["wall_seconds"] for r in selected])}
                    if kind != "original":
                        path["checker_process_ms"] = stats([1000*statistics.mean(r["checker_process_seconds"][kind]) for r in selected])
                        path["paired_added_activation_ms"] = stats([1000*(r["activations"][kind]["wall_seconds"]-
                            r["activations"]["original"]["wall_seconds"]) for r in selected])
                    result["paths"][kind] = path
                summary.append(result)
    return {"runs":rows,"summary":summary,
            "scope":"One warmup and six independent stages per cell, all six path permutations. Strict activation wall time includes re-verification, processes, export, publication and fsync; fixtures/staging/key delivery excluded. Checker-only times include process startup, JSON and verification. Synthetic 1 KiB objects; larger inventories clone semantics."}


def source_paths():
    extra = [ROOT/p for p in ("examples/key_pruning_cost.rs","benches/unpruned_key_compiler.patch",
        "benches/reference_authorization.py","benches/test_reference_authorization.py",
        "benches/run_pruning_comparison.py","benches/review_cases.py")]
    return sorted(set(rewrite_sources()+extra))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix",default="proof-guided-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase component")
    paths = {ext:ROOT/"benchmark-results"/f"{args.prefix}{ext}" for ext in
             (".json",".log","-summary.txt","-manifest.json","-source.tar.gz")}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("refusing to overwrite a campaign")
    provenance = [entry(p) for p in source_paths()]
    base = git("rev-parse","HEAD")
    cpu = min(os.sched_getaffinity(0))
    with paths[".log"].open("w") as log:
        for command in (["rustc","--version"],["cargo","--version"],["lean","--version"],
                        [sys.executable,"-B","-m","unittest","discover","-s","benches","-p","test_*.py"]):
            subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,check=True)
        subprocess.run(["lake","build"],cwd=ROOT/"formal/lean",stdout=log,stderr=subprocess.STDOUT,check=True)
        lean = ROOT/"formal/lean/.lake/build/bin/lp_policy_check"
        reference = ROOT/"benches/reference_authorization.py"
        with tempfile.TemporaryDirectory(prefix="lp-proof-guided-") as directory:
            temporary = Path(directory)
            print("Building isolated drivers and running preflight tests.",flush=True)
            stock,lp,preflight = build(temporary,log)
            normal = temporary/"normal-migration"
            shutil.copy2(lp,normal)
            manifest = temporary/"lp/Cargo.toml"
            def compile_example(name):
                subprocess.run(["cargo","build","--offline","--locked","--release",
                    "--manifest-path",str(manifest),"--example",name],stdout=log,stderr=subprocess.STDOUT,check=True)
                return temporary/"lp/target/release/examples"/name
            def patch(name, reverse=False):
                subprocess.run(["patch","--batch","-p1"]+(["-R"] if reverse else ["--forward"])+
                    ["-i",str(ROOT/"benches"/name)],cwd=temporary/"lp",stdout=log,stderr=subprocess.STDOUT,check=True)
            optimized = temporary/"optimized-compiler"
            shutil.copy2(compile_example("key_pruning_cost"),optimized)
            probe = compile_example("rewrite_probe")
            print("Validating the optimized compiler on the bounded corpus.",flush=True)
            bounded = bounded_experiment(probe,ROOT/"formal/lean/.lake/build/bin/lp_policy_probe")
            patch("unpruned_key_compiler.patch")
            unpruned = temporary/"unpruned-compiler"
            shutil.copy2(compile_example("key_pruning_cost"),unpruned)
            patch("unpruned_key_compiler.patch",True)
            patch("shared_compiler_fault.patch")
            compile_example("migrate_domain")
            binary_hashes = {role:hashlib.sha256(p.read_bytes()).hexdigest() for role,p in
                (("native-driver",stock),("optimized-driver",normal),("mutant-driver",lp),
                 ("optimized-compiler",optimized),("unpruned-compiler",unpruned),("lean-checker",lean))}
            os.sched_setaffinity(0,{cpu})
            pruning = pruning_cost(unpruned,optimized,log)
            faults = paired_faults(temporary,stock,normal,lp,lean,log,reference=reference)
            costs = checker_cost(temporary,stock,normal,lean,reference,log)
    assert provenance == [entry(p) for p in source_paths()], "sources changed during experiment"
    fault_summary = {category:{kind:{
        "attempts":sum(t["category"]==category and t["checker"]==kind for f in faults for t in f["trials"]),
        "activations":sum(t["category"]==category and t["checker"]==kind and t["activated"] for f in faults for t in f["trials"])}
        for kind in ("original","reference","lean")}
        for category in ("positive-control","accurate-matrix","correlated-matrix")}
    report = {"schema":"lp-proof-guided-comparison-1","completed_utc":datetime.now(timezone.utc).isoformat(),
        "base_revision":base,"dirty_source_snapshot":bool(git("status","--porcelain")),
        "host":{"kernel":platform.release(),"python":sys.version,"cpu_affinity":[cpu]},
        "preflight":preflight,"pruning":pruning,"bounded":bounded,"faults":faults,
        "fault_summary":fault_summary,"checker_cost":costs}
    save(paths[".json"],report)
    summary = {"pruning":pruning["summary"],"fault_summary":fault_summary,"checker_cost":costs["summary"],
               "bounded":{k:bounded[k] for k in ("expressions","valid","invalid","valid_decisions")}}
    save(paths["-summary.txt"],summary)
    with tarfile.open(paths["-source.tar.gz"],"w:gz") as archive:
        for p in source_paths():
            archive.add(p,arcname=str(p.relative_to(ROOT)))
    save(paths["-manifest.json"],{"schema":"lp-proof-guided-manifest-1","base_revision":base,
        "sources":provenance,"binaries":binary_hashes,
        "outputs":[entry(p) for ext,p in paths.items() if ext!="-manifest.json"]})
    print(json.dumps(summary,indent=2),flush=True)


if __name__ == "__main__":
    main()
