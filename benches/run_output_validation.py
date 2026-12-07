#!/usr/bin/env python3
"""Whole-output translation validation, hidden-output faults and opt-in cost.

All retained public evidence is flat in benchmark-results. Mutant builds and
secret material exist only in private temporary directories; no production
compiler fault switch is installed.
"""
from copy import deepcopy
from datetime import datetime, timezone
from itertools import product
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

from run_migration_validation import ROOT, entry, git, save
from run_rewrite_validation import enumerate_policies, render, resolved
from reference_authorization import branches, generators, below

CHECKER = ROOT/"formal/lean/.lake/build/bin/lp_output_check"
DRIVER = ROOT/"target/release/examples/checked_compilation"
DIMENSIONS = [{"name":"SEC","hierarchy":True,"values":["LOW","MED"]},
              {"name":"DPT","hierarchy":False,"values":["DEV","MKG"]}]


def invoke(command, data, env=None):
    result = subprocess.run([str(v) for v in command],input=json.dumps(data),text=True,
                            capture_output=True,timeout=120,env=env)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


def check_many(packets):
    results = []
    for i in range(0,len(packets),128):
        results.extend(invoke([CHECKER],packets[i:i+128]))
    return results


def leb128(value):
    output = []
    while value >= 128:
        output.append(value % 128 + 128)
        value //= 128
    return output+[value]


def encode_point(point,dimensions):
    ids = sorted(d["attribute_ids"][v-1] for d,v in zip(dimensions,point) if v)
    return tuple(b for i in ids for b in leb128(i))


def expected(packet):
    ds = [(d["hierarchy"],d["attributes"]) for d in packet["dimensions"]]
    gs = set(generators(branches(packet["policy"],ds),ds))
    points = list(product(*(range(n+2) for _,n in ds)))
    le = lambda r,s: all(below(a,b,d) for a,b,d in zip(r,s,ds))
    chosen = [r for r in points if any(le(r,g) for g in gs)] if packet["role"]=="key" else [
        g for g in gs if not any(g!=h and le(h,g) for h in gs)]
    return {encode_point(r,packet["dimensions"]) for r in chosen}, points


def resolve_names(tree, dimension_names):
    tree = deepcopy(tree)
    if tree["op"] == "atom":
        tree["dimension"] = dimension_names.index(("SEC","DPT")[tree["dimension"]])
    elif tree["op"] in ("and","or"):
        tree["left"] = resolve_names(tree["left"],dimension_names)
        tree["right"] = resolve_names(tree["right"],dimension_names)
    return tree


def bounded():
    expressions = enumerate_policies()
    rows = invoke([DRIVER,"probe"],{"dimensions":DIMENSIONS,"policies":list(map(render,expressions))})
    packets, invalid = [], []
    template = rows[0]["key"]
    names = [d["name"] for d in template["dimensions"]]
    assert names == ["DPT","SEC"]
    assert [d["attribute_ids"] for d in template["dimensions"]] == [[4,5,3],[1,2,0]]
    for index,(row,e) in enumerate(zip(rows,expressions)):
        policy = resolve_names(resolved(e),names)
        for role in ("key","ciphertext"):
            packet = row[role]
            if packet is None:
                forged = deepcopy(template)
                forged.update(policy=policy,role=role,encoded_rights=[])
                try: expected(forged)
                except ValueError: pass
                else: raise AssertionError("Rust rejected a valid source")
                invalid.append({"index":index,"packet":forged})
            else:
                assert packet["policy"] == policy
                truth,_ = expected(packet)
                assert set(map(tuple,packet["encoded_rights"])) == truth
                packets.append({"index":index,"packet":packet})
    correct = check_many([p["packet"] for p in packets])
    assert all(r["accepted"] for r in correct)
    rejected = check_many([p["packet"] for p in invalid])
    assert all(not r["accepted"] for r in rejected)
    flips, batch, metadata = [], [], []
    def flush():
        results = check_many(batch)
        assert all(not r["accepted"] for r in results), "incorrect output accepted"
        flips.extend([*m,r["accepted"]] for m,r in zip(metadata,results))
        batch.clear(); metadata.clear()
    for item in packets:
        packet = item["packet"]
        _,points = expected(packet)
        for point in points:
            mutation = deepcopy(packet)
            right = list(encode_point(point,packet["dimensions"]))
            add = right not in mutation["encoded_rights"]
            if add: mutation["encoded_rights"].append(right)
            else: mutation["encoded_rights"].remove(right)
            batch.append(mutation)
            metadata.append([item["index"],packet["role"],list(point),"extra" if add else "missing"])
            if len(batch) == 128: flush()
    if batch: flush()
    return {"expressions":len(rows),"valid_policies":len(packets)//2,
            "invalid_policies":len(invalid)//2,"correct_outputs":len(packets),
            "single_right_mutations":len(flips),"mutation_accepts":sum(r[-1] for r in flips),
            "sources_and_outputs":rows,"mutations":flips,"invalid_results":rejected,
            "scope":"All single-right insertions/deletions in the 16-point registered universe, for both compiler roles. Original 2,849 ordered expressions have at most two binary operators. Exact minimal ciphertext representation is checked, not only decision equivalence."}


def actual_calls(driver, checker):
    sources = ["*","DPT::DEV","SEC::MED","DPT::$","DPT::DEV || *",
               "DPT::DEV || (DPT::DEV && SEC::MED)","DPT::DEV || SEC::LOW"]
    pairs = [{"key":e,"ciphertext":p} for e,p in product(sources,repeat=2)]
    rows = []
    for mode in ("classic","hybridized"):
        observations = invoke([driver,"run",checker],{"dimensions":DIMENSIONS,"mode":mode,"pairs":pairs})
        packets = invoke([driver,"probe"],{"dimensions":DIMENSIONS,"mode":mode,"policies":sources})
        outputs = {r["source"]:r for r in packets}
        for row in observations:
            y,_ = expected(outputs[row["pair"]["key"]]["key"])
            x,_ = expected(outputs[row["pair"]["ciphertext"]]["ciphertext"])
            assert row.get("issued") and row.get("encapsulated")
            assert row["decrypts"] == bool(y & x)
        rows.append({"mode":mode,"observations":observations})
    return rows


def hidden_faults(temporary,log):
    copied = temporary/"compiler"
    copied.mkdir()
    shutil.copytree(ROOT/"src",copied/"src")
    shutil.copytree(ROOT/"examples",copied/"examples")
    for f in ("Cargo.toml","Cargo.lock"):
        shutil.copy2(ROOT/f,copied/f)
    subprocess.run(["patch","--batch","-p1","--forward","-i",str(ROOT/"benches/output_fault.patch")],
                   cwd=copied,check=True,stdout=log,stderr=subprocess.STDOUT)
    subprocess.run(["cargo","build","--locked","--offline","--release","--example","checked_compilation"],
                   cwd=copied,check=True,stdout=log,stderr=subprocess.STDOUT)
    binary = copied/"target/release/examples/checked_compilation"
    records = []
    for mode in ("classic","hybridized"):
        for fault in ("extra-key","missing-key","extra-ciphertext","missing-ciphertext"):
            content = {"dimensions":DIMENSIONS,"mode":mode,"pairs":[{
                "key":"DPT::DEV","ciphertext":"DPT::DEV || SEC::LOW"}]}
            env = {**os.environ,"LP_OUTPUT_FAULT":fault}
            unchecked = invoke([binary,"run-unchecked",CHECKER],content,env)[0]
            checked = invoke([binary,"run",CHECKER],content,env)[0]
            assert unchecked["decrypts"] is True
            assert not checked.get("encapsulated",False)
            if fault.endswith("key"):
                assert not checked["issued"] and checked["msk_unchanged"]
            else: assert checked["issued"] and not checked["encapsulated"]
            witness_pair, baseline, changed = {
                "extra-key":({"key":"DPT::DEV","ciphertext":"SEC::MED"},False,True),
                "missing-key":({"key":"DPT::DEV","ciphertext":"*"},True,False),
                "extra-ciphertext":({"key":"DPT::MKG","ciphertext":"DPT::DEV || SEC::LOW"},False,True),
                "missing-ciphertext":({"key":"SEC::LOW","ciphertext":"DPT::DEV || SEC::LOW"},True,False),
            }[fault]
            witness_input = {**content,"pairs":[witness_pair]}
            original_witness = invoke([DRIVER,"run-unchecked",CHECKER],witness_input)[0]
            mutant_witness = invoke([binary,"run-unchecked",CHECKER],witness_input,env)[0]
            assert original_witness["decrypts"] is baseline
            assert mutant_witness["decrypts"] is changed
            records.append({"mode":mode,"fault":fault,"unchecked":unchecked,"checked":checked,
                "outside_inventory_witness":{"original":original_witness,"mutant":mutant_witness}})
    return {"records":records,"mutant_binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
            "scope":"One inventory pair still decrypts correctly in all eight mutants. Whole-output checking stops the affected core call. Ciphertext rejection does not undo a separately completed key issuance."}


def stats(xs):
    return {"mean":statistics.mean(xs),"sample_sd":statistics.stdev(xs),"n":len(xs)}


def cost():
    rows,summary = [],[]
    for count in (2,3,4):
        dimensions = DIMENSIONS+[{"name":f"CTX{d}","hierarchy":False,"values":["A","B"]}
                                for d in range(count-2)]
        for mode in ("classic","hybridized"):
            for shape in ("sparse","universal"):
                key = "SEC::MED" if shape=="sparse" else " && ".join(d["name"]+"::$" for d in dimensions)
                pair = {"key":key,"ciphertext":"SEC::LOW","expected":True}
                for batch in range(6):
                    print(f"Output-validation cost: {count}D/{mode}/{shape}, batch {batch+1}/6",flush=True)
                    result = invoke([DRIVER,"measure",CHECKER],{"dimensions":dimensions,"mode":mode,
                        "pairs":[pair],"samples":8,"checked_first":bool(batch%2)})
                    rows.append({"dimensions":count,"mode":mode,"shape":shape,"batch":batch,
                                 "result":result[0]})
                selected = [r for r in rows if (r["dimensions"],r["mode"],r["shape"])==(count,mode,shape)]
                summary.append({"dimensions":count,"universe_rights":4**count,"mode":mode,"shape":shape,
                    "metrics":{phase.replace("_s","_ms"):{label:stats([1000*statistics.mean(s[phase] for s in r["result"]["samples"]
                        if s["checked"]==checked) for r in selected])
                        for label,checked in (("unchecked",False),("checked",True))}
                        for phase in ("issue_s","encaps_s")}})
    return {"runs":rows,"summary":summary,"scope":"Raw times are seconds; summary times are milliseconds. Six CPU-pinned fresh processes per cell; two warmup paired calls and eight measured pairs per process. Alternate path order across processes. Times include actual core call, output adapter, new checker process, JSON/decoding/full-domain validation and receipt checks; exclude setup, source parsing and result destruction. Means/SDs use process means; not a proof-overhead or general speed claim."}


def source_paths():
    paths = [p for p in (ROOT/"src").rglob("*") if p.is_file()]+list((ROOT/"formal/lean").glob("*.lean"))
    paths += list((ROOT/"examples").rglob("*.rs"))
    paths += list((ROOT/"formal/lean/LPCovercrypt").glob("*.lean"))
    paths += list((ROOT/"benches").glob("*.py"))+list((ROOT/"tools").glob("*.py"))
    paths += list((ROOT/"migration").glob("*.json"))
    paths += [ROOT/p for p in ("Cargo.toml","Cargo.lock","examples/checked_compilation.rs",
        "benches/run_output_validation.py","benches/output_fault.patch","benches/test_output_validation.py",
        "benches/reference_authorization.py","benches/run_rewrite_validation.py",
        "benches/run_migration_validation.py","formal/lean/lakefile.toml","formal/lean/lean-toolchain",
        "formal/lean/lake-manifest.json","formal/lean/check.sh")]
    return sorted(set(paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix",default="output-validation-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase component")
    paths = {ext:ROOT/"benchmark-results"/f"{args.prefix}{ext}" for ext in
             (".json",".log","-summary.txt","-manifest.json","-source.tar.gz")}
    if any(p.exists() for p in paths.values()): raise SystemExit("refusing to overwrite a campaign")
    provenance = [entry(p) for p in source_paths()]
    with paths[".log"].open("w") as log:
        subprocess.run(["bash","check.sh"],cwd=ROOT/"formal/lean",check=True,stdout=log,stderr=subprocess.STDOUT)
        for command in (["cargo","test","--locked","--lib"],
                        ["cargo","test","--locked","--lib","--features","test-utils","checked_"],
                        ["cargo","build","--locked","--release","--example","checked_compilation"],
                        [sys.executable,"-B","-m","unittest","discover","-s","benches","-p","test_*.py"]):
            subprocess.run(command,cwd=ROOT,check=True,stdout=log,stderr=subprocess.STDOUT)
        print("Checking complete outputs and every single-right mutation.",flush=True)
        finite = bounded()
        calls = actual_calls(DRIVER,CHECKER)
        with tempfile.TemporaryDirectory(prefix="lp-output-validation-") as temp:
            faults = hidden_faults(Path(temp),log)
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0,{cpu})
        costs = cost()
    assert provenance == [entry(p) for p in source_paths()], "sources changed during campaign"
    report = {"schema":"lp-output-validation-report-1","completed_utc":datetime.now(timezone.utc).isoformat(),
        "base_revision":git("rev-parse","HEAD"),"host":{"kernel":platform.release(),
        "cpu_affinity":[cpu],"python":sys.version},"bounded":finite,"actual_calls":calls,
        "hidden_faults":faults,"cost":costs}
    save(paths[".json"],report)
    summary = {"bounded":{k:finite[k] for k in ("expressions","valid_policies","invalid_policies",
        "correct_outputs","single_right_mutations","mutation_accepts")},
        "actual_pairs":sum(len(r["observations"]) for r in calls),
        "hidden_faults_rejected":len(faults["records"]),"cost":costs["summary"]}
    save(paths["-summary.txt"],summary)
    with tarfile.open(paths["-source.tar.gz"],"w:gz") as archive:
        for p in source_paths(): archive.add(p,arcname=str(p.relative_to(ROOT)))
    save(paths["-manifest.json"],{"schema":"lp-output-validation-manifest-1","sources":provenance,
        "binaries":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (DRIVER,CHECKER)},
        "outputs":[entry(p) for ext,p in paths.items() if ext!="-manifest.json"]})
    print(json.dumps(summary,indent=2),flush=True)


if __name__ == "__main__": main()
