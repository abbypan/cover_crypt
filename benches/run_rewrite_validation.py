#!/usr/bin/env python3
"""Finite rewrite enumeration and paired, real-controller fault experiments.

Faults exist only in disposable copied builds. Retained reports are flat under
benchmark-results. This measures semantic coverage, not risk prevalence/speed.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
from functools import lru_cache
from itertools import product
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

from run_migration_validation import ROOT, build, control, entry, git, save
from run_semantic_assurance import source_paths as previous_sources

VALUES = (("LOW", "MED", "$"), ("DEV", "MKG", "$"))
DIMS = ("SEC", "DPT")
ATOMS = [("*",)] + [("a", d, v) for d in range(2) for v in range(1, 4)]
RIGHTS = list(product(range(4), repeat=2))
MUTANTS = ("broadcast-fold", "absorption", "pooling", "unchecked-normalization")


def render(e):
    if e[0] == "*":
        return "*"
    if e[0] == "a":
        return f"{DIMS[e[1]]}::{VALUES[e[1]][e[2]-1]}"
    return f"({render(e[1])} {'&&' if e[0]=='and' else '||'} {render(e[2])})"


def resolved(e):
    if e[0] == "*":
        return {"op":"broadcast"}
    if e[0] == "a":
        return {"op":"atom", "dimension":e[1], "value":e[2]}
    return {"op":e[0], "left":resolved(e[1]), "right":resolved(e[2])}


def join(op, expressions):
    expressions = list(expressions)
    if not expressions:
        return ("*",)
    result = expressions[0]
    for expression in expressions[1:]:
        result = (op, result, expression)
    return result


def quote(r):
    return join("and", [("a", d, v) for d, v in enumerate(r) if v])


def below_value(d, x, y):
    return x == 0 or y == 3 or x == y or (d == 0 and 0 < x <= y < 3)


def below(x, y):
    return all(below_value(d, x[d], y[d]) for d in range(2))


@lru_cache(None)
def branches(e):
    if e[0] == "*":
        return ((),)
    if e[0] == "a":
        return (((e[1], e[2]),),)
    a, b = branches(e[1]), branches(e[2])
    return a + b if e[0] == "or" else tuple(x + y for x in a for y in b)


@lru_cache(None)
def generators(e):
    """Occurrence oracle: validate all pairs, then find a dominating occurrence.

    It neither calls Rust/Lean nor uses their greedy greatest-value routine.
    """
    result = set()
    for branch in branches(e):
        r = []
        for d in range(2):
            values = [v for k, v in branch if k == d]
            if any(not (below_value(d,x,y) or below_value(d,y,x)) for x in values for y in values):
                return None
            candidates = [y for y in values if all(below_value(d,x,y) for x in values)]
            r.append(candidates[0] if values else 0)
        result.add(tuple(r))
    return tuple(sorted(result))


def oracle(e):
    gs = generators(e)
    if gs is None:
        return {"valid":False}
    return {"valid":True,
            "key":[any(below(r,g) for g in gs) for r in RIGHTS],
            "ciphertext":[any(below(g,r) for g in gs) for r in RIGHTS]}


def enumerate_policies():
    by_size = [ATOMS]
    for n in (1, 2):
        by_size.append([(op,a,b) for left in range(n) for a in by_size[left]
                        for b in by_size[n-1-left] for op in ("and","or")])
    return [e for group in by_size for e in group]


def commute(e):
    return (e[0],commute(e[2]),commute(e[1])) if e[0] in ("and","or") else e


def prune(e, role):
    gs = generators(e)
    if gs is None:
        return None  # Validate the entire original expression BEFORE pruning.
    keep = [g for g in gs if not any(g != h and
            (below(g,h) if role == "key" else below(h,g)) for h in gs)]
    return join("or", map(quote,keep))


def mutate(e, variant):
    if variant == "unchecked-normalization":
        # Deliberate bug: numeric maxima hide incomparable anarchic occurrences.
        return join("or", [quote(tuple(max([v for k,v in b if k==d],default=0)
                                       for d in range(2))) for b in branches(e)])
    if e[0] not in ("and","or"):
        return e
    a, b = mutate(e[1],variant), mutate(e[2],variant)
    if e[0] == "or":
        if variant == "broadcast-fold" and (a == ("*",) or b == ("*",)):
            return ("*",)
        if variant == "absorption":
            if b[0] == "and" and a in b[1:]:
                return a
            if a[0] == "and" and b in a[1:]:
                return b
        if variant == "pooling":
            return ("and",a,b)
    return (e[0],a,b)


def observe(binary, payload):
    p = subprocess.run([str(binary)],input=json.dumps(payload),text=True,
                       capture_output=True,timeout=180,check=True)
    return json.loads(p.stdout)


def differences(expected, actual, role):
    valid = actual[f"{role}_valid"]
    mismatch = valid != expected["valid"]
    extra = missed = 0
    if valid and expected["valid"]:
        extra = sum(a and not b for a,b in zip(actual[role],expected[role]))
        missed = sum(b and not a for a,b in zip(actual[role],expected[role]))
    return {"rejection_mismatch":mismatch,"extra":extra,"missed":missed,
            "different":mismatch or bool(extra+missed)}


def bounded_experiment(rust, lean):
    originals = enumerate_policies()
    assert len(originals) == 2849 and len(set(originals)) == 2849
    checks = []
    for e in originals:
        for name,changed,roles in [
                ("commutation",commute(e),("key","ciphertext")),
                ("or-idempotence",("or",e,e),("key","ciphertext")),
                ("maximal-key-pruning",prune(e,"key"),("key",)),
                ("minimal-ciphertext-pruning",prune(e,"ciphertext"),("ciphertext",))]:
            if changed is not None:
                checks.append((e,changed,name,roles,False))
        for name in MUTANTS:
            roles = ("key","ciphertext") if name=="unchecked-normalization" else ("key",)
            checks.append((e,mutate(e,name),name,roles,True))
    expressions = list(dict.fromkeys(originals+[c[1] for c in checks]))
    sources = list(map(render,expressions))
    observed = observe(rust,{"policies":sources,"probes":list(map(render,map(quote,RIGHTS)))})
    rust_rows = dict(zip(expressions,observed))
    assert len(observed) == len(expressions)
    lean_rows = []
    for start in range(0,len(originals),128):
        lean_rows += observe(lean,{"policies":list(map(resolved,originals[start:start+128])),
                                  "probes":list(map(resolved,map(quote,RIGHTS)))})
    assert len(lean_rows) == len(originals)
    for e, checked in zip(originals,lean_rows):
        expected = oracle(e)
        assert checked["valid"] == expected["valid"], render(e)
        for role in ("key","ciphertext"):
            assert not differences(expected,rust_rows[e],role)["different"], render(e)
            if expected["valid"]:
                assert len(checked[role]) == len(rust_rows[e][role]) == len(RIGHTS)
                assert checked[role] == expected[role], render(e)
    results = []
    for original,changed,name,roles,fault in checks:
        expected = oracle(original)
        counts = {role:differences(expected,rust_rows[changed],role) for role in roles}
        different = any(x["different"] for x in counts.values())
        if not fault:
            assert not different, (name,render(original),render(changed),counts)
        results.append({"source":render(original),"rewritten":render(changed),"rewrite":name,
                        "fault":fault,"different":different,"roles":counts})
    summary = {}
    for name in sorted({r["rewrite"] for r in results}):
        rows = [r for r in results if r["rewrite"]==name]
        witnesses = sorted([r for r in rows if r["different"]],key=lambda r:(len(r["source"]),r["source"]))
        summary[name] = {"cases":len(rows),"different_cases":len(witnesses),
                         "minimal_witness":witnesses[0] if witnesses else None}
    valid = sum(oracle(e)["valid"] for e in originals)
    return {"scope":"all ordered ASTs with seven leaves and at most two binary operators; compiler-only",
            "expressions":len(originals),"valid":valid,"invalid":len(originals)-valid,
            "probe_rights":RIGHTS,"valid_decisions":valid*32,
            "summary":summary,"checks":results,
            "rust_observations":[{"source":s,**r} for s,r in zip(sources,observed)],
            "lean_observations":[{"source":render(e),**r} for e,r in zip(originals,lean_rows)]}


def run(command, log, *, env=None, accepted=True):
    p = subprocess.run(list(map(str,command)),cwd=ROOT,env=env,text=True,
                       capture_output=True,timeout=180)
    log.write("$ "+" ".join(map(str,command))+"\n"+p.stderr)
    log.flush()
    assert (p.returncode == 0) == accepted, p.stderr
    if accepted:
        return json.loads(p.stdout)
    assert "refused" in p.stderr, p.stderr
    return {"accepted":False,"reason":p.stderr.strip()}


WITNESSES = {
    "broadcast-fold":("DPT::DEV || *","DPT::DEV",True),
    "absorption":("DPT::DEV || (DPT::DEV && SEC::MED)","SEC::LOW",True),
    "pooling":("DPT::DEV || SEC::MED","DPT::DEV && SEC::LOW",False),
}


def fault_plan(mode, fault, allowed):
    key,ct,_ = WITNESSES[fault]
    return {"schema":"lp-domain-migration-1","source_snapshot":"synthetic-paired-fault",
        "review_note":"Deliberate test-only source/matrix inconsistency, not malicious-authority protection.",
        "mode":mode,"target_relation":"reduce",
        "dimensions":[{"name":"SEC","kind":"hierarchy","attributes":["LOW","MED"]},
                      {"name":"DPT","kind":"anarchy","attributes":["DEV","MKG"]}],
        "users":[{"id":u,"old_key":f"legacy-usk-{u}.bin","source_policy":"*",
                  "target_policy":key if u=="subject" else "SEC::$ && DPT::$",
                  "review_note":"Synthetic test user."} for u in ("subject","admin")],
        "documents":[{"id":name,"old_ciphertext":f"legacy-ct-{name}.bin","decryptor":"admin",
                      "source_policy":policy,"target_policy":policy,
                      "allowed_users":["admin"]+(["subject"] if grant else []),
                      "review_note":"Synthetic test object."}
                     for name,policy,grant in (("probe",ct,allowed),("broadcast","*",True))]}


def activation(root, tool, checker, plan, source, stage, approval, admission, checked, env, log, expected,
               checker_kind="lean"):
    root.mkdir(mode=0o700)
    pointer,receipt,public = root/"active.json",root/"intent.json",root/"public"
    old = {"schema":"lp-domain-pointer-1","kind":"stock-v15","directory":str(source),
           "domain_id":control.digest((source/"legacy-mpk.bin").read_bytes())}
    control.write_new(pointer,control.encode(old))
    before = pointer.read_bytes()
    command = [sys.executable,"-B",ROOT/"tools/migration_control.py","activate","--tool",tool,
               "--plan",plan,"--source",source,"--stage",stage,"--public",public,
               "--pointer",pointer,"--receipt",receipt,"--approval",approval,
               "--expect-current",control.digest(before),"--offline-writes-frozen",
               "--recipient-keys-delivered","--migration-mode",admission]
    if checked:
        assert checker_kind in ("lean", "reference")
        command += [f"--{checker_kind}-checker",checker]
    begin = time.perf_counter()
    result = run(command,log,env=env,accepted=expected)
    elapsed = time.perf_counter()-begin
    if not expected:
        assert pointer.read_bytes() == before and not receipt.exists() and not public.exists()
    else:
        assert result["activated"]
        evidence = json.loads(receipt.read_text())["verification"]
        if checked:
            assert f"{checker_kind}_authorization" in evidence
            other = "reference" if checker_kind == "lean" else "lean"
            assert f"{other}_authorization" not in evidence
    return {"mode":admission,"lean":checked and checker_kind=="lean","activated":expected,
            "checker":checker_kind if checked else "original","wall_seconds":elapsed,
            "unchanged_on_rejection":not expected,"result":result}


def paired_faults(temporary, stock, normal, mutant, checker, log, reference=None):
    reports = []
    for mode in ("classic","hybridized"):
        for fault,(_,_,intended) in WITNESSES.items():
            print(f"Paired controller checks: {mode}/{fault}",flush=True)
            root = temporary/f"paired-{mode}-{fault}"
            root.mkdir(mode=0o700)
            plan,source,stage = root/"correct.json",root/"source",root/"correct-stage"
            save(plan,fault_plan(mode,fault,intended))
            run([stock,"fixture",plan,source],log)
            approval = run([normal,"inspect",plan,source],log)["binding_sha3_256"]
            run([normal,"stage",plan,source,stage,approval],log)
            env = {**os.environ,"LP_REWRITE_TEST_MUTANT":fault}
            ordinary_rejection = run([mutant,"inspect",plan,source],log,env=env,accepted=False)
            assert "reviewed authorization disagrees with target compiler" in ordinary_rejection["reason"]
            coupled,wrong_stage = root/"coupled.json",root/"coupled-stage"
            save(coupled,fault_plan(mode,fault,not intended))
            wrong_approval = run([mutant,"inspect",coupled,source],log,env=env)["binding_sha3_256"]
            run([mutant,"stage",coupled,source,wrong_stage,wrong_approval],log,env=env)
            model = run([mutant,"verify-model",coupled,source,wrong_stage,wrong_approval],log,env=env)
            reason = subprocess.run([str(checker)],input=control.encode(model["lean_input"]),
                                    capture_output=True,timeout=120)
            assert reason.returncode != 0 and b"source contract does not match" in reason.stderr
            trials = []
            for admission in ("compatibility","strict"):
                paths = [(False,"lean",checker),(True,"lean",checker)]
                if reference is not None:
                    paths.append((True,"reference",reference))
                for checked,kind,executable in paths:
                    suffix = f"{admission}-{checked}-{kind}"
                    for category,tool,pp,ss,aa,ee,expected in (
                            ("positive-control",normal,plan,stage,approval,None,True),
                            ("accurate-matrix",mutant,plan,stage,approval,env,False),
                            ("correlated-matrix",mutant,coupled,wrong_stage,wrong_approval,env,not checked)):
                        trials.append({"category":category,**activation(root/f"{category}-{suffix}",tool,
                            executable,pp,source,ss,aa,admission,checked,ee,log,expected,kind)})
            reports.append({"mode":mode,"fault":fault,"source_decision":intended,
                "mutant_decision":not intended,"checked_reason":reason.stderr.decode().strip(),
                "ordinary_rejection":ordinary_rejection,
                "coupled_evidence":model["lean_input"],"trials":trials})
    return reports


def source_paths():
    return sorted(set(previous_sources()+[ROOT/p for p in (
        "benches/run_rewrite_validation.py","benches/test_rewrite_validation.py",
        "benches/shared_compiler_fault.patch","examples/rewrite_probe.rs")]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix",default="semantic-rewrites-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase filename component")
    output = ROOT/"benchmark-results"
    paths = {ext:output/f"{args.prefix}{ext}" for ext in
             (".json",".log","-summary.txt","-manifest.json","-source.tar.gz")}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("refusing to overwrite a campaign")
    provenance = [entry(p) for p in source_paths()]
    base = git("rev-parse","HEAD")
    with paths[".log"].open("w") as log:
        subprocess.run(["lake","build"],cwd=ROOT/"formal/lean",stdout=log,stderr=subprocess.STDOUT,check=True)
        checker = ROOT/"formal/lean/.lake/build/bin/lp_policy_check"
        lean_probe = ROOT/"formal/lean/.lake/build/bin/lp_policy_probe"
        with tempfile.TemporaryDirectory(prefix="lp-rewrite-validation-") as directory:
            temporary = Path(directory)
            print("Building isolated native and LP drivers and running preflight tests.",flush=True)
            stock,lp,preflight = build(temporary,log)
            normal = temporary/"normal-migration"
            shutil.copy2(lp,normal)
            subprocess.run(["cargo","build","--offline","--locked","--release","--manifest-path",
                str(temporary/"lp/Cargo.toml"),"--example","rewrite_probe"],cwd=ROOT,
                stdout=log,stderr=subprocess.STDOUT,check=True)
            print("Enumerating bounded syntax and role-specific rewrites.",flush=True)
            bounded = bounded_experiment(temporary/"lp/target/release/examples/rewrite_probe",lean_probe)
            subprocess.run(["patch","--batch","--forward","-p1","-i",str(ROOT/"benches/shared_compiler_fault.patch")],
                cwd=temporary/"lp",stdout=log,stderr=subprocess.STDOUT,check=True)
            subprocess.run(["cargo","build","--offline","--locked","--release","--manifest-path",
                str(temporary/"lp/Cargo.toml"),"--example","migrate_domain"],cwd=ROOT,
                stdout=log,stderr=subprocess.STDOUT,check=True)
            mutant_hash = hashlib.sha256(lp.read_bytes()).hexdigest()
            pairs = paired_faults(temporary,stock,normal,lp,checker,log)
    assert provenance == [entry(p) for p in source_paths()], "sources changed during experiment"
    trials = [t for p in pairs for t in p["trials"]]
    grouped = {c:{str(checked):{"attempts":sum(t["category"]==c and t["lean"]==checked for t in trials),
        "activations":sum(t["category"]==c and t["lean"]==checked and t["activated"] for t in trials)}
        for checked in (False,True)} for c in ("positive-control","accurate-matrix","correlated-matrix")}
    report = {"schema":"lp-rewrite-validation-1","completed_utc":datetime.now(timezone.utc).isoformat(),
              "base_revision":base,"dirty_source_snapshot":bool(git("status","--porcelain")),
              "preflight":preflight,"bounded":bounded,"paired_summary":grouped,"paired_faults":pairs}
    save(paths[".json"],report)
    summary = {"expressions":bounded["expressions"],"valid":bounded["valid"],"invalid":bounded["invalid"],
               "valid_decisions":bounded["valid_decisions"],"rewrites":bounded["summary"],"paired":grouped}
    paths["-summary.txt"].write_text(json.dumps(summary,indent=2)+"\n")
    with tarfile.open(paths["-source.tar.gz"],"w:gz") as archive:
        for p in source_paths():
            archive.add(p,arcname=str(p.relative_to(ROOT)))
    save(paths["-manifest.json"],{"schema":"lp-rewrite-manifest-1","base_revision":base,
         "sources":provenance,"outputs":[entry(p) for ext,p in paths.items() if ext!="-manifest.json"],
         "mutant_driver_sha256":mutant_hash,
         "scope":"Isolated synthetic shared-fault builds; no malicious-authority or prevalence claim."})
    print(json.dumps(summary,indent=2),flush=True)


if __name__ == "__main__":
    main()
