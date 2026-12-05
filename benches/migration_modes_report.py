"""Validate paired migration-mode evidence and report within-pair differences."""
from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import fmean, median, stdev

from full_cost_report import stats
from review_cases import MIGRATION_SHAPES
from run_full_cost_evaluation import ROOT, entry, save

MODES = ("compatibility", "strict")


def differences(values):
    if not values or not all(math.isfinite(v) for v in values):
        raise ValueError("invalid paired differences")
    return {"n":len(values),"mean":fmean(values),"median":median(values),
            "stdev":stdev(values) if len(values)>1 else None,
            "min":min(values),"max":max(values),"observations":values}


def validate_pair(raw):
    shape,encryption,relation,batch = (raw[k] for k in ("shape","encryption_mode","target_relation","batch"))
    if encryption not in ("classic","hybridized") or relation not in ("preserve","reduce"):
        raise ValueError("invalid experiment axis")
    uc,dc,payload = MIGRATION_SHAPES[shape]
    target = (60 if relation == "preserve" else 34)*uc*dc
    expected_order = list(MODES if batch % 2 else reversed(MODES))
    if (raw["warmup"] != (batch == 0) or raw["mode_order"] != expected_order
            or [m["migration_mode"] for m in raw["modes"]] != expected_order
            or (raw["users"],raw["objects"],raw["payload_bytes"]) != (8*uc,9*dc,payload)):
        raise ValueError("invalid pairing, dimensions or warm-up")
    relation_result = raw["inspection"]["target_relation"]
    if (relation_result["old_accepts"],relation_result["target_accepts"],relation_result["added"]) != (60*uc*dc,target,0):
        raise ValueError("unexpected target relation")
    checks = raw["stage"]["checks"]
    decisions = checks["authorization_decisions"]
    if (not raw["stage"]["complete"] or checks["plaintexts_verified"] != 9*dc
            or len(decisions) != 72*uc*dc
            or len({(r["user"],r["document"]) for r in decisions}) != len(decisions)
            or sum(r["accepted"] for r in decisions) != target
            or any(r["accepted"] != r["expected"] or r["old_key_opens_new"] is not False
                   or r["new_key_opens_old"] not in (None,False) for r in decisions)):
        raise ValueError("incomplete target verification")
    for mode in raw["modes"]:
        name = mode["migration_mode"]
        witness = mode["witnesses"]
        expected = {"lp-low-0":True,"legacy-development-0":name == "compatibility",
                    "lp-development-0":relation == "preserve"}
        for key,allowed in expected.items():
            attempts = 0 if key.startswith("legacy") and name == "strict" else 1
            if witness[key]["accepted"] != allowed or witness[key]["cryptographic_attempts"] != attempts:
                raise ValueError("admission or fallback witness failed")
        if (not mode["offline_legacy_witness"]["accepted"] or not mode["exact_legacy_pointer_rollback"]
                or not mode["activation"]["activated"] or mode["activation"]["migration_mode"] != name):
            raise ValueError("missing legacy residual, activation or rollback check")
        config = mode["active_configuration"]
        if (config["migration_mode"] != name
                or set(config["routes"]) != ({"lp","legacy"} if name == "compatibility" else {"lp"})
                or config["routes"]["lp"]["domain_id"] != checks["domain_id"]):
            raise ValueError("activated route configuration does not match the shared stage")
        elapsed = raw["common_seconds"]["inspect"]+raw["common_seconds"]["stage"]+mode["seconds"]["activate"]
        if not math.isclose(elapsed,mode["seconds"]["workflow_accounted"],rel_tol=1e-12):
            raise ValueError("incorrect workflow accounting")
        footprint = mode["storage"]
        active = footprint["lp_public_bytes"] + (footprint["legacy_public_bytes"] if name == "compatibility" else 0)
        if footprint["admitted_public_bytes"] != active:
            raise ValueError("incorrect admitted material accounting")
        full = shape == "u8-o9-k1" and batch == 1
        if full != (mode["matrix"] is not None):
            raise ValueError("missing or mislabelled exhaustive route matrix")
        if full:
            matrix = mode["matrix"]
            rows = matrix["rows"]
            if (len(rows) != 144 or len({(r["route"],r["user"],r["document"]) for r in rows}) != 144
                    or any(r["accepted"] != r["expected"] for r in rows)
                    or matrix["lp_accepts"] != target
                    or matrix["legacy_accepts"] != (60 if name == "compatibility" else 0)
                    or matrix["combined_accepts"] != (60 if name == "compatibility" else target)):
                raise ValueError("incomplete or incorrect route matrix")
            if ({r["case"] for r in mode["negative_checks"]} != {"--approval","--expect-current","tampered-stage"}
                    or len(mode["negative_checks"]) != 3
                    or not all(r["rejected"] and r["pointer_unchanged"] for r in mode["negative_checks"])):
                raise ValueError("missing mode activation rejection checks")
        elif mode["negative_checks"]:
            raise ValueError("unexpected exhaustive validation marker")
    if raw["modes"][0]["storage"]["retained_material_bytes"] != raw["modes"][1]["storage"]["retained_material_bytes"]:
        raise ValueError("retained material differs within a paired comparison")
    return shape,encryption,relation,batch


def summarize(run):
    if run["status"] != "complete":
        raise ValueError("refusing incomplete experiment")
    archive = ROOT/run["source_archive"]["path"]
    if entry(archive) != run["source_archive"]:
        raise ValueError("source archive hash mismatch")
    seen,grouped,security = set(),defaultdict(list),[]
    for item in run["pairs"]:
        path = ROOT/item["file"]["path"]
        if entry(path) != item["file"]:
            raise ValueError("pair data hash mismatch")
        raw = json.loads(path.read_text())
        key = validate_pair(raw)
        if key in seen:
            raise ValueError("duplicate observation")
        seen.add(key)
        if not raw["warmup"]:
            grouped[key[:3]].append(raw)
        for mode in raw["modes"]:
            if mode["matrix"] is not None:
                security.append({"encryption_mode":key[1],"target_relation":key[2],
                                 "migration_mode":mode["migration_mode"],
                                 **{k:v for k,v in mode["matrix"].items() if k != "rows"},
                                 "route_requests":len(mode["matrix"]["rows"]),
                                 "negative_checks":len(mode["negative_checks"])})
    args = run["arguments"]
    expected = {(s,e,r,b) for s in args["shapes"] for e in ("classic","hybridized")
                for r in ("preserve","reduce") for b in range(0 if args["warmup"] else 1,args["batches"]+1)}
    if seen != expected:
        raise ValueError("missing cells or repetitions")
    results = []
    for (shape,encryption,relation),rows in sorted(grouped.items()):
        rows.sort(key=lambda r:r["batch"])
        modes = {m:[] for m in MODES}
        for row in rows:
            for mode in row["modes"]:
                modes[mode["migration_mode"]].append(mode)
        results.append({"shape":shape,"encryption_mode":encryption,"target_relation":relation,
            "common_seconds":{p:stats([r["common_seconds"][p] for r in rows]) for p in ("inspect","stage")},
            "modes":{m:{"seconds":{p:stats([r["seconds"][p] for r in values])
                        for p in ("activate","verify","public_export","publication","workflow_accounted")},
                        "read_seconds":{p:stats([r["read_seconds"][p] for r in values])
                        for p in ("lp-low-0","legacy-development-0","lp-development-0")},
                        "storage":{p:stats([r["storage"][p] for r in values]) for p in values[0]["storage"]}}
                     for m,values in modes.items()},
            "paired_strict_minus_compatibility_seconds":{
                p:differences([s["seconds"][p]-c["seconds"][p]
                               for s,c in zip(modes["strict"],modes["compatibility"])])
                for p in ("activate","publication","workflow_accounted")}})
    return {"schema":"lp-migration-modes-summary-1", "measured_pairs":sum(map(len,grouped.values())),
            "measured_activations":2*sum(map(len,grouped.values())),"security":security,
            "cells":results,"design":run["design"]}


def write_report(run_path):
    path = Path(run_path).resolve()
    run = json.loads(path.read_text())
    summary = summarize(run)
    prefix = run["arguments"]["prefix"]
    folder = path.parent
    json_path,text_path = folder/f"{prefix}-summary.json",folder/f"{prefix}-summary.txt"
    save(json_path,summary)
    lines = ["Paired compatibility coexistence / strict cutover (offline prototype)",
             f"Measured pairs: {summary['measured_pairs']}; activations: {summary['measured_activations']}",
             "Within-pair identical source/stage; mode order alternated. Never pool with previous campaigns.",
             "", "encryption | target | migration mode | legacy accepts | LP accepts | combined accepts"]
    for row in summary["security"]:
        lines.append(" | ".join(str(row[k]) for k in ("encryption_mode","target_relation","migration_mode",
                                                     "legacy_accepts","lp_accepts","combined_accepts")))
    lines += ["", "shape | encryption | target | common prepare s | compatibility activate s (SD) | strict activate s (SD) | paired strict-minus-compatibility s (SD)"]
    for row in summary["cells"]:
        def show(s):
            return f"{s['mean']:.6f} ({s['stdev']:.6f})" if s["stdev"] is not None else f"{s['mean']:.6f} (n/a)"
        prepare = sum(v["mean"] for v in row["common_seconds"].values())
        c,s = row["modes"]["compatibility"],row["modes"]["strict"]
        lines.append(f"{row['shape']} | {row['encryption_mode']} | {row['target_relation']} | {prepare:.6f} | "
                     f"{show(c['seconds']['activate'])} | {show(s['seconds']['activate'])} | " +
                     show(row["paired_strict_minus_compatibility_seconds"]["activate"]))
    lines += ["", *run["design"].values()]
    text_path.write_text("\n".join(lines)+"\n")
    files = [path,folder/f"{prefix}-run.log",ROOT/run["source_archive"]["path"],json_path,text_path]
    files += [ROOT/item["file"]["path"] for item in run["pairs"]]
    save(folder/f"{prefix}-manifest.json",{"schema":"lp-migration-modes-artifact-1","files":[entry(p) for p in files]})
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run",type=Path,required=True)
    write_report(parser.parse_args().run)
