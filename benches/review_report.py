"""Validate complete B/C supplementary runs and summarize unpooled observations."""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from statistics import fmean

from full_cost_report import confusion, stats
from review_cases import MIGRATION_SHAPES, PROFILES
from run_full_cost_evaluation import ROOT, entry, save

MODES = ("classic", "hybridized")
VARIANTS = ("stock", "cc-t", "lp")


def summarize(run):
    if run["status"] != "complete":
        raise ValueError("refusing incomplete run")
    policies, grouped, observed = [], defaultdict(list), set()
    for item in run["policies"]:
        raw = json.loads((ROOT / item["file"]["path"]).read_text())
        if entry(ROOT / item["file"]["path"]) != item["file"]:
            raise ValueError("policy data digest mismatch")
        key = (raw["profile"], raw["mode"], raw["variant"])
        if key in observed:
            raise ValueError("duplicate policy run")
        observed.add(key)
        workload_entry = run["workloads"][raw["profile"]]
        if entry(ROOT / workload_entry["path"]) != workload_entry:
            raise ValueError("workload digest mismatch")
        specification = json.loads((ROOT / workload_entry["path"]).read_text())
        expected = {(p["ciphertext"], p["key"]): p["specification"] for p in specification["expected"]}
        actual = {(p["ciphertext"], p["key"]): p["specification"] for p in raw["pairs"]}
        if actual != expected or len(raw["pairs"]) != len(expected):
            raise ValueError("missing or changed expected decisions")
        counts = confusion(raw["pairs"])
        if raw["variant"] == "lp" and (counts["fp"] or counts["fn"]):
            raise ValueError("LP violates authored grants")
        if raw["all_accepted_plaintexts_verified"] is not True:
            raise ValueError("plaintext verification missing")
        slices = {}
        for group in ("partial", "complete"):
            ids = {u["id"] for u in specification["users"] if u["group"] == group}
            slices[group] = confusion([p for p in raw["pairs"] if p["key"] in ids])
        policies.append(dict(profile=key[0], mode=key[1], variant=key[2], universe=raw["universe"],
                             counts=counts, key_slices=slices,
                             mean_usk_bytes=fmean(k["bytes"] for k in raw["keys"]),
                             mean_rights=fmean(k["rights"] for k in raw["keys"])))
    if observed != {(p, m, v) for p in PROFILES for m in MODES for v in VARIANTS}:
        raise ValueError("incomplete application comparison")
    seen = set()
    for item in run["migration"]:
        path = ROOT / item["file"]["path"]
        if entry(path) != item["file"]:
            raise ValueError("migration data digest mismatch")
        raw = json.loads(path.read_text())
        key = (raw["shape"], raw["mode"], raw["relation"], raw["batch"])
        if raw["warmup"] != (raw["batch"] == 0):
            raise ValueError("incorrect warm-up flag")
        if key in seen:
            raise ValueError("duplicate migration observation")
        seen.add(key)
        copies_u, copies_o, payload = MIGRATION_SHAPES[raw["shape"]]
        users, documents = copies_u * 8, copies_o * 9
        checks = raw["stage"]["checks"]
        expected_accepts = (60 if raw["relation"] == "preserve" else 34) * copies_u * copies_o
        target = raw["inspection"]["target_relation"]
        if (target["old_accepts"], target["target_accepts"], target["added"]) != (60 * copies_u * copies_o, expected_accepts, 0):
            raise ValueError("migration relation changed")
        if (checks["plaintexts_verified"] != documents
                or len(checks["authorization_decisions"]) != users * documents
                or raw["payload_bytes"] != payload or not raw["activated"]):
            raise ValueError("incomplete migration checks")
        if any(p["accepted"] != p["expected"] or p["old_key_opens_new"] is not False
               or p["new_key_opens_old"] not in (None, False)
               for p in checks["authorization_decisions"]):
            raise ValueError("migration authorization or isolation failure")
        if not raw["warmup"]:
            grouped[key[:3]].append(raw)
    expected = {(s, m, r, b) for s in run["arguments"]["shapes"] for m in MODES
                for r in ("preserve", "reduce")
                for b in range(0 if run["arguments"]["warmup"] else 1, run["arguments"]["batches"] + 1)}
    if seen != expected:
        raise ValueError("missing migration cells or repetitions")
    migrations = []
    for (shape, mode, relation), rows in sorted(grouped.items()):
        rows.sort(key=lambda r: r["batch"])
        migrations.append({"shape":shape, "mode":mode, "relation":relation,
            "users":rows[0]["users"], "objects":rows[0]["objects"],
            "payload_bytes":rows[0]["payload_bytes"],
            "seconds":{phase:stats([r["seconds"][phase] for r in rows])
                       for phase in ("inspect", "stage", "activate", "workflow")},
            "logical_resident_bytes":stats([r["storage"]["resident_files_bytes"] for r in rows]),
            "recipient_key_bytes":stats([r["storage"]["recipient_key_bytes"] for r in rows]),
            "target_public_bytes":stats([r["storage"]["public_bytes"] for r in rows])})
    return {"schema":"lp-review-summary-1", "policies":policies, "migration":migrations,
            "limits":run["design"]["limits"]}


def write_report(run_path):
    run_path = Path(run_path).resolve()
    run = json.loads(run_path.read_text())
    summary = summarize(run)
    prefix = run["arguments"]["prefix"]
    folder = run_path.parent
    summary_path, text_path = folder / f"{prefix}-summary.json", folder / f"{prefix}-summary.txt"
    save(summary_path, summary)
    lines = ["B/C additions: application-inspired policies and controlled local migration", "",
             "Authored synthetic workload, not deployment observations; timings are not pooled with older studies.",
             "Application: profile | mode | variant | TP FP TN FN | mean USK bytes"]
    for row in summary["policies"]:
        c = row["counts"]
        lines.append(f"{row['profile']} | {row['mode']} | {row['variant']} | "
                     f"{c['tp']} {c['fp']} {c['tn']} {c['fn']} | {row['mean_usk_bytes']:.2f}")
    lines += ["", "Migration: shape | mode | relation | inspect | stage | activate | total seconds (sample SD) | resident MiB"]
    for row in summary["migration"]:
        phases = row["seconds"]
        values = " | ".join(f"{phases[p]['mean']:.4f}" for p in ("inspect", "stage", "activate"))
        sd = phases["workflow"]["stdev"]
        lines.append(f"{row['shape']} | {row['mode']} | {row['relation']} | {values} | "
                     f"{phases['workflow']['mean']:.4f} ({sd if sd is not None else 'n/a'}) | "
                     f"{row['logical_resident_bytes']['mean'] / 1048576:.3f}")
    lines += ["", run["design"]["boundaries"], run["design"]["limits"]]
    text_path.write_text("\n".join(lines) + "\n")
    files = [run_path, folder / f"{prefix}-run.log", ROOT / run["source_archive"]["path"], summary_path, text_path]
    files += [ROOT / w["path"] for w in run["workloads"].values()]
    files += [ROOT / item["file"]["path"] for item in run["policies"] + run["migration"]]
    save(folder / f"{prefix}-manifest.json", {"schema":"lp-review-artifact-1", "files":[entry(p) for p in files]})
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    write_report(args.run)
