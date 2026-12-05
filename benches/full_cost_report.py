#!/usr/bin/env python3
"""Validate and summarize additional full-cost runs; never pool old timings."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import fmean, median, stdev

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = ("stock", "cc-t", "lp")
MODES = ("classic", "hybridized")


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def stats(values: list[float]) -> dict:
    if not values or not all(math.isfinite(v) and v >= 0 for v in values):
        raise ValueError("empty, negative or nonfinite observations")
    return {"n":len(values), "mean":fmean(values), "median":median(values),
            "stdev":stdev(values) if len(values) > 1 else None,
            "min":min(values), "max":max(values), "observations":values}


def confusion(pairs: list[dict]) -> dict:
    counts = {k:0 for k in ("tp", "fp", "tn", "fn")}
    seen = set()
    for pair in pairs:
        identity = (pair["ciphertext"], pair["key"])
        if identity in seen:
            raise ValueError("duplicate semantic pair")
        seen.add(identity)
        if type(pair["accepted"]) is not bool or type(pair["specification"]) is not bool:
            raise ValueError("semantic outcomes must be booleans")
        counts[("t" if pair["accepted"] == pair["specification"] else "f") +
               ("p" if pair["accepted"] else "n")] += 1
    denominator = counts["tp"] + counts["fp"]
    counts["precision_percent"] = 100 * counts["tp"] / denominator if denominator else None
    counts["pairs"] = len(pairs)
    return counts


def native_cases(raw: dict) -> list[dict]:
    return [case for case in raw["cases"] if case["case"] != "explicit_maxima"]


def per_run_metrics(raw: dict) -> dict[tuple[str, str], float]:
    grouped = defaultdict(list)
    seen = set()
    for row in raw["metrics"]:
        key = (row["metric"], row["case"])
        if key in seen:
            raise ValueError(f"duplicate timed metric {key}")
        seen.add(key)
        values = row["samples_ns"]
        if not values or any(type(x) is not int or x < 0 for x in values):
            raise ValueError("invalid nanosecond samples")
        category = row["case"]
        if raw["shape"] == "reference" and category not in ("structure", "lifecycle", "explicit_maxima"):
            category = "native_policy_mean"
        grouped[(row["metric"], category)].append(fmean(values) / 1000)
    for (metric, category), values in grouped.items():
        expected = 35 if category == "native_policy_mean" else 1
        if len(values) != expected:
            raise ValueError(f"incomplete metric {metric}/{category}: {len(values)} != {expected}")
    return {key:fmean(values) for key,values in grouped.items()}


def storage_threshold(authority_extra: float, per_user_saving: float) -> int | None:
    if authority_extra <= 0:
        return 0
    if per_user_saving <= 0:
        return None
    return math.ceil(authority_extra / per_user_saving)


def registry_growth(raw: dict) -> dict[int, int]:
    growth = raw["issuance_growth"]
    if growth["tracing_level"] != 1:
        raise ValueError("unexpected tracing level")
    checkpoints = growth["checkpoints"]
    if [p["users"] for p in checkpoints] != [1, 35, 128]:
        raise ValueError("missing issuance checkpoints")
    for point in checkpoints:
        n = point["users"]
        expected = 65 * n + int(n >= 128)
        if point["registry_growth_bytes"] != expected or point["msk_bytes"] != raw["state_sizes"]["msk_bytes"] + expected:
            raise ValueError("unexpected tracing registry storage growth")
    if checkpoints[1]["total_usk_bytes"] != sum(c["usk_bytes"] for c in native_cases(raw)):
        raise ValueError("35-user issuance does not match native workload sizes")
    return {p["users"]:p["registry_growth_bytes"] for p in checkpoints}


def aggregate(raws: list[dict], batches: int, shapes: list[str]) -> dict:
    expected = {(b,s,m,v) for b in range(1,batches+1) for s in shapes for m in MODES for v in VARIANTS}
    seen = set()
    measurements = defaultdict(dict)
    snapshots = defaultdict(list)
    semantics = {}
    lifecycle = {}
    for raw in raws:
        identity = (raw["batch"],raw["shape"],raw["mode"],raw["variant"])
        if identity in seen or identity not in expected:
            raise ValueError(f"duplicate or unexpected run: {identity}")
        seen.add(identity)
        batch, shape, mode, variant = identity
        if raw.get("schema") != "lp-full-cost-raw-v1":
            raise ValueError("unsupported raw schema")
        cases = native_cases(raw)
        if len(cases) != (35 if shape == "reference" else 2):
            raise ValueError("unexpected number of workload policies")
        for (metric, category), value in per_run_metrics(raw).items():
            measurements[(shape,mode,variant,category,metric)][batch] = value
        snapshots[(shape,mode,variant)].append(raw)
        if shape == "reference":
            registry_growth(raw)
            if (mode,variant) in lifecycle and lifecycle[(mode,variant)] != raw["lifecycle"]:
                raise ValueError("lifecycle outcomes or sizes differ between batches")
            lifecycle[(mode,variant)] = raw["lifecycle"]
            if batch == 1:
                counts = confusion(raw["semantics"]["pairs"])
                target = {"tp":214,"fp":0 if variant == "lp" else 352,
                          "tn":1011 if variant == "lp" else 659,"fn":0,"pairs":1225}
                if any(counts[k] != v for k,v in target.items()):
                    raise ValueError(f"unexpected native authorization counts: {counts}")
                if raw["semantics"]["policies"] != 35:
                    raise ValueError("unexpected native corpus size")
                semantics[(mode,variant)] = counts
    if seen != expected:
        raise ValueError(f"missing runs: {sorted(expected-seen)}")
    metrics = []
    for (shape,mode,variant,category,metric), observations in sorted(measurements.items()):
        if set(observations) != set(range(1,batches+1)):
            raise ValueError("metric missing from a batch")
        metrics.append({"shape":shape,"mode":mode,"variant":variant,"category":category,"metric":metric,
                        "microseconds":stats([observations[b] for b in range(1,batches+1)])})
    sizes = []
    for (shape,mode,variant), group in sorted(snapshots.items()):
        group.sort(key=lambda v:v["batch"])
        # Sizes must be stable across fresh random keys, not silently averaged
        # across structurally different experiments.
        first = group[0]
        for item in group[1:]:
            if any(item[k] != first[k] for k in ("state_sizes", "cases", "issuance_growth")):
                raise ValueError(f"serialized sizes/workload differ between batches: {shape}/{mode}/{variant}")
        cases = native_cases(first)
        size = {"shape":shape,"mode":mode,"variant":variant,**first["state_sizes"],
                "native_policies":len(cases),
                "mean_user_rights":fmean(v["user_rights"] for v in cases),
                "mean_usk_bytes":fmean(v["usk_bytes"] for v in cases),
                "mean_ciphertext_bytes":fmean(v["ciphertext_bytes"] for v in cases),
                "cases":first["cases"],
                "issuance_growth":first["issuance_growth"],
                "process_peak_rss_kib":stats([v["process_peak_rss_kib"] for v in group])}
        expected_universe = (36 if variant == "stock" else 80) if shape == "reference" else (
            (4 if variant == "stock" else 5) ** int(shape.split("-")[1]))
        if size["universe_rights"] != expected_universe:
            raise ValueError("wrong setup universe")
        sizes.append(size)
    comparisons = []
    for mode in MODES:
        lp = next(v for v in sizes if (v["shape"],v["mode"],v["variant"]) == ("reference",mode,"lp"))
        for comparator in ("stock","cc-t"):
            base = next(v for v in sizes if (v["shape"],v["mode"],v["variant"]) == ("reference",mode,comparator))
            extra = lp["msk_bytes"] + lp["mpk_bytes"] - base["msk_bytes"] - base["mpk_bytes"]
            saving = base["mean_usk_bytes"] - lp["mean_usk_bytes"]
            if [p["registry_growth_bytes"] for p in base["issuance_growth"]["checkpoints"]] != [p["registry_growth_bytes"] for p in lp["issuance_growth"]["checkpoints"]]:
                raise ValueError("registry growth does not cancel between variants")
            paired = {}
            for lp_metric in [m for m in metrics if (m["shape"],m["mode"],m["variant"]) == ("reference",mode,"lp")]:
                matches = [m for m in metrics if (m["shape"],m["mode"],m["variant"],m["category"],m["metric"]) ==
                           ("reference",mode,comparator,lp_metric["category"],lp_metric["metric"])]
                if matches:
                    base_metric = matches[0]
                    ratios = [l / b for l,b in zip(lp_metric["microseconds"]["observations"],base_metric["microseconds"]["observations"])]
                    paired[f'{lp_metric["category"]}/{lp_metric["metric"]}'] = stats(ratios)
            comparisons.append({"mode":mode,"comparator":comparator,
                "native_mean_rights_reduction_percent":100*(1-lp["mean_user_rights"]/base["mean_user_rights"]),
                "native_mean_usk_bytes_reduction_percent":100*(1-lp["mean_usk_bytes"]/base["mean_usk_bytes"]),
                "extra_authority_msk_plus_mpk_bytes":extra,"mean_per_user_bytes_saved":saving,
                "storage_break_even_users":storage_threshold(extra,saving),
                "storage_model":"MSK at zero users + common tracing registry growth g(N) + one MPK + N mean USKs; g(N) cancels for the same N and tracing level 1. Equal expected weighting of 35 native policies; excludes replication, history and network",
                "registry_growth_verified_at_users":[1,35,128],
                "paired_batch_lp_over_comparator_ratios":paired})
    return {"schema":"lp-full-cost-summary-v1","batches":batches,
            "statistics":"each observation is one fresh-process batch mean, equal weight per native policy; mean/SD/range describe this host, not deployments",
            "metrics":metrics,"sizes":sizes,"comparisons":comparisons,
            "native_authorization":[{"mode":m,"variant":v,**c} for (m,v),c in sorted(semantics.items())],
            "lifecycle":[{"mode":m,"variant":v,"checks":c} for (m,v),c in sorted(lifecycle.items())]}


def text_report(summary: dict) -> str:
    lines = ["Additional native-baseline and full-cost evaluation", "",
             summary["statistics"], "No timing comparison with the earlier paper run is made.", ""]
    for mode in MODES:
        lines += [mode.upper(), "variant | universe | MSK bytes | MPK bytes | mean USK bytes | mean rights"]
        for variant in VARIANTS:
            s = next(v for v in summary["sizes"] if (v["shape"],v["mode"],v["variant"]) == ("reference",mode,variant))
            lines.append(f'{variant} | {s["universe_rights"]} | {s["msk_bytes"]} | {s["mpk_bytes"]} | {s["mean_usk_bytes"]:.2f} | {s["mean_user_rights"]:.2f}')
        lines += ["", "Reference costs, microseconds: mean [min, max] of batch means"]
        for category in ("structure","native_policy_mean","lifecycle","explicit_maxima"):
            metrics = sorted({m["metric"] for m in summary["metrics"] if m["shape"] == "reference" and m["mode"] == mode and m["category"] == category})
            for metric in metrics:
                cells = []
                for variant in VARIANTS:
                    found = [m["microseconds"] for m in summary["metrics"] if (m["shape"],m["mode"],m["variant"],m["category"],m["metric"]) == ("reference",mode,variant,category,metric)]
                    cells.append("unsupported" if not found else f'{found[0]["mean"]:.2f} [{found[0]["min"]:.2f}, {found[0]["max"]:.2f}]')
                lines.append(f'{category}/{metric}: ' + " | ".join(cells))
        for comparison in summary["comparisons"]:
            if comparison["mode"] == mode:
                lines.append(f'LP vs {comparison["comparator"]}: native mean USK reduction {comparison["native_mean_usk_bytes_reduction_percent"]:.2f}%; authority extra {comparison["extra_authority_msk_plus_mpk_bytes"]} bytes; storage break-even {comparison["storage_break_even_users"]} users under the stated model.')
        lines.append("")
    lines += ["SYNTHETIC SCALING (three concrete values per anarchic dimension)",
              "shape | mode | variant | universe | MSK bytes | MPK bytes | setup mean us | sparse USK bytes | peak RSS mean KiB"]
    for s in summary["sizes"]:
        if s["shape"] == "reference":
            continue
        setup = next(m["microseconds"]["mean"] for m in summary["metrics"] if
                     (m["shape"],m["mode"],m["variant"],m["category"],m["metric"]) ==
                     (s["shape"],s["mode"],s["variant"],"structure","setup_full"))
        sparse = next(c["usk_bytes"] for c in s["cases"] if c["case"] == "sparse")
        lines.append(f'{s["shape"]} | {s["mode"]} | {s["variant"]} | {s["universe_rights"]} | {s["msk_bytes"]} | {s["mpk_bytes"]} | {setup:.2f} | {sparse} | {s["process_peak_rss_kib"]["mean"]:.0f}')
    lines.append("")
    lines += ["Scope: stock uses its original universe; CC+T and LP use the extended universe.",
              "MSK table values are before issuance; registry growth is 65N + LEB128_length(N) - 1 bytes at tracing level 1 (verified at N=1,35,128).",
              "Storage break-even is an expected equal-policy-mix estimate, not a universal deployment threshold.",
              "Native policies contain no $, so T is identity. Explicit-maxima costs are separate.",
              "Rotation uses the same complete policy (12 rights); deletion/drop-history is an expected failing refresh, not a successful one.",
              "Initialization, issuance and roundtrip are inclusive measurements: do not sum overlapping phase timings.",
              "No real deployment, network/disk throughput, cross-domain migration, or arbitrary mixed-hint guarantee is inferred."]
    return "\n".join(lines) + "\n"


def latex_tables(summary: dict) -> str:
    lines = ["% Generated by benches/full_cost_report.py; units and boundaries in full-cost-run.json.",
             "% Additional run: do not replace the earlier CC+T corpus with these native-only values.",
             "% Costs: mean (sample SD) across fresh-process batch means; sizes: exact or equal-policy mean."]
    for mode in MODES:
        lines += [f"% {mode}; equal-weight means over 35 native policies", r"\begin{tabular}{lrrr}",
                  r"\hline Metric & Stock v15 & CC+T & LP \\", r"\hline"]
        for label, key in [(r"$|\Omega|$","universe_rights"),("MSK bytes","msk_bytes"),("MPK bytes","mpk_bytes"),("Mean USK bytes","mean_usk_bytes")]:
            values = [next(s[key] for s in summary["sizes"] if (s["shape"],s["mode"],s["variant"]) == ("reference",mode,v)) for v in VARIANTS]
            lines.append(label + " & " + " & ".join(f"{v:,.2f}" for v in values) + r" \\")
        for label, category, metric in [(r"Full setup ($\mu$s)","structure","setup_full"),
                                        (r"Issue to bytes ($\mu$s)","native_policy_mean","issue_source_to_bytes"),
                                        (r"Encrypt to bytes ($\mu$s)","native_policy_mean","encrypt_source_to_bytes"),
                                        (r"Source roundtrip ($\mu$s)","native_policy_mean","source_roundtrip"),
                                        (r"Setup + 35 roundtrips ($\mu$s)","structure","setup_35_source_roundtrips_and_state_bytes")]:
            values = [next(m["microseconds"] for m in summary["metrics"] if (m["shape"],m["mode"],m["variant"],m["category"],m["metric"]) == ("reference",mode,v,category,metric)) for v in VARIANTS]
            cells = [f'{v["mean"]:,.2f} ({v["stdev"]:,.2f})' if v["stdev"] is not None else f'{v["mean"]:,.2f} (n/a)' for v in values]
            lines.append(label + " & " + " & ".join(cells) + r" \\")
        lines += [r"\hline",r"\end{tabular}",""]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    metadata = json.loads(args.run.read_text())
    if metadata["status"] != "complete":
        raise ValueError("cannot report an incomplete run")
    raw_paths = []
    for run in metadata["runs"]:
        p = ROOT / run["file"]["path"]
        if digest(p) != run["file"]["sha256"]:
            raise ValueError(f"raw artifact checksum mismatch: {p}")
        raw_paths.append(p)
    archive = ROOT / metadata["source_archive"]["path"]
    if digest(archive) != metadata["source_archive"]["sha256"]:
        raise ValueError("source archive checksum mismatch")
    shapes = ["reference", *(f"anarchy-{d}" for d in metadata["arguments"]["dimensions"].split(",") if d)]
    summary = aggregate([json.loads(p.read_text()) for p in raw_paths],metadata["arguments"]["batches"],shapes)
    summary["run_metadata"] = str(args.run.relative_to(ROOT))
    summary["source_archive_sha256"] = metadata["source_archive"]["sha256"]
    prefix = metadata["arguments"]["prefix"]
    folder = args.run.parent
    summary_path = folder / f"{prefix}-summary.json"
    summary_path.write_text(json.dumps(summary,indent=2) + "\n")
    text_path = folder / f"{prefix}-summary.txt"
    text_path.write_text(text_report(summary))
    tex_path = folder / f"{prefix}-tables.tex"
    tex_path.write_text(latex_tables(summary))
    files = [args.run,archive,*raw_paths,summary_path,text_path,tex_path,folder/f"{prefix}-run.log"]
    manifest = {"schema":"lp-full-cost-artifact-v1","files":[
        {"path":str(p.relative_to(ROOT)),"bytes":p.stat().st_size,"sha256":digest(p)} for p in files]}
    (folder/f"{prefix}-manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    print(text_report(summary))


if __name__ == "__main__":
    main()
