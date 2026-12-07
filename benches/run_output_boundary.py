#!/usr/bin/env python3
"""Verified wire-binding regression and near-limit complete-output checking.

Keep public raw observations/provenance flat in benchmark-results. Checker cost
is measured separately from cryptographic setup/issuance, on fixed-authority
sources with 1/16/64 duplicate branches. No previous campaign is overwritten.
"""
from copy import deepcopy
from datetime import datetime, timezone
from itertools import permutations, product
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import resource
import subprocess
import sys
import tarfile
import time

from run_migration_validation import ROOT, entry, git, save
from run_output_validation import (
    CHECKER, DRIVER, actual_calls, bounded, encode_point, expected, invoke,
    source_paths, stats,
)

WIRE = ROOT / "formal/lean/.lake/build/bin/lp_wire_probe"
RUST_WIRE = ROOT / "target/release/examples/wire_probe"
LAYOUTS = {512: (6, 6, 6), 1024: (2, 2, 2, 2, 2), 4096: (6, 6, 6, 6)}


def dimensions(counts):
    return [{"name": f"D{i}", "hierarchy": False,
             "values": [f"V{j}" for j in range(n)]} for i, n in enumerate(counts)]


def source(ds, shape, branch_count):
    clause = "D0::V0" if shape == "sparse" else " && ".join(d["name"] + "::$" for d in ds)
    return " || ".join(f"({clause})" for _ in range(branch_count))


def wire_rows(packets):
    rows = []
    for start in range(0, len(packets), 512):
        rows.extend(invoke([WIRE], packets[start:start + 512]))
    return rows


def wire_validation():
    ds = [
        {"hierarchy": False, "attributes": 2, "attribute_ids": [127, 128, 0]},
        {"hierarchy": True, "attributes": 2, "attribute_ids": [16383, 16384, 2**63]},
        {"hierarchy": False, "attributes": 2, "attribute_ids": [2**64 - 1, 1, 300]},
    ]
    points = list(product(range(4), repeat=3))
    ids = [[d["attribute_ids"][v - 1] for d, v in zip(ds, p) if v] for p in points]
    rust = invoke([RUST_WIRE], ids)
    for p, bs in zip(points, rust):
        assert tuple(bs) == encode_point(p, ds)
    packets, metadata = [], []
    for p, bs in zip(points, rust):
        for q in points:
            packets.append({"dimensions": ds, "coordinates": q, "bytes": bs})
            metadata.append({"encoded_point": p, "candidate": q, "expected": p == q})
    observations = wire_rows(packets)
    for m, row in zip(metadata, observations):
        assert row["accepted"] is m["expected"]
        assert row["registry_ok"]
        assert row["canonical"] == list(encode_point(m["candidate"], ds))
    reordered = []
    for order in permutations(range(3)):
        reordered += [{"dimensions": [ds[i] for i in order],
                       "coordinates": [p[i] for i in order], "bytes": bs}
                      for p, bs in zip(points, rust)]
    reordered_results = wire_rows(reordered)
    assert all(r["accepted"] for r in reordered_results)
    edge_ids = sorted({0, 1, 2**64 - 1, *[2**k + delta
                      for k in range(7, 64, 7) for delta in (-1, 0, 1)]})
    edge_bytes = invoke([RUST_WIRE], [[i] for i in edge_ids])
    edges = [{"dimensions": [{"hierarchy": False, "attributes": 1,
                              "attribute_ids": [i, 1 if i == 0 else 0]}],
              "coordinates": [1], "bytes": bs} for i, bs in zip(edge_ids, edge_bytes)]
    edge_results = wire_rows(edges)
    assert all(r["accepted"] and r["canonical"] == p["bytes"] and r["read_ids"] == [i]
               for r, p, i in zip(edge_results, edges, edge_ids))
    malformed = []
    for bs in ([], [128], [128, 0], [256], [127, 127], [255] * 9 + [2]):
        malformed.append({"dimensions": ds, "coordinates": [1, 0, 0], "bytes": bs})
    for coords in ([0, 0, 0], [0, 1, 0], [3, 0, 0], [4, 0, 0]):
        malformed.append({"dimensions": ds, "coordinates": coords, "bytes": [127]})
    for bad_id in (128, 2**64):
        bad = deepcopy(ds)
        bad[0]["attribute_ids"][0] = bad_id
        malformed.append({"dimensions": bad, "coordinates": [1, 0, 0], "bytes": [127]})
    malformed_results = wire_rows(malformed)
    assert all(not r["accepted"] for r in malformed_results)
    return {"dimensions": ds, "production_points": ids, "production_bytes": rust,
            "candidate_cases": [{**m, "observed": r} for m, r in zip(metadata, observations)],
            "reordered": {"packets": reordered, "observations": reordered_results},
            "edges": {"ids": edge_ids, "packets": edges, "observations": edge_results},
            "malformed": {"packets": malformed, "observations": malformed_results},
            "summary": {"canonical_points": len(points), "candidate_bindings": len(metadata),
                        "correct_bindings_accepted": sum(m["expected"] for m in metadata),
                        "wrong_bindings_rejected": sum(not m["expected"] for m in metadata),
                        "registry_permutations_accepted": len(reordered),
                        "id_boundaries_accepted": len(edges), "malformed_rejected": len(malformed)}}


def cases():
    result = []
    for size, counts in LAYOUTS.items():
        ds = dimensions(counts)
        policies = [source(ds, shape, k) for shape in ("sparse", "universal") for k in (1, 16, 64)]
        outputs = invoke([DRIVER, "probe"], {"dimensions": ds, "policies": policies})
        for (shape, k), output in zip(product(("sparse", "universal"), (1, 16, 64)), outputs):
            for role in ("key", "ciphertext"):
                packet = output[role]
                truth, points = expected(packet)
                assert len(points) == size
                assert set(map(tuple, packet["encoded_rights"])) == truth
                output_count = (size if shape == "universal" else 2) if role == "key" else 1
                assert len(truth) == output_count
                result.append({"id": f"u{size}-{shape}-b{k}-{role}", "universe_rights": size,
                               "concrete_counts": counts, "shape": shape, "branches": k,
                               "role": role, "output_rights": len(truth), "packet": packet})
    return result


def worker(packet):
    """One checker child per fresh Python worker makes child RSS unambiguous."""
    payload = json.dumps([packet])
    begin = time.perf_counter()
    completed = subprocess.run([str(CHECKER)], input=payload, text=True, capture_output=True, timeout=180)
    elapsed = time.perf_counter() - begin
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"elapsed_s": elapsed, "user_s": usage.ru_utime, "system_s": usage.ru_stime,
            "peak_rss_kib": usage.ru_maxrss, "exit_code": completed.returncode,
            "response": json.loads(completed.stdout) if completed.returncode == 0 else None,
            "stderr": completed.stderr}


def sample(packet):
    completed = subprocess.run([sys.executable, "-B", __file__, "--worker"],
        input=json.dumps(packet), text=True, capture_output=True, timeout=200)
    if completed.returncode:
        raise RuntimeError(completed.stderr)
    return json.loads(completed.stdout)


def assert_pass(row, case):
    assert row["exit_code"] == 0, row
    report = row["response"]
    assert len(report) == 1 and report[0]["accepted"]
    assert report[0]["universe_rights"] == case["universe_rights"]
    assert report[0]["checked_rights"] == case["output_rights"]


def measure(selected):
    warmups, rows = [], []
    for case in selected:
        print(f"Checker warm-up: {case['id']}", flush=True)
        row = sample(case["packet"])
        assert_pass(row, case)
        warmups.append({"case": case["id"], **row})
    for batch in range(6):
        # Rotate and reverse all cells, not six long consecutive runs of one shape.
        offset = (batch * 5) % len(selected)
        order = selected[offset:] + selected[:offset]
        if batch % 2:
            order = list(reversed(order))
        for case in order:
            print(f"Checker cost batch {batch + 1}/6: {case['id']}", flush=True)
            row = sample(case["packet"])
            assert_pass(row, case)
            rows.append({"case": case["id"], "batch": batch, **row})
    summary = []
    for case in selected:
        samples = [r for r in rows if r["case"] == case["id"]]
        summary.append({k: v for k, v in case.items() if k != "packet"} | {
            "wall_ms": stats([1000 * r["elapsed_s"] for r in samples]),
            "child_cpu_ms": stats([1000 * (r["user_s"] + r["system_s"]) for r in samples]),
            "peak_rss_mib": stats([r["peak_rss_kib"] / 1024 for r in samples])})
    return {"cases": selected, "warmups": warmups, "samples": rows, "summary": summary,
            "scope": "One warm-up child per cell, then six fresh CPU-pinned checker processes per cell in rotated/reversed order. Wall time includes process startup, JSON I/O, decoding, verified byte/right binding and complete-output validation; excludes Python worker startup, packet preparation, setup and cryptography. Peak RSS is the Linux checker child's maximum resident set (KiB), not an aggregate of a process tree. Duplicate OR branches keep the output set fixed while varying raw-branch count. Layouts differ across universe sizes; this is a boundary study, not a fitted scaling law or comparison with earlier timing campaigns."}


def boundary_calls():
    rows = []
    for mode in ("classic", "hybridized"):
        ds = dimensions(LAYOUTS[4096])
        for shape in ("sparse", "universal"):
            pair = {"key": source(ds, shape, 64), "ciphertext": "D0::V0"}
            row = invoke([DRIVER, "run", CHECKER], {"dimensions": ds, "mode": mode, "pairs": [pair]})[0]
            assert row["issued"] and row["encapsulated"] and row["decrypts"]
            rows.append({"case": "at-budget", "mode": mode, "shape": shape, "observation": row})
        refusals = [
            ("universe-5000", dimensions((8, 8, 8, 3)), "D0::V0", "universe exceeds checker budget"),
            ("branches-65", ds, source(ds, "sparse", 65), "source exceeds branch budget"),
            ("dimensions-6", dimensions((1,) * 6), "D0::V0", "unsupported dimension count"),
            ("attributes-9", dimensions((9,)), "D0::V0", "unsupported attribute count"),
            ("depth-130", dimensions((2,)), " && ".join(["D0::V0"] * 130), "expression depth exceeded"),
        ]
        for label, fixture, policy, reason in refusals:
            packet = invoke([DRIVER, "probe"], {"dimensions": fixture, "mode": mode,
                                              "policies": [policy]})[0]["key"]
            assert packet is not None, "boundary source must be accepted by the producer"
            rejection = subprocess.run([str(CHECKER)], input=json.dumps([packet]), text=True,
                                       capture_output=True, timeout=30)
            assert rejection.returncode == 2 and reason in rejection.stderr
            pair = {"key": policy, "ciphertext": "D0::V0"}
            result = invoke([DRIVER, "run", CHECKER], {"dimensions": fixture, "mode": mode, "pairs": [pair]})[0]
            assert not result["issued"] and result["msk_unchanged"]
            assert not result.get("encapsulated", False) and "output checker failed" in result["error"]
            rows.append({"case": label, "mode": mode, "role": "key", "checker_error": rejection.stderr,
                         "observation": result})
        for label, policy, reason in (
            ("ciphertext-branches-65", source(ds, "sparse", 65), "source exceeds branch budget"),
            ("ciphertext-depth-130", " && ".join(["D0::V0"] * 130), "expression depth exceeded"),
        ):
            packet = invoke([DRIVER, "probe"], {"dimensions": ds, "mode": mode,
                                               "policies": [policy]})[0]["ciphertext"]
            assert packet is not None
            rejection = subprocess.run([str(CHECKER)], input=json.dumps([packet]), text=True,
                                       capture_output=True, timeout=30)
            assert rejection.returncode == 2 and reason in rejection.stderr
            result = invoke([DRIVER, "run", CHECKER], {"dimensions": ds, "mode": mode,
                "pairs": [{"key": "D0::V0", "ciphertext": policy}]})[0]
            assert result["issued"] and not result["encapsulated"]
            assert "output checker failed" in result["error"]
            rows.append({"case": label, "mode": mode, "role": "ciphertext",
                         "checker_error": rejection.stderr, "observation": result})
    return rows


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--worker":
        print(json.dumps(worker(json.load(sys.stdin))))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="output-boundary-20261207")
    args = parser.parse_args()
    if not args.prefix or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in args.prefix):
        parser.error("prefix must be a simple lowercase component")
    paths = {ext: ROOT / "benchmark-results" / f"{args.prefix}{ext}" for ext in
             (".json", ".log", "-summary.txt", "-manifest.json", "-source.tar.gz")}
    if any(p.exists() for p in paths.values()):
        raise SystemExit("refusing to overwrite a campaign")
    provenance = [entry(p) for p in source_paths()]
    with paths[".log"].open("w") as log:
        commands = [
            (["bash", "check.sh"], ROOT / "formal/lean"),
            (["cargo", "test", "--locked", "--lib"], ROOT),
            (["cargo", "test", "--locked", "--lib", "--features", "test-utils", "checked_"], ROOT),
            (["cargo", "build", "--locked", "--release", "--features", "test-utils", "--example", "wire_probe"], ROOT),
            (["cargo", "build", "--locked", "--release", "--example", "checked_compilation"], ROOT),
            ([sys.executable, "-B", "-m", "unittest", "discover", "-s", "benches", "-p", "test_*.py"], ROOT),
        ]
        for command, cwd in commands:
            subprocess.run(command, cwd=cwd, check=True, stdout=log, stderr=subprocess.STDOUT)
        print("Checking production wire encodings and adversarial candidate bindings.", flush=True)
        wire = wire_validation()
        print("Rechecking complete outputs and single-right mutations with the byte gate.", flush=True)
        regression = bounded()
        calls = actual_calls(DRIVER, CHECKER)
        boundaries = boundary_calls()
        selected = cases()
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpu})
        measured = measure(selected)
    assert provenance == [entry(p) for p in source_paths()], "sources changed during campaign"
    report = {"schema": "lp-output-boundary-1", "completed_utc": datetime.now(timezone.utc).isoformat(),
              "base_revision": git("rev-parse", "HEAD"),
              "host": {"kernel": platform.release(), "cpu_affinity": [cpu], "python": sys.version},
              "wire": wire, "regression": regression, "actual_calls": calls,
              "boundary_calls": boundaries, "cost": measured}
    summary = {"wire": wire["summary"], "regression": {k: regression[k] for k in
               ("correct_outputs", "single_right_mutations", "mutation_accepts", "invalid_policies")},
               "actual_pairs": sum(len(r["observations"]) for r in calls),
               "at_budget_pairs": sum(r["case"] == "at-budget" for r in boundaries),
               "over_budget_refusals": sum(r["case"] != "at-budget" for r in boundaries),
               "cost": measured["summary"]}
    save(paths[".json"], report)
    save(paths["-summary.txt"], summary)
    with tarfile.open(paths["-source.tar.gz"], "w:gz") as archive:
        for path in source_paths():
            archive.add(path, arcname=str(path.relative_to(ROOT)))
    save(paths["-manifest.json"], {"schema": "lp-output-boundary-manifest-1", "sources": provenance,
        "binaries": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (DRIVER, CHECKER, WIRE, RUST_WIRE)},
        "outputs": [entry(p) for ext, p in paths.items() if ext != "-manifest.json"]})
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
