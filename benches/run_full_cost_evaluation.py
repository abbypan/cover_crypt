#!/usr/bin/env python3
"""Run the additional stock / CC+T / LP suite without replacing old artifacts.

All result files are flat in benchmark-results. Builds use temporary source
snapshots. An uncommitted working tree is permitted but explicitly recorded,
hashed and archived; it is never represented as a clean-commit experiment.
"""
from __future__ import annotations

import argparse
import hashlib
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

ROOT = Path(__file__).resolve().parents[1]
BASELINE = "089a548d4373dd099a57bb1c5219ad0a4cf25fe4"
DRIVER = "examples/full_cost_benchmark.rs"
SCRIPTS = (
    "benches/run_full_cost_evaluation.py",
    "benches/full_cost_report.py",
    "benches/test_full_cost_report.py",
)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def entry(path: Path) -> dict:
    return {"path": str(path.relative_to(ROOT)), "bytes": path.stat().st_size,
            "sha256": digest(path)}


def output(command: list[str]) -> str:
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def save(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def optional_read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def machine_sample(cpu: int) -> dict:
    cpufreq = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq")
    temperatures = {}
    for p in Path("/sys/class/hwmon").glob("hwmon*/temp*_input"):
        temperatures[str(p)] = optional_read(p)
    return {
        "utc": datetime.now(timezone.utc).isoformat(),
        "loadavg": optional_read(Path("/proc/loadavg")),
        "cpu_stat": (optional_read(Path("/proc/stat")) or "").splitlines()[:1],
        "cpu_mhz": [line for line in (optional_read(Path("/proc/cpuinfo")) or "").splitlines()
                    if line.startswith("cpu MHz")],
        "governor": optional_read(cpufreq / "scaling_governor"),
        "frequency_khz": optional_read(cpufreq / "scaling_cur_freq"),
        "temperatures_millidegrees_c": temperatures,
    }


def run_observed(command: list[str], log, cpu: int, timeout: int) -> dict:
    begin = time.monotonic()
    trace = [machine_sample(cpu)]
    process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    try:
        while process.poll() is None:
            if time.monotonic() - begin > timeout:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                raise TimeoutError(f"per-process budget of {timeout}s exceeded: {command}")
            time.sleep(0.5)
            trace.append(machine_sample(cpu))
    except BaseException:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        raise
    if process.returncode:
        raise RuntimeError(f"benchmark exited {process.returncode}; see {log.name}")
    return {"command": command, "wall_seconds": time.monotonic() - begin,
            "exit_code": process.returncode, "host_trace": trace}


def source_paths() -> list[Path]:
    paths = [ROOT / p for p in ("Cargo.toml", "Cargo.lock", DRIVER, *SCRIPTS)]
    paths += [p for p in (ROOT / "src").rglob("*") if p.is_file()]
    paths += sorted((ROOT / "examples").glob("*.rs"))
    return sorted(set(paths))


def build_snapshots(tmp: Path, log) -> dict[str, Path]:
    stock = tmp / "stock"
    lp = tmp / "lp"
    stock.mkdir()
    lp.mkdir()
    archive = subprocess.Popen(["git", "archive", BASELINE], cwd=ROOT, stdout=subprocess.PIPE)
    assert archive.stdout is not None
    extract = subprocess.run(["tar", "-x", "-C", str(stock)], stdin=archive.stdout,
                             stdout=log, stderr=subprocess.STDOUT)
    archive.stdout.close()
    if archive.wait() or extract.returncode:
        raise RuntimeError("baseline snapshot extraction failed")
    shutil.copytree(ROOT / "src", lp / "src")
    shutil.copytree(ROOT / "examples", lp / "examples")
    for root in (stock, lp):
        (root / "examples").mkdir(exist_ok=True)
        shutil.copy2(ROOT / DRIVER, root / DRIVER)
        shutil.copy2(ROOT / "Cargo.lock", root / "Cargo.lock")
    shutil.copy2(ROOT / "Cargo.toml", lp / "Cargo.toml")
    for command in (
        ["cargo", "test", "--offline", "--locked", "--manifest-path", str(lp / "Cargo.toml")],
        ["cargo", "test", "--offline", "--locked", "--manifest-path", str(lp / "Cargo.toml"),
         "--example", "full_cost_benchmark"],
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "benches", "-p", "test_full_cost_report.py"],
    ):
        log.write("Preflight: " + " ".join(command) + "\n")
        log.flush()
        subprocess.run(command, check=True, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    # Baseline library sources remain byte-for-byte those in the selected commit.
    for root in (stock, lp):
        subprocess.run(["cargo", "build", "--offline", "--locked", "--release",
                        "--manifest-path", str(root / "Cargo.toml"),
                        "--example", "full_cost_benchmark"], check=True, cwd=ROOT,
                       stdout=log, stderr=subprocess.STDOUT)
    return {"stock": stock / "target/release/examples/full_cost_benchmark",
            "cc-t": stock / "target/release/examples/full_cost_benchmark",
            "lp": lp / "target/release/examples/full_cost_benchmark"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", default="full-cost")
    parser.add_argument("--batches", type=int, default=6)
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--setup-iterations", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--dimensions", default="2,3,4,5")
    parser.add_argument("--cpu", type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    if args.smoke:
        if args.prefix == "full-cost":
            args.prefix = "full-cost-smoke"
        args.batches, args.iterations, args.setup_iterations, args.warmup = 1, 1, 1, 0
        args.dimensions = "2"
    if not args.prefix.replace("-", "").isalnum():
        parser.error("prefix must be alphanumeric with optional hyphens")
    dimensions = [int(v) for v in args.dimensions.split(",") if v]
    if len(dimensions) != len(set(dimensions)) or any(d not in range(2, 6) for d in dimensions):
        parser.error("dimensions must be distinct integers in 2..5")
    if min(args.batches, args.iterations, args.setup_iterations, args.timeout) < 1 or args.warmup < 0:
        parser.error("invalid iteration or timeout count")
    if args.cpu not in os.sched_getaffinity(0):
        parser.error("CPU is outside the allowed affinity set")
    results = ROOT / "benchmark-results"
    results.mkdir(exist_ok=True)
    metadata_path = results / f"{args.prefix}-run.json"
    if metadata_path.exists():
        parser.error(f"refusing to overwrite an existing run: {metadata_path}; choose a new --prefix")
    files = source_paths()
    sources = [entry(p) for p in files]
    source_archive = results / f"{args.prefix}-source.tar.gz"
    with tarfile.open(source_archive, "w:gz") as archive:
        for path in files:
            archive.add(path, arcname=str(path.relative_to(ROOT)))
    shapes = ["reference", *(f"anarchy-{d}" for d in dimensions)]
    status = output(["git", "status", "--porcelain", "--untracked-files=all", "--", ".",
                     ":(exclude)benchmark-results/**"])
    metadata = {
        "schema": "lp-full-cost-run-v1", "status": "running",
        "started_utc": datetime.now(timezone.utc).isoformat(), "arguments": vars(args),
        "baseline_commit": BASELINE, "lp_git_head": output(["git", "rev-parse", "HEAD"]),
        "lp_worktree_dirty": bool(status), "source_worktree_status": status,
        "source_files": sources, "source_archive": entry(source_archive),
        "baseline_changes": "Benchmark driver and shared Cargo.lock only; library source unmodified.",
        "environment": {"platform":platform.platform(), "python":sys.version,
                        "rustc":output(["rustc", "--version"]), "cargo":output(["cargo", "--version"]),
                        "cpuinfo":optional_read(Path("/proc/cpuinfo")),
                        "allowed_cpus":sorted(os.sched_getaffinity(0)), "timing_cpu":args.cpu},
        "design": {
            "native_corpus": "35 token-free single clauses; 1,225 actual decryption decisions per mode/variant in batch 1",
            "variants": {"stock":"stock v15, original structure, no maximum registration or adapter",
                         "cc-t":"stock v15, registered maxima; key-only T (identity on native corpus)",
                         "lp":"LP structure and compiler"},
            "order": "six permutations of variants, alternating scenario and shape order by batch",
            "independence": "fresh process and master keys per batch/shape/mode/variant; descriptive same-host results",
            "timed_boundaries": {
                "setup_full":"structure creation + broadcast setup + full update_msk including MPK generation; RNG initialization excluded",
                "keygen_api":"public API on parsed policy; includes internal compilation",
                "issue_source_to_bytes":"T when applicable + parsing + public keygen + USK serialization",
                "issue_35_and_serialize_msk":"35 sequential source-to-USK-byte issuances, then MSK serialization; initial snapshot restoration and setup excluded; no disk persistence",
                "setup_35_source_roundtrips_and_state_bytes":"full setup, then 35 source-policy issuance/encryption/serialization/deserialization/decryption cycles, then MSK/MPK serialization; no network/disk; RNG initialization excluded",
                "encaps_api":"public API on parsed policy; includes internal compilation",
                "encrypt_source_to_bytes":"parsing + public PKE encryption + ciphertext serialization",
                "source_roundtrip":"key/policy parsing, T, issuance, encryption, USK/CT serialization and deserialization, decryption; setup excluded",
                "lifecycle":"one operation from a restored identical snapshot; snapshot restoration and postcondition checks excluded",
                "general":"no network/disk I/O; validation and result destruction outside measured interval where possible",
            },
            "memory":"Linux process VmHWM after cost/lifecycle operations, before batch-1 semantic validation; not isolated setup or heap memory",
            "authority_storage":"MSK/MPK at zero users, plus measured MSK growth at 1,35,128 users at tracing level 1; same registry overhead cancels in equal-N comparisons",
            "limits":"native single clauses plus explicit-maxima microcase; synthetic sparse/complete profiles; no real deployment or cross-domain migration",
        },
        "runs": [],
    }
    save(metadata_path, metadata)
    log_path = results / f"{args.prefix}-run.log"
    try:
        with log_path.open("w", encoding="utf-8") as log, tempfile.TemporaryDirectory(prefix="lp-full-cost-build-") as temporary:
            print("Building immutable stock and LP snapshots", flush=True)
            binaries = build_snapshots(Path(temporary), log)
            metadata["preflight"] = {"default_rust_tests":"passed", "driver_unit_tests":"passed",
                                     "report_unit_tests":"passed", "output":str(log_path.relative_to(ROOT))}
            metadata["binary_sha256"] = {k:digest(v) for k,v in binaries.items()}
            if [entry(p) for p in files] != sources:
                raise RuntimeError("source inputs changed during build")
            orders = list(itertools.permutations(("stock", "cc-t", "lp")))
            total = args.batches * len(shapes) * 6
            count = 0
            for batch in range(1, args.batches + 1):
                modes = ("classic", "hybridized") if batch % 2 else ("hybridized", "classic")
                for shape in (shapes if batch % 2 else shapes[::-1]):
                    for mode in modes:
                        for position, variant in enumerate(orders[(batch-1) % 6], 1):
                            count += 1
                            print(f"[{count}/{total}] batch {batch}: {shape} {mode} {variant}", flush=True)
                            path = results / f"{args.prefix}-b{batch:02d}-{shape}-{mode}-{variant}.json"
                            command = ["taskset", "-c", str(args.cpu), str(binaries[variant]),
                                       "--variant", variant, "--mode", mode, "--shape", shape,
                                       "--output", str(path), "--batch", str(batch),
                                       "--iterations", str(args.iterations), "--setup-iterations", str(args.setup_iterations),
                                       "--warmup", str(args.warmup), "--semantics", str(int(batch == 1))]
                            observation = run_observed(command, log, args.cpu, args.timeout)
                            observation.update({"batch":batch,"variant":variant,"mode":mode,
                                                "shape":shape,"order_position":position,"file":entry(path)})
                            metadata["runs"].append(observation)
                            save(metadata_path, metadata)
        if [entry(p) for p in files] != sources:
            raise RuntimeError("source inputs changed during measurement")
        metadata["status"] = "complete"
        metadata["finished_utc"] = datetime.now(timezone.utc).isoformat()
        save(metadata_path, metadata)
        subprocess.run([sys.executable, str(ROOT / "benches/full_cost_report.py"),
                        "--run", str(metadata_path)], check=True, cwd=ROOT)
    except BaseException as error:
        metadata["status"] = "failed"
        metadata["error"] = repr(error)
        metadata["finished_utc"] = datetime.now(timezone.utc).isoformat()
        save(metadata_path, metadata)
        raise


if __name__ == "__main__":
    main()
