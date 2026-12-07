#!/usr/bin/env python3
"""Offline local-pointer cutover after cryptographic migration verification.

This controls a JSON descriptor for cooperating local readers, not a live
service, KMS, distributed transaction, key-delivery channel or revocation list.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


def digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def encode(value: dict) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def local_path(path: Path) -> Path:
    if path.name in ("", ".", ".."):
        raise ValueError("a file name is required")
    parent = path.parent.resolve(strict=True)
    mode = parent.stat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise ValueError("control directory must be private (0700)")
    return parent / path.name


def read_regular(path: Path, limit: int = 1024 * 1024) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
            raise ValueError("control file must be a bounded regular file")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError("control file grew beyond limit")
        return data


def read_optional(path: Path) -> bytes | None:
    try:
        return read_regular(path)
    except FileNotFoundError:
        return None


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


def atomic_replace(path: Path, data: bytes) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary.exists():
            temporary.unlink()


@contextlib.contextmanager
def locked(pointer: Path):
    fd = os.open(pointer.with_name(pointer.name + ".lock"),
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("invalid lock file")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def descriptor(data: bytes) -> dict:
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("invalid local domain descriptor")
    if value.get("schema") == "lp-domain-routes-1":
        mode, routes = value.get("migration_mode"), value.get("routes")
        expected = {"lp", "legacy"} if mode == "compatibility" else {"lp"}
        if mode not in ("compatibility", "strict") or not isinstance(routes, dict) or set(routes) != expected:
            raise ValueError("invalid migration-mode routes")
        for route, selected in routes.items():
            if not isinstance(selected, dict) or selected.get("schema") != "lp-domain-pointer-1":
                raise ValueError("routes must contain plain domain descriptors")
            descriptor(encode(selected))
            if selected["kind"] != ("lp-v2" if route == "lp" else "stock-v15"):
                raise ValueError("route kind does not match its semantic domain")
            if not Path(selected["directory"]).is_absolute():
                raise ValueError("domain directory must be absolute")
        if len({v["domain_id"] for v in routes.values()}) != len(routes):
            raise ValueError("coexisting domains must have distinct identities")
        return value
    if value.get("schema") != "lp-domain-pointer-1" or not all(
        isinstance(value.get(k), str) and value[k] for k in ("directory", "domain_id", "kind")
    ):
        raise ValueError("invalid local domain descriptor")
    return value


def mode_descriptor(mode: str, legacy: dict, lp: dict) -> dict:
    routes = {"lp":lp}
    if mode == "compatibility":
        routes["legacy"] = legacy
    value = {"schema":"lp-domain-routes-1", "migration_mode":mode, "routes":routes}
    return descriptor(encode(value))


def status(pointer: Path) -> dict:
    pointer = local_path(pointer)
    current = read_optional(pointer)
    return {"pointer":str(pointer), "sha3_256":digest(current) if current is not None else "absent",
            "descriptor":descriptor(current) if current is not None else None}


def publish(pointer: Path, receipt: Path, expected: str, new: dict, proof: dict) -> dict:
    pointer, receipt = local_path(pointer), local_path(receipt)
    if receipt.parent != pointer.parent or receipt in (pointer, pointer.with_name(pointer.name + ".lock")):
        raise ValueError("receipt must be a distinct file in the private control directory")
    new_bytes = encode(new)
    descriptor(new_bytes)
    with locked(pointer):
        previous = read_optional(pointer)
        actual = digest(previous) if previous is not None else "absent"
        if expected != actual:
            raise ValueError("active pointer changed; re-audit before publishing")
        if previous is not None:
            descriptor(previous)
        # Durable recovery intent precedes publication. A crash can leave this
        # intent without a switch: inspect the pointer, never assume commitment.
        record = {"schema":"lp-migration-cutover-intent-1", "pointer":str(pointer),
                  "previous":previous.decode() if previous is not None else None,
                  "previous_sha3_256":actual, "new":new_bytes.decode(),
                  "new_sha3_256":digest(new_bytes), "verification":proof,
                  "warning":"Rollback can restore broader old authority. No data/key files are deleted."}
        record_bytes = encode(record)
        write_new(receipt, record_bytes)
        atomic_replace(pointer, new_bytes)
    return {"activated":True, "pointer_sha3_256":digest(new_bytes),
            "receipt":str(receipt), "receipt_sha3_256":digest(record_bytes)}


def rollback(pointer: Path, receipt: Path, approved_receipt: str) -> dict:
    pointer, receipt = local_path(pointer), local_path(receipt)
    record_bytes = read_regular(receipt)
    if digest(record_bytes) != approved_receipt:
        raise ValueError("receipt digest mismatch")
    record = json.loads(record_bytes)
    if record.get("schema") != "lp-migration-cutover-intent-1" or record.get("pointer") != str(pointer):
        raise ValueError("receipt belongs to another pointer")
    previous = record["previous"].encode() if record["previous"] is not None else None
    if (digest(previous) if previous is not None else "absent") != record["previous_sha3_256"]:
        raise ValueError("invalid recovery intent")
    if previous is not None:
        descriptor(previous)
    with locked(pointer):
        current = read_optional(pointer)
        if current is None or digest(current) != record["new_sha3_256"]:
            raise ValueError("current pointer is not this migration's target; refusing rollback")
        if previous is None:
            pointer.unlink()
            sync_directory(pointer.parent)
        else:
            atomic_replace(pointer, previous)
    return {"rolled_back":True, "previous_sha3_256":record["previous_sha3_256"],
            "warning":"Only the local pointer was restored. Old authority can return; new-domain writes were not back-migrated."}


def validate_lean_result(attestation: dict, approval: str, stage: str, pairs: int,
                         kind: str = "lean") -> None:
    if (kind not in ("lean", "reference")
            or attestation.get("schema") != f"lp-{kind}-authorization-result-1"
            or attestation.get("accepted") is not True
            or attestation.get("binding_sha3_256") != approval
            or attestation.get("stage_sha3_256") != stage
            or attestation.get("checked_pairs") != pairs):
        raise ValueError(f"{kind} authorization checker returned an invalid or stale result")


def verify_stage(args) -> dict:
    lean_checker = getattr(args, "lean_checker", None)
    reference_checker = getattr(args, "reference_checker", None)
    if lean_checker and reference_checker:
        raise ValueError("select one authorization checker")
    checker = lean_checker or reference_checker
    checker_kind = "lean" if lean_checker else "reference"
    result = subprocess.run(
        [str(args.tool.resolve()), "verify-model" if checker else "verify", str(args.plan.resolve()), str(args.source.resolve()),
         str(args.stage.resolve()), args.approval],
        check=True, text=True, capture_output=True, timeout=120,
    )
    verified = json.loads(result.stdout)
    if verified.get("schema") != "lp-migration-verification-1" or verified.get("verified") is not True:
        raise ValueError("migration tool did not verify the stage")
    if verified["binding_sha3_256"] != args.approval or Path(verified["stage_directory"]) != args.stage.resolve():
        raise ValueError("verification refers to another migration")
    seal_bytes = read_regular(args.stage / "stage.json")
    if digest(seal_bytes) != verified["stage_sha3_256"]:
        raise ValueError("stage changed since verification")
    if checker:
        evidence = verified.pop("lean_input")
        if (evidence.get("binding_sha3_256") != args.approval
                or evidence.get("stage_sha3_256") != verified["stage_sha3_256"]):
            raise ValueError("checker input is not bound to this approval and stage")
        encoded = encode(evidence)
        checked = subprocess.run([str(checker.resolve())], input=encoded,
                                 capture_output=True, check=True, timeout=120)
        attestation = json.loads(checked.stdout)
        validate_lean_result(attestation, args.approval, verified["stage_sha3_256"],
                             len(verified["checks"]["authorization_decisions"]), checker_kind)
        verified[f"{checker_kind}_authorization"] = {**attestation, "input_sha3_256":digest(encoded)}
    return verified


def export_public(stage: Path, destination: Path, verified: dict) -> Path:
    """Export only MPK/ciphertexts, never authority or recipient secret keys."""
    destination = local_path(destination)
    seal_bytes = read_regular(stage / "stage.json")
    if digest(seal_bytes) != verified["stage_sha3_256"]:
        raise ValueError("stage changed before public export")
    seal = json.loads(seal_bytes)
    selected = [f for f in seal["files"] if f["name"] == "mpk.bin"
                or re.fullmatch(r"ct-[A-Za-z0-9_-]+\.bin",f["name"])]
    if len(selected) != verified["checks"]["plaintexts_verified"] + 1 or sum(f["name"]=="mpk.bin" for f in selected)!=1:
        raise ValueError("unexpected public artifact inventory")
    destination.mkdir(mode=0o700)
    sync_directory(destination.parent)
    for file in selected:
        data = read_regular(stage/file["name"],16*1024*1024)
        if len(data)!=file["bytes"] or digest(data)!=file["sha3_256"]:
            raise ValueError("public artifact changed after verification")
        write_new(destination/file["name"],data)
    write_new(destination/"public-manifest.json",encode({
        "schema":"lp-public-bundle-1","domain_id":verified["checks"]["domain_id"],
        "source_stage_sha3_256":verified["stage_sha3_256"],"files":selected,
    }))
    return destination


def check_read(pointer: Path, key_package: Path, document: str, tool: Path,
               route: str | None = None) -> dict:
    """Audit one explicitly selected, frozen local domain; never try a fallback.

    The private pointer and key-package label are trusted operator metadata, not
    signed credentials. Only a decision/plaintext digest is returned, not data.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", document):
        raise ValueError("invalid document identifier")
    selected = status(pointer)["descriptor"]
    if selected is not None and selected["schema"] == "lp-domain-routes-1":
        if route not in ("legacy", "lp"):
            raise ValueError("an explicit legacy or lp route is required")
        if route not in selected["routes"]:
            # Admission is denied before opening any key or ciphertext. This
            # does not make retained old key/ciphertext copies undecryptable.
            return {"schema":"lp-domain-read-check-1", "route":route,
                    "admitted":False, "accepted":False, "cryptographic_attempts":0,
                    "document":document, "plaintext_sha3_256":None,
                    "reason":"legacy admission closed"}
        selected = selected["routes"][route]
    elif route is not None:
        raise ValueError("explicit route selection requires a migration-mode descriptor")
    if selected is None or selected["kind"] not in ("stock-v15", "lp-v2"):
        raise ValueError("unsupported or absent domain")
    package_path = local_path(key_package)
    package = json.loads(read_regular(package_path))
    if (package.get("schema") != "lp-domain-key-package-1"
            or package.get("domain_id") != selected["domain_id"]
            or package.get("kind") != selected["kind"]):
        raise ValueError("key package belongs to another domain")
    key_name = package.get("file", "")
    if not isinstance(key_name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+\.bin", key_name):
        raise ValueError("invalid key-package filename")
    key_path = package_path.parent/key_name
    if digest(read_regular(key_path, 16*1024*1024)) != package.get("sha3_256"):
        raise ValueError("key package digest mismatch")
    domain = Path(selected["directory"])
    if not domain.is_absolute():
        raise ValueError("domain directory must be absolute")
    manifest = json.loads(read_regular(local_path(domain/"public-manifest.json")))
    if (manifest.get("schema") != "lp-public-bundle-1"
            or manifest.get("domain_id") != selected["domain_id"]):
        raise ValueError("public bundle belongs to another domain")
    prefix = "legacy-" if selected["kind"] == "stock-v15" else ""
    public_key = f"{prefix}mpk.bin"
    ciphertext = f"{prefix}ct-{document}.bin"
    for name in (public_key, ciphertext):
        matches = [item for item in manifest["files"] if item["name"] == name]
        if len(matches) != 1:
            raise ValueError("public artifact missing or duplicated")
        item = matches[0]
        data = read_regular(domain/name, 16*1024*1024)
        if len(data) != item["bytes"] or digest(data) != item["sha3_256"]:
            raise ValueError("public artifact digest mismatch")
        if name == public_key and digest(data) != selected["domain_id"]:
            raise ValueError("public key does not match domain identity")
    # Exactly one cryptographic attempt. A denial is final, even if a different
    # domain has a broader old key or a same-named ciphertext.
    result = subprocess.run([str(tool.resolve()), "probe", str(key_path), str(domain/ciphertext)],
                            check=True, text=True, capture_output=True, timeout=30)
    outcome = json.loads(result.stdout)
    if (outcome.get("schema") != "lp-domain-read-probe-1"
            or type(outcome.get("accepted")) is not bool):
        raise ValueError("invalid domain read-probe result")
    return {"schema":"lp-domain-read-check-1", "domain_id":selected["domain_id"],
            "kind":selected["kind"], "document":document, "cryptographic_attempts":1,
            "route":route, "admitted":True,
            "accepted":outcome["accepted"], "plaintext_sha3_256":outcome["plaintext_sha3_256"]}


def activate_verified(args) -> dict:
    begin = time.perf_counter()
    migration_mode = getattr(args, "migration_mode", None)
    legacy = None
    if migration_mode is not None:
        current = status(args.pointer)
        legacy = current["descriptor"]
        if current["sha3_256"] != args.expect_current:
            raise ValueError("active pointer changed; re-audit before publishing")
        if (legacy is None or legacy["schema"] != "lp-domain-pointer-1"
                or legacy["kind"] != "stock-v15"
                or Path(legacy["directory"]) != args.source.resolve()
                or legacy["domain_id"] != digest(read_regular(args.source / "legacy-mpk.bin", 16*1024*1024))):
            raise ValueError("initial legacy pointer does not match the reviewed source domain")
    verified = verify_stage(args)
    verified_at = time.perf_counter()
    public = export_public(args.stage, args.public, verified)
    exported_at = time.perf_counter()
    new = {"schema":"lp-domain-pointer-1", "kind":"lp-v2",
           "directory":str(public), "domain_id":verified["checks"]["domain_id"],
           "stage_sha3_256":verified["stage_sha3_256"], "binding_sha3_256":args.approval}
    if migration_mode is not None:
        if legacy["domain_id"] == new["domain_id"]:
            raise ValueError("LP activation requires a distinct master-key domain")
        new = mode_descriptor(migration_mode, legacy, new)
    result = publish(args.pointer, args.receipt, args.expect_current, new, verified)
    published_at = time.perf_counter()
    return {**result, "migration_mode":migration_mode,
            "phase_seconds":{"verify":verified_at-begin, "public_export":exported_at-verified_at,
                             "publication":published_at-exported_at}}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    query = commands.add_parser("status")
    query.add_argument("--pointer", type=Path, required=True)
    read = commands.add_parser("check-read")
    for name in ("pointer", "key-package", "tool"):
        read.add_argument(f"--{name}", type=Path, required=True)
    read.add_argument("--document", required=True)
    read.add_argument("--route", choices=("legacy", "lp"), help="Required for a migration-mode descriptor; never inferred from the key")
    activate = commands.add_parser("activate")
    for name in ("tool", "plan", "source", "stage", "public", "pointer", "receipt"):
        activate.add_argument(f"--{name}", type=Path, required=True)
    activate.add_argument("--approval", required=True)
    activate.add_argument("--expect-current", required=True, help="SHA3-256 from status, or absent")
    activate.add_argument("--offline-writes-frozen", action="store_true", required=True)
    activate.add_argument("--recipient-keys-delivered", action="store_true", required=True)
    activate.add_argument("--migration-mode", choices=("compatibility", "strict"),
                          help="Publish explicit dual-domain or LP-only admission; omitted retains the legacy single-pointer interface")
    checkers = activate.add_mutually_exclusive_group()
    checkers.add_argument("--lean-checker", type=Path,
                          help="Require independent Lean authorization checking before public export and activation")
    checkers.add_argument("--reference-checker", type=Path,
                          help="Experimental unverified reference checker; never recorded as Lean verification")
    undo = commands.add_parser("rollback")
    for name in ("pointer", "receipt"):
        undo.add_argument(f"--{name}", type=Path, required=True)
    undo.add_argument("--receipt-sha3", required=True)
    undo.add_argument("--offline-writes-frozen", action="store_true", required=True)
    undo.add_argument("--acknowledge-legacy-authority", action="store_true", required=True)
    args = parser.parse_args()
    if args.command == "status":
        result = status(args.pointer)
    elif args.command == "check-read":
        result = check_read(args.pointer, args.key_package, args.document, args.tool, args.route)
    elif args.command == "rollback":
        result = rollback(args.pointer, args.receipt, args.receipt_sha3)
    else:
        result = activate_verified(args)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"cutover refused or interrupted: {error}; inspect pointer and recovery intent before retrying") from error
