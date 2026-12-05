"""Application-inspired synthetic grants, not collected deployment policies.

The business grant/requirement records below specify expected decisions before
source rendering. The oracle matches these records, never parsed/compiler output.
All scenario and subject weights are experimental choices, not prevalence data.
"""
from copy import deepcopy
from itertools import product

from migration_cases import make_plan

PROFILES = ("collaboration", "tenant-sharing")
MIGRATION_SHAPES = {
    "u8-o9-k1": (1, 1, 1024),
    "u32-o9-k1": (4, 1, 1024),
    "u8-o36-k1": (1, 4, 1024),
    "u32-o36-k1": (4, 4, 1024),
    "u8-o9-m1": (1, 1, 1024 * 1024),
    "u32-o36-m1": (4, 4, 1024 * 1024),
}


def clause_source(clause):
    return " && ".join(f"{d}::{v}" for d, v in clause.items()) or "*"


def source(branches):
    return " || ".join(f"({clause_source(b)})" for b in branches)


def permits(dimensions, requirements, grants):
    """A single grant alternative must satisfy a single resource alternative."""
    orders = {d["name"]: d for d in dimensions}

    def covers(grant, requirement):
        for dimension, value in requirement.items():
            if dimension not in grant:
                return False
            specification = orders[dimension]
            if specification["kind"] == "hierarchy":
                values = specification["attributes"]
                if values.index(grant[dimension]) < values.index(value):
                    return False
            elif grant[dimension] != value:
                return False
        return True

    return any(covers(g, r) for g in grants for r in requirements)


def workload(profile):
    if profile == "collaboration":
        specs = [("SEC", "hierarchy", ["PUBLIC", "INTERNAL", "CONFIDENTIAL"]),
                 ("DPT", "anarchy", ["ENG", "FIN", "LEGAL"]),
                 ("REGION", "anarchy", ["EU", "US"]),
                 ("PROJECT", "anarchy", ["ALPHA", "BETA"])]
        story = "Shared clearance data, separately approved departments/projects, and region-bound collaborations."
    elif profile == "tenant-sharing":
        specs = [("TIER", "hierarchy", ["READER", "WRITER"]),
                 ("TENANT", "anarchy", ["A", "B", "C", "D"]),
                 ("RESOURCE", "anarchy", ["DOCS", "LEDGER", "REPORTS"]),
                 ("REGION", "anarchy", ["EU", "US"])]
        story = "Tier-wide shared documents and separately approved tenant/resource/region combinations."
    else:
        raise ValueError("unknown application profile")
    dimensions = [dict(name=n, kind=k, attributes=v) for n, k, v in specs]
    (h, _, hv), (a, _, av), (b, _, bv), (c, _, cv) = specs
    middle = hv[1]
    grants = [
        [{h: hv[0]}], [{h: middle, a: av[0]}], [{h: hv[-1], b: bv[0]}],
        [{h: hv[-1], c: cv[1]}], [{h: middle, a: av[1], b: bv[1]}],
        [{h: hv[-1], a: av[2], c: cv[0]}],
        [{h: middle, a: av[0], b: bv[0], c: cv[0]}],
        [{h: hv[-1], a: av[1], b: bv[1], c: cv[1]}],
        [{h: middle, a: av[0]}, {h: hv[-1], a: av[1]}],
        [{h: middle, a: av[0], b: bv[0]}, {h: hv[-1], a: av[1], c: cv[1]}],
        [{a: av[0]}, {a: av[0], b: bv[0]}],
        [{a: av[0], b: bv[0], c: cv[0]}, {a: av[1], b: bv[1], c: cv[1]}],
        [{h: middle, a: x, b: y} for x, y in product(av[:2], bv[:2])],
        [{h: hv[-1], a: x, b: y, c: z} for x, y, z in product(av, bv[:2], cv)],
        [{h: middle, a: av[1], b: bv[0], c: cv[1]}],
        [{h: hv[-1], a: x, c: z} for x, z in product(av, cv)],
    ]
    users = []
    for i, branches in enumerate(grants):
        users.append({"id": f"u{i:02d}", "source": source(branches), "grants": branches,
                      "group": "complete" if all(len(g) == 4 for g in branches) else "partial",
                      "branches": len(branches)})
    # Factorized sources exercise distribution rather than only prewritten DNF.
    users[12]["source"] = f"{h}::{middle} && ({a}::{av[0]} || {a}::{av[1]}) && ({b}::{bv[0]} || {b}::{bv[1]})"
    users[13]["source"] = f"{h}::{hv[-1]} && (" + " || ".join(f"{a}::{x}" for x in av) + f") && ({b}::{bv[0]} || {b}::{bv[1]}) && ({c}::{cv[0]} || {c}::{cv[1]})"
    users[14]["source"] = f"{h}::{hv[0]} && " + users[14]["source"]
    users[15]["source"] = f"{h}::{hv[-1]} && (" + " || ".join(f"{a}::{x}" for x in av) + f") && ({c}::{cv[0]} || {c}::{cv[1]})"

    requirements = [[{}]]
    requirements += [[{d["name"]: value}] for d in dimensions for value in d["attributes"]]
    requirements += [
        [{a: av[0], b: bv[0]}, {a: av[1], c: cv[1]}],
        [{h: hv[0]}, {h: hv[-1], a: av[0]}],
        [{a: av[0]}, {a: av[0], c: cv[0]}],
        [{a: av[0], b: x} for x in bv],
    ]
    requirements += [[{h: level, a: x, b: y, c: z}]
                     for level, x, y, z in product(hv, av, bv, cv)]
    documents = [{"id": f"o{i:02d}", "source": source(branches),
                  "requirements": branches, "branches": len(branches)}
                 for i, branches in enumerate(requirements[:32])]
    pairs = [{"ciphertext": d["id"], "key": u["id"],
              "specification": permits(dimensions, d["requirements"], u["grants"])}
             for d in documents for u in users]
    return {"schema": "lp-review-policy-workload-1", "profile": profile,
            "synthetic": True, "description": story,
            "limits": "Authored grant records; no measured administrator intent or production distribution.",
            "dimensions": dimensions, "users": users, "documents": documents,
            "expected": pairs, "payload_bytes": 1024}


def migration_plan(base, mode, relation, shape):
    """Scale the fixed reviewed Boolean fixture; copies are not new semantics."""
    user_copies, document_copies, payload_bytes = MIGRATION_SHAPES[shape]
    original = make_plan(base, mode, "boolean", relation)
    plan = deepcopy(original)
    plan["users"], plan["documents"] = [], []
    for copy in range(user_copies):
        for original_user in original["users"]:
            user = deepcopy(original_user)
            user["id"] = f"{original_user['id']}-{copy}"
            user["old_key"] = f"legacy-usk-{user['id']}.bin"
            plan["users"].append(user)
    for copy in range(document_copies):
        for original_document in original["documents"]:
            document = deepcopy(original_document)
            document["id"] = f"{original_document['id']}-{copy}"
            document["old_ciphertext"] = f"legacy-ct-{document['id']}.bin"
            document["decryptor"] = f"{original_document['decryptor']}-0"
            document["allowed_users"] = [f"{u}-{j}" for u in original_document["allowed_users"]
                                         for j in range(user_copies)]
            plan["documents"].append(document)
    plan["source_snapshot"] = f"synthetic-controlled-{shape}"
    plan["review_note"] = "Scaled copies of the authored Boolean fixture; performance workload, not independent security samples."
    return plan, payload_bytes
