#!/usr/bin/env python3
"""Unverified, independent occurrence-based migration checker for comparison.

Consumes the existing resolved-tree wire format, not Rust/Lean compilation.
This is an experimental reference, not a machine-verified decision procedure.
"""
import json
import sys
from itertools import product


def require(condition, message):
    if not condition:
        raise ValueError(message)


def natural(value, low, high):
    return type(value) is int and low <= value <= high


def branches(tree, dimensions, depth=128):
    require(depth > 0 and isinstance(tree, dict), "invalid expression/depth")
    op = tree.get("op")
    if op == "broadcast":
        return [()]
    if op == "atom":
        d, v = tree.get("dimension"), tree.get("value")
        require(natural(d, 0, len(dimensions)-1), "unresolved dimension")
        require(natural(v, 1, dimensions[d][1]+1), "unresolved attribute value")
        return [((d, v),)]
    require(op in ("and", "or"), "unknown expression operator")
    left = branches(tree.get("left"), dimensions, depth-1)
    right = branches(tree.get("right"), dimensions, depth-1)
    count = len(left)+len(right) if op == "or" else len(left)*len(right)
    require(count <= 64, "policy exceeds branch budget")
    return left+right if op == "or" else [a+b for a, b in product(left, right)]


def below(x, y, dimension):
    hierarchy, size = dimension
    return x == 0 or y == size+1 or x == y or (hierarchy and 0 < x <= y <= size)


def generators(raw, dimensions):
    result = []
    for branch in raw:
        values = []
        for d, spec in enumerate(dimensions):
            occurrences = [v for dimension, v in branch if dimension == d]
            require(all(below(a, b, spec) or below(b, a, spec)
                        for a, b in product(occurrences, repeat=2)), "incomparable occurrences")
            candidates = [v for v in occurrences if all(below(a, v, spec) for a in occurrences)]
            values.append(candidates[0] if occurrences else 0)
        result.append(tuple(values))
    return result


def matrix(value, users, objects):
    require(isinstance(value, list) and len(value) == users, "incomplete user matrix")
    require(all(isinstance(row, list) and len(row) == objects
                and all(type(b) is bool for b in row) for row in value), "invalid object matrix")
    return value


def check(data):
    require(data.get("schema") == "lp-lean-authorization-input-1", "unsupported checker schema")
    binding, stage = data.get("binding_sha3_256"), data.get("stage_sha3_256")
    require(all(isinstance(s, str) and len(s) == 64 for s in (binding, stage)), "missing material binding")
    ds = data.get("dimensions")
    require(isinstance(ds, list) and 1 <= len(ds) <= 5, "unsupported dimension count")
    dimensions = []
    for d in ds:
        require(type(d.get("hierarchy")) is bool and natural(d.get("attributes"), 1, 8),
                "unsupported dimension")
        dimensions.append((d["hierarchy"], d["attributes"]))
    users, objects = data.get("users"), data.get("objects")
    for entries in (users, objects):
        require(isinstance(entries, list) and 1 <= len(entries) <= 64, "unsupported inventory size")
        identifiers = [e.get("id") for e in entries]
        require(all(isinstance(i, str) and i for i in identifiers), "empty inventory identifier")
        require(len(set(identifiers)) == len(identifiers), "duplicate inventory identifier")
    key_branches = [branches(u.get("policy"), dimensions) for u in users]
    ct = [generators(branches(o.get("policy"), dimensions), dimensions) for o in objects]
    relation = data.get("relation")
    require(relation in ("preserve", "reduce"), "unknown target relation")
    target, observed, old = [matrix(data.get(k), len(users), len(objects))
                             for k in ("target", "observed", "old")]
    for i, user in enumerate(users):
        require(type(user.get("issued")) is bool, "invalid issuance flag")
        keys = generators(key_branches[i], dimensions) if user["issued"] else []
        for j, requirements in enumerate(ct):
            decision = any(all(below(p, e, spec) for p, e, spec in zip(req, key, dimensions))
                           for req, key in product(requirements, keys))
            require(decision == target[i][j], "source contract does not match approved target")
            require(observed[i][j] == target[i][j], "decryption differs from target")
            require(not target[i][j] or old[i][j], "target adds unapproved authority")
            require(relation != "preserve" or target[i][j] == old[i][j], "preservation loses authority")
    return {"schema":"lp-reference-authorization-result-1", "accepted":True,
            "binding_sha3_256":binding, "stage_sha3_256":stage,
            "checked_pairs":len(users)*len(objects)}


if __name__ == "__main__":
    try:
        print(json.dumps(check(json.load(sys.stdin))))
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        print(f"reference authorization check refused: {error}", file=sys.stderr)
        sys.exit(2)
