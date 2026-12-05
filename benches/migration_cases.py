"""Reviewed finite migration cases; expected matrices never invoke a compiler.

The lists below are explicit test specifications, not permissions inferred from
the implementation under test. Names refer only to synthetic fixture subjects.
"""
from copy import deepcopy

MAXIMA = "SEC::$ && DPT::$ && CTR::$"
DOCUMENTS = ("development", "low", "high", "boolean", "broadcast", "fr", "en", "marketing", "joint")
ALLOWED = {
    "preserve": {
        "alice": ("development", "low", "boolean", "broadcast", "fr", "marketing", "joint"),
        "bob": ("development", "low", "boolean", "broadcast", "fr", "joint"),
        "admin": DOCUMENTS,
        "retired": ("low", "high", "boolean", "broadcast", "en", "marketing"),
        "branches": DOCUMENTS,
        "overlap": ("development", "low", "high", "boolean", "broadcast", "fr", "en", "joint"),
        "broadcast_only": DOCUMENTS,
        "repeated": ("development", "low", "boolean", "broadcast", "fr", "joint"),
    },
    "reduce": {
        "alice": ("low", "broadcast", "fr"),
        "bob": ("development", "low", "boolean", "broadcast", "fr", "joint"),
        "admin": DOCUMENTS,
        "retired": (),
        "branches": ("development", "low", "high", "boolean", "broadcast"),
        "overlap": ("development", "boolean", "broadcast", "fr"),
        "broadcast_only": ("broadcast",),
        "repeated": ("development", "low", "boolean", "broadcast", "fr", "joint"),
    },
}
EXPECTED_COUNTS = {
    ("reference", "preserve"): (17, 17),
    ("reference", "reduce"): (17, 11),
    ("boolean", "preserve"): (60, 60),
    ("boolean", "reduce"): (60, 34),
}


def make_plan(base, mode, profile, relation):
    if profile not in ("reference", "boolean") or relation not in ALLOWED:
        raise ValueError("unknown migration case")
    plan = deepcopy(base)
    plan.update(mode=mode, target_relation=relation,
                source_snapshot=f"synthetic-native-v15-{profile}",
                review_note=f"Reviewed synthetic {profile} {relation} matrix; not real deployment approval.")
    if profile == "boolean":
        policies = {
            "branches": "DPT::DEV || SEC::HIG",
            "overlap": "DPT::DEV || (DPT::DEV && CTR::FR)",
            "broadcast_only": "*",
            "repeated": "SEC::LOW && SEC::MED && DPT::DEV && CTR::FR",
        }
        for user, source in policies.items():
            plan["users"].append({"id":user,"old_key":f"legacy-usk-{user}.bin",
                "source_policy":source,"target_policy":source,
                "review_note":"Exercise branch omission, overlap, broadcast, or repeated hierarchy."})
        for document, policy in (("fr", "CTR::FR"), ("en", "CTR::EN"),
                                 ("marketing", "DPT::MKG"),
                                 ("joint", "SEC::MED && DPT::DEV && CTR::FR")):
            plan["documents"].append({"id":document,"old_ciphertext":f"legacy-ct-{document}.bin",
                "decryptor":"admin","source_policy":policy,"target_policy":policy,
                "allowed_users":[],"review_note":"Reviewed dimension-local or joint requirement."})
    preserve = {
        "alice":"SEC::MED && CTR::FR && DPT::$",
        "admin":MAXIMA,
        "branches":"(DPT::DEV && SEC::$ && CTR::$) || (SEC::HIG && DPT::$ && CTR::$)",
        "overlap":"DPT::DEV && SEC::$ && CTR::$",
        "broadcast_only":MAXIMA,
        "repeated":"SEC::MED && DPT::DEV && CTR::FR",
    }
    for user in plan["users"]:
        if relation == "preserve":
            user["target_policy"] = preserve.get(user["id"], user["source_policy"])
        elif user["id"] == "repeated":
            user["target_policy"] = "SEC::MED && DPT::DEV && CTR::FR"
        user["review_note"] = f"Reviewed {relation} target for synthetic user {user['id']}."
    for document in plan["documents"]:
        document["allowed_users"] = [u["id"] for u in plan["users"]
                                      if document["id"] in ALLOWED[relation][u["id"]]]
        document["review_note"] = f"Independent {relation} decision list for {document['id']}."
    return plan
