"""Guardrails for paired migration-mode accounting and authored expectations."""
import copy
import json
import unittest
from pathlib import Path

from migration_modes_report import differences, summarize, validate_pair
from review_cases import migration_plan
from run_migration_modes import expected_old, plaintext_digest


def valid_pair():
    base = json.loads((Path(__file__).resolve().parents[1]/"migration/plan-example.json").read_text())
    plan,size = migration_plan(base,"classic","reduce","u8-o9-k1")
    decisions = [{"user":u["id"],"document":d["id"],"expected":u["id"] in d["allowed_users"],
                  "accepted":u["id"] in d["allowed_users"],"old_key_opens_new":False,
                  "new_key_opens_old":False if u["target_policy"] is not None else None}
                 for u in plan["users"] for d in plan["documents"]]
    modes = []
    for mode in ("compatibility","strict"):
        rows = [{"route":route,"user":u["id"],"document":d["id"],"expected":accepted,"accepted":accepted}
                for route in ("legacy","lp") for u in plan["users"] for d in plan["documents"]
                for accepted in [(expected_old(u["id"],d["id"]) and mode == "compatibility"
                                  if route == "legacy" else u["id"] in d["allowed_users"])]]
        modes.append({"migration_mode":mode,"activation":{"activated":True,"migration_mode":mode},
            "active_configuration":{"migration_mode":mode,"routes":{
                "lp":{"domain_id":"new"},**({"legacy":{"domain_id":"old"}} if mode == "compatibility" else {})}},
            "witnesses":{"lp-low-0":{"accepted":True,"cryptographic_attempts":1},
                         "legacy-development-0":{"accepted":mode == "compatibility","cryptographic_attempts":int(mode == "compatibility")},
                         "lp-development-0":{"accepted":False,"cryptographic_attempts":1}},
            "offline_legacy_witness":{"accepted":True},"exact_legacy_pointer_rollback":True,
            "seconds":{"activate":3.0,"workflow_accounted":6.0},
            "storage":{"lp_public_bytes":100,"legacy_public_bytes":90,
                       "admitted_public_bytes":190 if mode == "compatibility" else 100,"retained_material_bytes":1000},
            "matrix":{"rows":rows,"lp_accepts":34,"legacy_accepts":60 if mode == "compatibility" else 0,
                      "combined_accepts":60 if mode == "compatibility" else 34},
            "negative_checks":[{"case":case,"rejected":True,"pointer_unchanged":True}
                               for case in ("--approval","--expect-current","tampered-stage")]})
    return {"shape":"u8-o9-k1","encryption_mode":"classic","target_relation":"reduce","batch":1,
            "warmup":False,"mode_order":["compatibility","strict"],"users":8,"objects":9,"payload_bytes":size,
            "inspection":{"target_relation":{"old_accepts":60,"target_accepts":34,"added":0}},
            "stage":{"complete":True,"checks":{"domain_id":"new","plaintexts_verified":9,"authorization_decisions":decisions}},
            "common_seconds":{"inspect":1.0,"stage":2.0},"modes":modes}


class MigrationModesTests(unittest.TestCase):
    def test_independent_legacy_expectations(self):
        self.assertTrue(expected_old("alice-3","development-2"))
        self.assertFalse(expected_old("bob-1","high-0"))
        self.assertTrue(expected_old("broadcast_only-0","marketing-3"))

    def test_plaintext_digest_is_payload_specific(self):
        self.assertEqual(plaintext_digest("development-0",1024),plaintext_digest("development-0",1024))
        self.assertNotEqual(plaintext_digest("development-0",1024),plaintext_digest("development-0",1025))

    def test_valid_comparison_keeps_semantic_axes_separate(self):
        self.assertEqual(validate_pair(valid_pair()),("u8-o9-k1","classic","reduce",1))

    def test_mutated_evidence_rejected(self):
        mutations = [
            lambda r:r.update(mode_order=["strict","compatibility"]),
            lambda r:r["modes"][1]["witnesses"]["legacy-development-0"].update(accepted=True),
            lambda r:r["modes"][0]["witnesses"]["lp-development-0"].update(cryptographic_attempts=2),
            lambda r:r["modes"][1]["offline_legacy_witness"].update(accepted=False),
            lambda r:r["modes"][1]["seconds"].update(workflow_accounted=10),
            lambda r:r["modes"][1]["storage"].update(retained_material_bytes=500),
            lambda r:r["modes"][1]["storage"].update(admitted_public_bytes=190),
            lambda r:r["modes"][1]["matrix"].update(combined_accepts=60),
            lambda r:r["modes"][0]["matrix"]["rows"].pop(),
            lambda r:r["modes"][0]["negative_checks"].pop(),
            lambda r:r["modes"][0]["active_configuration"]["routes"]["lp"].update(domain_id="other"),
            lambda r:r["stage"]["checks"]["authorization_decisions"].pop(),
        ]
        for mutate in mutations:
            raw = copy.deepcopy(valid_pair())
            mutate(raw)
            with self.subTest(mutation=mutate), self.assertRaises(ValueError):
                validate_pair(raw)

    def test_signed_differences_are_not_absolute_speedups(self):
        result = differences([-0.1,0.1])
        self.assertEqual(result["mean"],0)
        self.assertGreater(result["stdev"],0)
        for values in ([],[float("nan")],[float("inf")]):
            with self.assertRaises(ValueError):
                differences(values)

    def test_incomplete_run_rejected(self):
        with self.assertRaises(ValueError):
            summarize({"status":"running"})


if __name__ == "__main__":
    unittest.main()
