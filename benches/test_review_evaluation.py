"""Regression checks for independent inputs and B/C report guardrails."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from review_cases import MIGRATION_SHAPES, PROFILES, migration_plan, permits, workload
from review_report import summarize, write_report


class ReviewTests(unittest.TestCase):
    def test_workload_dimensions_and_complete_matrix(self):
        for profile in PROFILES:
            w = workload(profile)
            self.assertEqual((len(w["dimensions"]), len(w["users"]), len(w["documents"])), (4, 16, 32))
            self.assertEqual(len(w["expected"]), 512)
            self.assertEqual(len({(p["key"], p["ciphertext"]) for p in w["expected"]}), 512)
            self.assertEqual(len({u["source"] for u in w["users"]}), 16)
            self.assertGreaterEqual(max(u["branches"] for u in w["users"]), 12)
            self.assertTrue(all("$" not in u["source"] for u in w["users"]))
            self.assertTrue(any("||" in d["source"] for d in w["documents"]))
            self.assertTrue(any(p["specification"] for p in w["expected"]))
            self.assertTrue(any(not p["specification"] for p in w["expected"]))

    def test_omission_hierarchy_and_no_cross_branch_borrowing(self):
        dims = workload("collaboration")["dimensions"]
        self.assertFalse(permits(dims, [{"DPT":"ENG"}], [{"SEC":"CONFIDENTIAL"}]))
        self.assertTrue(permits(dims, [{"SEC":"PUBLIC"}], [{"SEC":"CONFIDENTIAL"}]))
        self.assertFalse(permits(dims, [{"DPT":"ENG", "REGION":"US"}],
                                 [{"DPT":"ENG", "REGION":"EU"}, {"DPT":"FIN", "REGION":"US"}]))
        self.assertTrue(permits(dims, [{}], [{"SEC":"PUBLIC"}]))

    def test_scaled_plans_keep_independent_matrix_and_limits(self):
        base = json.loads((Path(__file__).resolve().parents[1] / "migration/plan-example.json").read_text())
        for shape, (uc, dc, size) in MIGRATION_SHAPES.items():
            for relation, count in (("preserve", 60), ("reduce", 34)):
                p, actual_size = migration_plan(base, "classic", relation, shape)
                self.assertEqual((len(p["users"]), len(p["documents"]), actual_size), (8 * uc, 9 * dc, size))
                self.assertEqual(sum(len(d["allowed_users"]) for d in p["documents"]), count * uc * dc)
                ids = {u["id"] for u in p["users"]}
                self.assertEqual(len(ids), len(p["users"]))
                self.assertTrue(all(d["decryptor"] in ids and set(d["allowed_users"]) <= ids for d in p["documents"]))
                self.assertLess(len(p["documents"]) * size, 64 * 1024 * 1024)

    def test_report_rejects_incomplete_experiment(self):
        with self.assertRaises(ValueError):
            summarize({"status":"running"})
        with self.assertRaises(ValueError):
            summarize({"status":"complete", "policies":[], "migration":[]})

    def test_report_resolves_relative_cli_path(self):
        run = {"arguments":{"prefix":"test"}, "design":{"boundaries":"", "limits":""},
               "source_archive":{"path":"test-source.tar.gz"}, "workloads":{},
               "policies":[], "migration":[]}
        seen = []

        def absolute_entry(path):
            self.assertTrue(path.is_absolute(), str(path))
            seen.append(path)
            return {"path":str(path)}

        with tempfile.TemporaryDirectory(prefix="lp-review-report-test-") as folder:
            run_path = Path(folder) / "test-run.json"
            run_path.write_text(json.dumps(run))
            with patch("review_report.summarize", return_value={"policies":[], "migration":[]}), \
                    patch("review_report.entry", side_effect=absolute_entry):
                write_report(os.path.relpath(run_path))
            self.assertEqual(seen[0], run_path.resolve())
            self.assertEqual(len(seen), 5)
            self.assertTrue((Path(folder) / "test-manifest.json").is_file())


if __name__ == "__main__":
    unittest.main()
