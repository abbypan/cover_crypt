"""Regression tests for the retained main-text semantic artifact pipeline."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import artifact_manifest
import evaluation_report
import run_full_cost_evaluation


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmark-results"
FIELDS = (
    "scenario", "variant", "baseline_ref", "enc_ap", "user_ap",
    "implementation_user_ap", "y_relation", "user_rights",
    "ciphertext_rights_hex", "decryption_result",
)


class SemanticArtifactTests(unittest.TestCase):
    def report(self, mode: str, *, semantic_schema=False, corrupt_lp=False):
        # Temporary files are test fixtures, never retained benchmark runs.
        with tempfile.TemporaryDirectory(prefix="lp-artifact-test-") as folder:
            temporary = Path(folder)
            inputs = {}
            for variant in ("covercrypt", "lp-covercrypt"):
                source = RESULTS / f"{mode}-{variant}.csv"
                if semantic_schema or (corrupt_lp and variant == "lp-covercrypt"):
                    with source.open(newline="") as stream:
                        rows = list(csv.DictReader(stream))
                    if corrupt_lp and variant == "lp-covercrypt":
                        rows[0]["decryption_result"] = (
                            "failure" if rows[0]["decryption_result"] == "success" else "success"
                        )
                    source = temporary / f"{variant}.csv"
                    with source.open("w", newline="") as stream:
                        writer = csv.DictWriter(stream, fieldnames=FIELDS, extrasaction="ignore")
                        writer.writeheader()
                        writer.writerows(rows)
                inputs[variant] = source
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "benches/evaluation_report.py"),
                 "--scenario", mode, "--covercrypt", str(inputs["covercrypt"]),
                 "--lp", str(inputs["lp-covercrypt"]),
                 "--merged", str(temporary / "pairs.csv"),
                 "--output", str(temporary / "summary.json"),
                 "--environment-from-summary", str(RESULTS / f"{mode}-summary.json")],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
            if corrupt_lp:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("disagrees with the independent oracle", result.stderr)
                return None
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            with (temporary / "pairs.csv").open(newline="") as stream:
                columns = csv.DictReader(stream).fieldnames
            self.assertFalse(any("_ns" in name or "bytes" in name for name in columns))
            self.assertNotIn("compiled_policy_and_sizes", summary)
            self.assertEqual(summary["measurement_kind"], "authorization-only")
            self.assertEqual(summary["oracle_relative_enforcement"]["covercrypt"]["false_positive"], 1442)
            self.assertEqual(summary["oracle_relative_enforcement"]["lp"]["false_positive"], 0)
            self.assertEqual(summary["v15_native_sensitivity"]["pairs"], 1225)
            self.assertEqual(summary["different_y"]["TN_FP"], {"pairs": 1442})
            return summary

    def test_historical_and_semantic_schemas_agree(self):
        for mode in ("classic", "hybridized"):
            with self.subTest(mode=mode):
                historical = self.report(mode)
                current = self.report(mode, semantic_schema=True)
                self.assertEqual(historical, current)
                self.assertEqual(current, json.loads((RESULTS / f"{mode}-summary.json").read_text()))

    def test_incorrect_lp_decision_is_rejected(self):
        self.report("classic", corrupt_lp=True)

    def test_manifest_covers_only_retained_shared_results(self):
        files = artifact_manifest.unified_result_files(RESULTS)
        self.assertEqual(len(files), 15)
        self.assertTrue(all(path.is_file() for path in files))
        self.assertFalse(any(path.name.startswith(("timing-", "compiler-scaling")) for path in files))
        manifest = json.loads((RESULTS / "evaluation-artifact-manifest.json").read_text())
        self.assertEqual({entry["path"] for entry in manifest["files"]},
                         {str(path.relative_to(ROOT)) for path in files})

    def test_full_cost_snapshot_inputs_exist(self):
        self.assertTrue(all(path.is_file() for path in run_full_cost_evaluation.source_paths()))

    def test_omission_oracle_remains_independent(self):
        self.assertFalse(evaluation_report.specification_allows("DPT::DEV", "SEC::MED"))
        self.assertTrue(evaluation_report.specification_allows("DPT::DEV", "SEC::MED && DPT::$"))


if __name__ == "__main__":
    unittest.main()
