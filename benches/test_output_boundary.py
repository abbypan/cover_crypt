import unittest

from run_output_boundary import LAYOUTS, WIRE, RUST_WIRE, dimensions, source, wire_validation


class OutputBoundaryDesignTests(unittest.TestCase):
    def test_exact_layout_sizes(self):
        for count, layout in LAYOUTS.items():
            actual = 1
            for size in layout:
                self.assertLessEqual(size, 8)
                actual *= size + 2
            self.assertEqual(actual, count)
            self.assertLessEqual(len(layout), 5)

    def test_fixed_authority_branches(self):
        ds = dimensions((6, 6, 6, 6))
        for shape in ("sparse", "universal"):
            for count in (1, 16, 64, 65):
                expression = source(ds, shape, count)
                self.assertEqual(expression.count(" || ") + 1, count)
                self.assertEqual(len(set(expression.split(" || "))), 1)

    @unittest.skipUnless(WIRE.exists() and RUST_WIRE.exists(), "build wire probes first")
    def test_production_and_candidate_bindings(self):
        report = wire_validation()
        self.assertEqual(report["summary"]["correct_bindings_accepted"], 64)
        self.assertEqual(report["summary"]["wrong_bindings_rejected"], 4032)
        self.assertEqual(report["summary"]["registry_permutations_accepted"], 384)
        self.assertEqual(report["summary"]["malformed_rejected"], 12)


if __name__ == "__main__":
    unittest.main()
