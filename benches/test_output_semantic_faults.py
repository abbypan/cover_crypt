from copy import deepcopy
import unittest

from run_output_semantic_faults import output_delta, verify_trial


class OutputSemanticFaultTests(unittest.TestCase):
    def packets(self):
        original = {"role": "key", "dimensions": [{"name": "DPT", "hierarchy": False,
                    "attributes": 2, "attribute_ids": [1, 2, 0]}],
                    "policy": {"op": "atom", "dimension": 0, "value": 1},
                    "encoded_rights": [[], [1]]}
        mutant = deepcopy(original)
        mutant["encoded_rights"] = [[]]
        return original, mutant

    def observations(self):
        original = {"issued": True, "encapsulated": True, "decrypts": True,
                    "attestations": [{"accepted": True}, {"accepted": True}]}
        unchecked = {"issued": True, "encapsulated": True, "decrypts": False}
        checked = {"issued": False, "msk_unchanged": True, "error": "output checker rejected"}
        return original, unchecked, checked, deepcopy(original)

    def test_source_and_registry_stay_bound(self):
        original, mutant = self.packets()
        self.assertEqual(output_delta(original, mutant), {"added": [], "removed": [(1,)]})
        for field, replacement in (("policy", {"op": "broadcast"}),
                                   ("dimensions", []), ("role", "ciphertext")):
            changed = deepcopy(mutant)
            changed[field] = replacement
            with self.assertRaises(AssertionError):
                output_delta(original, changed)

    def test_requires_an_effective_fault_and_correct_original(self):
        original, mutant = self.packets()
        with self.assertRaises(AssertionError):
            output_delta(original, original)
        with self.assertRaises(AssertionError):
            output_delta(mutant, original)

    def test_positive_controls_and_refusal(self):
        verify_trial(*self.observations(), True)
        original, unchecked, checked, neutral = self.observations()
        original["decrypts"], unchecked["decrypts"] = False, True
        verify_trial(original, unchecked, checked, neutral, False)
        for index, field, value in ((0, "attestations", []), (1, "decrypts", True),
                                    (2, "issued", True), (2, "msk_unchanged", False),
                                    (2, "encapsulated", True), (2, "error", "compiler failed"),
                                    (3, "decrypts", False)):
            rows = list(self.observations())
            rows[index][field] = value
            with self.assertRaises(AssertionError):
                verify_trial(*rows, True)


if __name__ == "__main__":
    unittest.main()
