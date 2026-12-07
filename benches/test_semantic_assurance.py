"""Input/result binding regression tests for the optional verified gate."""
import copy
import unittest

from run_migration_validation import control


class CheckedGateTests(unittest.TestCase):
    def setUp(self):
        self.good = {"schema":"lp-lean-authorization-result-1","accepted":True,
                     "binding_sha3_256":"a"*64,"stage_sha3_256":"b"*64,"checked_pairs":72}

    def test_current_binding(self):
        control.validate_lean_result(self.good,"a"*64,"b"*64,72)

    def test_changed_approval_candidate_and_inventory(self):
        for field,value in (("binding_sha3_256","c"*64),("stage_sha3_256","c"*64),
                            ("checked_pairs",71),("accepted",False),("schema","other")):
            changed = copy.deepcopy(self.good)
            changed[field] = value
            with self.subTest(field=field),self.assertRaises(ValueError):
                control.validate_lean_result(changed,"a"*64,"b"*64,72)

    def test_cached_success_is_not_candidate_verification(self):
        stale = {**self.good,"stage_sha3_256":"c"*64}
        self.assertTrue(stale["accepted"])
        with self.assertRaises(ValueError):
            control.validate_lean_result(stale,"a"*64,"b"*64,72)


if __name__=="__main__":
    unittest.main()
