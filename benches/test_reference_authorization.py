import unittest
from copy import deepcopy

from reference_authorization import check, branches, generators
from run_rewrite_validation import enumerate_policies, oracle, resolved
from run_migration_validation import control


class ReferenceCheckerTests(unittest.TestCase):
    def fixture(self):
        return {"schema":"lp-lean-authorization-input-1","binding_sha3_256":"a"*64,
                "stage_sha3_256":"b"*64,"dimensions":[{"hierarchy":True,"attributes":2},
                {"hierarchy":False,"attributes":2}],"users":[{"id":"u","issued":True,
                "policy":{"op":"atom","dimension":1,"value":1}}],"objects":[{"id":"o",
                "policy":{"op":"atom","dimension":1,"value":1}}],
                "target":[[True]],"observed":[[True]],"old":[[True]],"relation":"reduce"}

    def test_valid_and_distinct_attestation(self):
        result = check(self.fixture())
        self.assertEqual(result["schema"], "lp-reference-authorization-result-1")
        control.validate_lean_result(result,"a"*64,"b"*64,1,"reference")
        with self.assertRaises(ValueError):
            control.validate_lean_result(result,"a"*64,"b"*64,1)

    def test_full_bounded_validity(self):
        ds = [(True,2),(False,2)]
        for expression in enumerate_policies():
            try:
                generators(branches(resolved(expression),ds),ds)
                actual = True
            except ValueError:
                actual = False
            self.assertEqual(actual,oracle(expression)["valid"])

    def test_correlated_target_rejected(self):
        data = self.fixture()
        data["target"] = data["observed"] = [[False]]
        with self.assertRaisesRegex(ValueError,"source contract"):
            check(data)

    def test_observation_and_relation(self):
        for key,value in [("observed",[[False]]),("old",[[False]]),("relation","unknown")]:
            data = self.fixture()
            data[key] = value
            with self.assertRaises(ValueError):
                check(data)

    def test_unissued_and_invalid_hidden_branch(self):
        data = self.fixture()
        data["users"][0]["issued"] = False
        with self.assertRaises(ValueError):
            check(data)
        data["target"] = data["observed"] = [[False]]
        self.assertTrue(check(data)["accepted"])
        data = self.fixture()
        a = data["users"][0]["policy"]
        data["users"][0]["policy"] = {"op":"or","left":deepcopy(a),"right":{
            "op":"and","left":deepcopy(a),"right":{"op":"atom","dimension":1,"value":2}}}
        with self.assertRaisesRegex(ValueError,"incomparable"):
            check(data)

    def test_bounds_and_types(self):
        for key,value in [("target",[[1]]),("target",[]),("dimensions",[]),
                          ("binding_sha3_256","short"),("users",[])]:
            data = self.fixture()
            data[key] = value
            with self.assertRaises(ValueError):
                check(data)


if __name__ == "__main__":
    unittest.main()
