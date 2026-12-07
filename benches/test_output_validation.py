from copy import deepcopy
import json
import subprocess
import unittest

from run_output_validation import CHECKER, check_many, leb128, expected


@unittest.skipUnless(CHECKER.exists(), "build the Lean output checker first")
class OutputValidationTests(unittest.TestCase):
    def packet(self):
        return {"schema":"lp-compiled-output-1","role":"key","dimensions":[{
            "name":"DPT","hierarchy":False,"attributes":2,"attribute_ids":[128,300,0]}],
            "policy":{"op":"atom","dimension":0,"value":1},
            "encoded_rights":[[],leb128(128)]}

    def rejected(self,p):
        result = subprocess.run([str(CHECKER)],input=json.dumps([p]),text=True,capture_output=True,timeout=10)
        return result.returncode != 0 or not json.loads(result.stdout)[0]["accepted"]

    def test_exact_and_multibyte(self):
        p = self.packet()
        self.assertTrue(check_many([p])[0]["accepted"])
        self.assertEqual(expected(p)[0],{(),tuple(leb128(128))})
        p["request_id"] = "test binding"
        self.assertEqual(check_many([p])[0]["request_id"],"test binding")

    def test_extra_and_missing(self):
        for rights in ([],[[]],[leb128(128)],[[],leb128(128),leb128(300)]):
            p = self.packet(); p["encoded_rights"] = rights
            self.assertTrue(self.rejected(p))

    def test_ciphertext_minimality(self):
        p = self.packet(); p["role"] = "ciphertext"; p["encoded_rights"] = [leb128(128)]
        self.assertTrue(check_many([p])[0]["accepted"])
        p["policy"] = {"op":"or","left":p["policy"],"right":{"op":"broadcast"}}
        self.assertTrue(self.rejected(p))
        p["encoded_rights"] = [[]]
        self.assertTrue(check_many([p])[0]["accepted"])

    def test_malformed_bytes(self):
        for bad in ([128],[128,0],[256],[0,0],[172,2,128,1],leb128(129),
                    leb128(128)+leb128(300),[255]*9+[2],[255]*10+[0]):
            p = self.packet(); p["encoded_rights"] = [[],bad]
            self.assertTrue(self.rejected(p),bad)

    def test_duplicate_and_bad_map(self):
        p = self.packet(); p["encoded_rights"].append([])
        self.assertTrue(self.rejected(p))
        for ids in ([128,128,0],[128],[128,300,2**64]):
            p = self.packet(); p["dimensions"][0]["attribute_ids"] = ids
            self.assertTrue(self.rejected(p))

    def test_rejection_before_pruning(self):
        p = self.packet(); a = deepcopy(p["policy"])
        p["policy"] = {"op":"or","left":a,"right":{"op":"and","left":a,
            "right":{"op":"atom","dimension":0,"value":2}}}
        self.assertTrue(self.rejected(p))

    def test_bounds_and_unknowns(self):
        for key,value in (("role","other"),("schema","other"),("dimensions",[]),
                          ("policy",{"op":"atom","dimension":1,"value":1})):
            p = self.packet(); p[key]=value
            self.assertTrue(self.rejected(p))
        p = self.packet()
        p["dimensions"] = [{"hierarchy":False,"attributes":8,"attribute_ids":list(range(9*d,9*d+9))}
                           for d in range(5)]
        self.assertTrue(self.rejected(p))

    def test_source_registration_before_output_check(self):
        # An empty candidate set cannot hide an unresolved source atom. The
        # composition theorem requires registered sources, supplied by this
        # external resolution check, rather than assuming every rank exists.
        for value in (0, 4, 2**64):
            for role in ("key", "ciphertext"):
                p = self.packet()
                p["role"] = role
                p["policy"]["value"] = value
                p["encoded_rights"] = []
                self.assertTrue(self.rejected(p), (role, value))


if __name__ == "__main__": unittest.main()
