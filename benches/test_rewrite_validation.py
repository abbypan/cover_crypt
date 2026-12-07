import unittest

from run_rewrite_validation import (enumerate_policies, generators, mutate,
                                    oracle, prune, render)


class RewriteOracleTests(unittest.TestCase):
    def test_complete_bound(self):
        expressions = enumerate_policies()
        self.assertEqual(len(expressions),2849)
        self.assertEqual(len(set(map(render,expressions))),2849)

    def test_maximum_does_not_mask_invalidity(self):
        bad = ("and",("a",1,3),("and",("a",1,1),("a",1,2)))
        self.assertIsNone(generators(bad))
        self.assertIsNone(prune(bad,"key"))
        self.assertTrue(oracle(mutate(bad,"unchecked-normalization"))["valid"])

    def test_opposite_pruning_directions(self):
        a,b = ("a",1,1),("a",0,1)
        e = ("or",a,("and",a,b))
        self.assertEqual(oracle(prune(e,"key"))["key"],oracle(e)["key"])
        self.assertEqual(oracle(prune(e,"ciphertext"))["ciphertext"],oracle(e)["ciphertext"])
        self.assertNotEqual(oracle(prune(e,"key"))["ciphertext"],oracle(e)["ciphertext"])
        self.assertNotEqual(oracle(prune(e,"ciphertext"))["key"],oracle(e)["key"])

    def test_broadcast_roles(self):
        a = ("a",1,1)
        e = ("or",a,("*",))
        self.assertEqual(oracle(e)["key"],oracle(a)["key"])
        self.assertEqual(oracle(e)["ciphertext"],oracle(("*",))["ciphertext"])


if __name__ == "__main__":
    unittest.main()
