"""Small reporting checks independent of measured benchmark results."""
import unittest
from full_cost_report import confusion, per_run_metrics, stats, storage_threshold, aggregate, registry_growth


class ReportTests(unittest.TestCase):
    def test_confusion(self):
        pairs = [{"ciphertext":str(i),"key":"k","accepted":a,"specification":s}
                 for i,(a,s) in enumerate(((True,True),(True,False),(False,False),(False,True)))]
        self.assertEqual(confusion(pairs), {"tp":1,"fp":1,"tn":1,"fn":1,"pairs":4,"precision_percent":50})
        with self.assertRaises(ValueError):
            confusion(pairs + pairs[:1])

    def test_batch_mean_not_pooled_calls(self):
        rows = [{"metric":"keygen","case":f"p{i}","samples_ns":[1000,3000]} for i in range(35)]
        result = per_run_metrics({"shape":"reference","metrics":rows})
        self.assertEqual(result, {("keygen","native_policy_mean"):2.0})
        with self.assertRaises(ValueError):
            per_run_metrics({"shape":"reference","metrics":rows[:-1]})
        with self.assertRaises(ValueError):
            per_run_metrics({"shape":"reference","metrics":rows+rows[:1]})

    def test_summary_and_threshold(self):
        self.assertEqual(stats([1.,2.,3.])["mean"], 2.)
        self.assertIsNone(stats([1.])["stdev"])
        self.assertEqual(storage_threshold(101,10),11)
        self.assertEqual(storage_threshold(-1,10),0)
        self.assertIsNone(storage_threshold(100,0))
        with self.assertRaises(ValueError):
            stats([float("nan")])

    def test_missing_runs_rejected(self):
        with self.assertRaises(ValueError):
            aggregate([],6,["reference"])

    def test_registry_growth_includes_count_boundary(self):
        raw = {"state_sizes":{"msk_bytes":100}, "cases":[{"case":"p", "usk_bytes":10}],
               "issuance_growth":{"tracing_level":1,"checkpoints":[
                   {"users":n,"registry_growth_bytes":65*n+int(n>=128),
                    "msk_bytes":100+65*n+int(n>=128),"total_usk_bytes":10}
                   for n in (1,35,128)]}}
        self.assertEqual(registry_growth(raw), {1:65,35:2275,128:8321})
        raw["issuance_growth"]["checkpoints"][-1]["registry_growth_bytes"] -= 1
        with self.assertRaises(ValueError):
            registry_growth(raw)


if __name__ == "__main__":
    unittest.main()
