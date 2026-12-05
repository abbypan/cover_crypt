"""Local publication and recovery safety checks; no production files used."""
import importlib.util
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("migration_control",Path(__file__).resolve().parents[1]/"tools/migration_control.py")
control = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(control)


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lp-migration-control-test-")
        self.root = Path(self.temporary.name)
        self.pointer = self.root/"active.json"
        self.receipt = self.root/"receipt.json"
        self.old = {"schema":"lp-domain-pointer-1","kind":"stock-v15","directory":"/fixture/old","domain_id":"old"}
        self.new = {**self.old,"kind":"lp-v2","directory":"/fixture/new","domain_id":"new"}
        control.write_new(self.pointer,control.encode(self.old))

    def tearDown(self):
        self.temporary.cleanup()

    def publish(self):
        return control.publish(self.pointer,self.receipt,control.status(self.pointer)["sha3_256"],self.new,{"synthetic":True})

    def test_publish_then_exact_rollback(self):
        before = self.pointer.read_bytes()
        result = self.publish()
        self.assertEqual(control.status(self.pointer)["descriptor"],self.new)
        control.rollback(self.pointer,self.receipt,result["receipt_sha3_256"])
        self.assertEqual(self.pointer.read_bytes(),before)

    def test_stale_pointer_refused_without_receipt(self):
        with self.assertRaises(ValueError):
            control.publish(self.pointer,self.receipt,"absent",self.new,{})
        self.assertFalse(self.receipt.exists())
        self.assertEqual(control.status(self.pointer)["descriptor"],self.old)

    def test_receipt_never_overwritten(self):
        control.write_new(self.receipt,b"existing")
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(control.status(self.pointer)["descriptor"],self.old)

    def test_rollback_will_not_overwrite_later_switch(self):
        result = self.publish()
        control.atomic_replace(self.pointer,control.encode({**self.new,"domain_id":"later"}))
        with self.assertRaises(ValueError):
            control.rollback(self.pointer,self.receipt,result["receipt_sha3_256"])

    def test_receipt_tampering_refused(self):
        result = self.publish()
        self.receipt.write_bytes(self.receipt.read_bytes()+b" ")
        with self.assertRaises(ValueError):
            control.rollback(self.pointer,self.receipt,result["receipt_sha3_256"])

    def test_symlink_pointer_refused(self):
        link = self.root/"link.json"
        link.symlink_to(self.pointer)
        with self.assertRaises(OSError):
            control.status(link)

    def test_partial_control_write_does_not_publish(self):
        # Simulate a crash after the durable intent, before pointer replacement.
        control.write_new(self.receipt,b'{"incomplete_intent":true}')
        self.assertEqual(control.status(self.pointer)["descriptor"],self.old)

    def test_failure_before_pointer_replace_leaves_recoverable_intent(self):
        with patch.object(control, "atomic_replace", side_effect=OSError("injected pre-replace failure")):
            with self.assertRaises(OSError):
                self.publish()
        self.assertTrue(self.receipt.exists())
        self.assertEqual(control.status(self.pointer)["descriptor"], self.old)
        with self.assertRaises(ValueError):
            control.rollback(self.pointer, self.receipt, control.digest(self.receipt.read_bytes()))

    def test_failure_after_pointer_replace_is_detected_and_rollbackable(self):
        replace = control.atomic_replace
        def after_replace(path, data):
            replace(path, data)
            raise OSError("injected post-replace failure")
        with patch.object(control, "atomic_replace", side_effect=after_replace):
            with self.assertRaises(OSError):
                self.publish()
        self.assertEqual(control.status(self.pointer)["descriptor"], self.new)
        control.rollback(self.pointer, self.receipt, control.digest(self.receipt.read_bytes()))
        self.assertEqual(control.status(self.pointer)["descriptor"], self.old)

    def test_competing_local_publishers_cannot_both_commit(self):
        expected = control.status(self.pointer)["sha3_256"]
        def publish(index):
            try:
                control.publish(self.pointer, self.root/f"receipt-{index}.json", expected,
                                {**self.new, "domain_id":str(index)}, {})
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(publish, (1, 2)))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(len(list(self.root.glob("receipt-*.json"))), 1)

    def test_public_export_never_contains_secret_keys(self):
        stage = self.root/"stage"
        stage.mkdir(mode=0o700)
        inputs = {"msk.bin":b"authority secret","usk-alice.bin":b"user secret",
                  "mpk.bin":b"public key","ct-a.bin":b"ciphertext","plan.json":b"private policies"}
        for name,data in inputs.items():
            control.write_new(stage/name,data)
        seal = control.encode({"files":[{"name":name,"bytes":len(data),"sha3_256":control.digest(data)}
                                       for name,data in inputs.items()]})
        control.write_new(stage/"stage.json",seal)
        verified = {"stage_sha3_256":control.digest(seal),"checks":{"plaintexts_verified":1,"domain_id":"test"}}
        public = control.export_public(stage,self.root/"public",verified)
        self.assertEqual({p.name for p in public.iterdir()},{"mpk.bin","ct-a.bin","public-manifest.json"})
        with self.assertRaises(FileExistsError):
            control.export_public(stage,public,verified)

    def test_public_export_checks_copied_bytes(self):
        stage = self.root/"stage"
        stage.mkdir(mode=0o700)
        control.write_new(stage/"mpk.bin",b"changed")
        seal = control.encode({"files":[{"name":"mpk.bin","bytes":3,"sha3_256":control.digest(b"old")}]})
        control.write_new(stage/"stage.json",seal)
        verified = {"stage_sha3_256":control.digest(seal),"checks":{"plaintexts_verified":0,"domain_id":"test"}}
        with self.assertRaises(ValueError):
            control.export_public(stage,self.root/"public",verified)

    def test_both_mode_configurations_publish_and_rollback_exactly(self):
        before = self.pointer.read_bytes()
        for mode in ("compatibility", "strict"):
            new = control.mode_descriptor(mode, self.old, self.new)
            receipt = self.root/f"{mode}-receipt.json"
            result = control.publish(self.pointer, receipt, control.digest(before), new, {})
            self.assertEqual(control.status(self.pointer)["descriptor"], new)
            control.rollback(self.pointer, receipt, result["receipt_sha3_256"])
            self.assertEqual(self.pointer.read_bytes(), before)

    def test_mode_configurations_reject_implicit_or_conflicting_routes(self):
        valid = control.mode_descriptor("compatibility", self.old, self.new)
        invalid = [
            {**valid, "migration_mode":"guess"},
            {**valid, "migration_mode":"strict"},
            {**valid, "routes":{"lp":self.new}},
            {**valid, "routes":{"legacy":self.old, "lp":self.old}},
            {**valid, "routes":{"legacy":self.old, "lp":{**self.new,"domain_id":"old"}}},
            {**valid, "routes":{"legacy":self.old, "lp":valid}},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                control.descriptor(control.encode(value))

    def test_both_modes_preserve_recovery_across_publication_faults(self):
        before = self.pointer.read_bytes()
        replace = control.atomic_replace
        for mode in ("compatibility", "strict"):
            new = control.mode_descriptor(mode, self.old, self.new)
            for after in (False, True):
                receipt = self.root/f"fault-{mode}-{after}.json"
                def fail(path, data):
                    if after:
                        replace(path, data)
                    raise OSError("injected publication fault")
                with patch.object(control, "atomic_replace", side_effect=fail), self.assertRaises(OSError):
                    control.publish(self.pointer, receipt, control.digest(before), new, {})
                self.assertTrue(receipt.exists())
                if after:
                    self.assertEqual(control.status(self.pointer)["descriptor"], new)
                    control.rollback(self.pointer, receipt, control.digest(receipt.read_bytes()))
                self.assertEqual(self.pointer.read_bytes(), before)


class ReadIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="lp-domain-read-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.tool = self.root/"probe"
        self.pointers = {}
        self.packages = {}
        for kind in ("stock-v15", "lp-v2"):
            directory = self.root/kind
            directory.mkdir(mode=0o700)
            prefix = "legacy-" if kind == "stock-v15" else ""
            public = {f"{prefix}mpk.bin":f"mpk-{kind}".encode(),
                      f"{prefix}ct-document.bin":f"ct-{kind}".encode()}
            domain_id = control.digest(public[f"{prefix}mpk.bin"])
            files = []
            for name, data in public.items():
                control.write_new(directory/name, data)
                files.append({"name":name,"bytes":len(data),"sha3_256":control.digest(data)})
            control.write_new(directory/"public-manifest.json", control.encode({
                "schema":"lp-public-bundle-1","domain_id":domain_id,"files":files}))
            pointer = self.root/f"{kind}.json"
            control.write_new(pointer, control.encode({"schema":"lp-domain-pointer-1",
                "kind":kind,"directory":str(directory),"domain_id":domain_id}))
            key_name = f"key-{kind}.bin"
            control.write_new(self.root/key_name, kind.encode())
            package = self.root/f"key-{kind}.json"
            control.write_new(package, control.encode({"schema":"lp-domain-key-package-1",
                "kind":kind,"domain_id":domain_id,"file":key_name,
                "sha3_256":control.digest(kind.encode())}))
            self.pointers[kind] = pointer
            self.packages[kind] = package

    def read(self, kind="lp-v2", package_kind=None, document="document"):
        return control.check_read(self.pointers[kind], self.packages[package_kind or kind], document, self.tool)

    def outcome(self, accepted):
        return subprocess.CompletedProcess([], 0, stdout=json.dumps({
            "schema":"lp-domain-read-probe-1","accepted":accepted,
            "plaintext_sha3_256":"digest" if accepted else None}))

    def mode_pointer(self, mode):
        old = control.status(self.pointers["stock-v15"])["descriptor"]
        lp = control.status(self.pointers["lp-v2"])["descriptor"]
        pointer = self.root/f"routes-{mode}.json"
        control.write_new(pointer, control.encode(control.mode_descriptor(mode, old, lp)))
        return pointer

    def test_mode_route_admission_is_explicit_and_fail_closed(self):
        for mode in ("compatibility", "strict"):
            pointer = self.mode_pointer(mode)
            with patch.object(control.subprocess, "run", return_value=self.outcome(True)) as run:
                for missing in (None, "automatic"):
                    with self.assertRaises(ValueError):
                        control.check_read(pointer, self.packages["lp-v2"], "document", self.tool, missing)
                run.assert_not_called()
                result = control.check_read(pointer, self.packages["lp-v2"], "document", self.tool, "lp")
                self.assertTrue(result["accepted"] and result["admitted"])
                run.assert_called_once()
            with patch.object(control.subprocess, "run", return_value=self.outcome(True)) as run:
                result = control.check_read(pointer, self.packages["stock-v15"], "document", self.tool, "legacy")
                self.assertEqual(result["accepted"], mode == "compatibility")
                self.assertEqual(result["admitted"], mode == "compatibility")
                self.assertEqual(result["cryptographic_attempts"], int(mode == "compatibility"))
                self.assertEqual(run.call_count, int(mode == "compatibility"))

    def test_strict_legacy_denial_opens_no_key_file(self):
        pointer = self.mode_pointer("strict")
        with patch.object(control.subprocess, "run") as run:
            result = control.check_read(pointer, self.root/"absent-key.json", "document", self.tool, "legacy")
        self.assertFalse(result["admitted"])
        run.assert_not_called()

    def test_both_modes_deny_lp_without_legacy_fallback(self):
        for mode in ("compatibility", "strict"):
            pointer = self.mode_pointer(mode)
            with patch.object(control.subprocess, "run", return_value=self.outcome(False)) as run:
                result = control.check_read(pointer, self.packages["lp-v2"], "document", self.tool, "lp")
            self.assertFalse(result["accepted"])
            self.assertTrue(result["admitted"])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][-1], str(self.root/"lp-v2/ct-document.bin"))

    def test_mode_routes_reject_cross_domain_keys_before_crypto(self):
        for mode in ("compatibility", "strict"):
            pointer = self.mode_pointer(mode)
            with patch.object(control.subprocess, "run") as run, self.assertRaises(ValueError):
                control.check_read(pointer, self.packages["stock-v15"], "document", self.tool, "lp")
            run.assert_not_called()
            if mode == "compatibility":
                with patch.object(control.subprocess, "run") as run, self.assertRaises(ValueError):
                    control.check_read(pointer, self.packages["lp-v2"], "document", self.tool, "legacy")
                run.assert_not_called()

    def test_both_explicit_domains_are_readable(self):
        with patch.object(control.subprocess, "run", return_value=self.outcome(True)) as run:
            for kind in self.pointers:
                self.assertEqual(self.read(kind)["kind"], kind)
        self.assertEqual(run.call_count, 2)

    def test_denial_never_falls_back_to_available_legacy_domain(self):
        with patch.object(control.subprocess, "run", return_value=self.outcome(False)) as run:
            self.assertFalse(self.read()["accepted"])
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][-1], str(self.root/"lp-v2/ct-document.bin"))

    def test_cross_domain_key_labels_rejected_before_crypto(self):
        with patch.object(control.subprocess, "run") as run:
            for kind, other in (("stock-v15", "lp-v2"), ("lp-v2", "stock-v15")):
                with self.assertRaises(ValueError):
                    self.read(kind, other)
        run.assert_not_called()

    def test_modified_key_package_bytes_rejected(self):
        (self.root/"key-lp-v2.bin").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.read()

    def test_modified_ciphertext_rejected(self):
        (self.root/"lp-v2/ct-document.bin").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.read()

    def test_changed_public_key_even_with_updated_manifest_rejected(self):
        path = self.root/"lp-v2/public-manifest.json"
        manifest = json.loads(path.read_bytes())
        data = b"other-master-domain"
        (self.root/"lp-v2/mpk.bin").write_bytes(data)
        manifest["files"][0].update(bytes=len(data), sha3_256=control.digest(data))
        path.write_bytes(control.encode(manifest))
        with self.assertRaises(ValueError):
            self.read()

    def test_swapped_domain_directory_rejected(self):
        pointer = self.pointers["lp-v2"]
        selected = control.descriptor(pointer.read_bytes())
        selected["directory"] = str(self.root/"stock-v15")
        pointer.write_bytes(control.encode(selected))
        with self.assertRaises(ValueError):
            self.read()

    def test_missing_or_duplicate_public_entry_rejected(self):
        path = self.root/"lp-v2/public-manifest.json"
        original = json.loads(path.read_bytes())
        for files in (original["files"][:1], original["files"] + original["files"][1:]):
            path.write_bytes(control.encode({**original,"files":files}))
            with self.assertRaises(ValueError):
                self.read()

    def test_path_traversal_rejected(self):
        with self.assertRaises(ValueError):
            self.read(document="../document")

    def test_unsupported_domain_kind_rejected(self):
        pointer = self.pointers["lp-v2"]
        value = control.descriptor(pointer.read_bytes())
        value["kind"] = "guess-from-wire"
        pointer.write_bytes(control.encode(value))
        with self.assertRaises(ValueError):
            self.read()

    def test_probe_failure_does_not_trigger_fallback(self):
        with patch.object(control.subprocess, "run", side_effect=subprocess.CalledProcessError(2, [])) as run:
            with self.assertRaises(subprocess.CalledProcessError):
                self.read()
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
