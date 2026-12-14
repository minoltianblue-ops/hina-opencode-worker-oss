"""No-inference probe safety: fake transport only, no OpenCode process."""
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

PATH = Path(__file__).resolve().parents[1] / "experiments/m4/a3/probe_automatic_policy.py"
spec = importlib.util.spec_from_file_location("automatic_probe", PATH)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ProbeBoundary(unittest.TestCase):
    def test_exact_create_then_get_no_model_or_prompt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "probe"
            calls, info = [], {}
            def call(method, path, body=None):
                calls.append((method, path, body))
                if method == "POST":
                    self.assertNotIn("model", body)
                    info.update(body)
                return SimpleNamespace(ok=True, data=dict(info))
            report = module.run_probe(root, SimpleNamespace(call=call))
            self.assertEqual(report["state"], "readback_passed")
            self.assertEqual([(m, p) for m, p, _ in calls], [
                ("POST", "/api/session"), ("GET", "/api/session/" + report["session_id"])])
            with self.assertRaises(FileExistsError):
                module.run_probe(root, SimpleNamespace(call=call))
            self.assertEqual(len(calls), 2)

    def test_ambiguous_create_preserves_identity_without_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "probe"
            calls = []
            def call(*args):
                calls.append(args)
                self.assertEqual(json.loads((root / "report.json").read_text())["state"],
                                 "create_attempted")
                raise OSError("synthetic lost ack")
            with self.assertRaises(RuntimeError):
                module.run_probe(root, SimpleNamespace(call=call))
            report = json.loads((root / "report.json").read_text())
            self.assertEqual(report["state"], "unverified_no_retry")
            self.assertTrue(report["session_id"].startswith("ses_"))
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
