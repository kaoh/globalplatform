"""Cardless release-runner regression tests."""
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "smoke", Path(__file__).resolve().parents[1] / "examples/gpshell3/smoke-test.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
BASE = dict(applications={}, loadFiles={"FACTORY": {}}, securityDomains={"ISD": {}},
            keys=[dict(keySetVersion=1)])


class SmokeTest(unittest.TestCase):
    def test_collisions(self):
        for group, value in (("applications", smoke.APP), ("loadFiles", smoke.PACKAGE),
                             ("securityDomains", smoke.SD), ("applications", "OTHER")):
            state = copy.deepcopy(BASE)
            state[group][value] = {}
            with self.assertRaises(smoke.CardError):
                smoke.validate_baseline(state, set())
        state = copy.deepcopy(BASE)
        state["keys"].append(dict(keySetVersion=0x70))
        with self.assertRaises(smoke.CardError):
            smoke.validate_baseline(state, set())

    def test_wrong_card(self):
        client = Mock()
        run = smoke.Run(client, SimpleNamespace(reader="contact"), {}, "original", {})
        with patch.object(smoke, "identity", return_value="different"):
            with self.assertRaises(smoke.CardError):
                run.open()
        client.call.assert_not_called()

    def test_cleanup_after_partial_install_and_token_key(self):
        state = copy.deepcopy(BASE)
        state["loadFiles"][smoke.PACKAGE] = {}
        state["keys"].append(dict(keySetVersion=0x70))
        record = dict(baseline=BASE, pending=[smoke.PACKAGE, smoke.APP, 0x70, 0x71])
        operations = []

        def mutate(name, **args):
            operations.append((name, args))
            if name == "delete":
                del state["loadFiles"][args["aid"]]
            else:
                state["keys"].remove(dict(keySetVersion=args["keySetVersion"]))

        with tempfile.TemporaryDirectory() as tmp:
            run = smoke.Run(SimpleNamespace(call=mutate),
                            SimpleNamespace(journal=Path(tmp) / "journal.json"), {}, "", record)
            with patch.object(run, "open"), patch.object(smoke, "inventory", return_value=state):
                run.cleanup()
        self.assertEqual(operations, [("delete", dict(aid=smoke.PACKAGE)),
                                      ("del_key", dict(keySetVersion=0x70))])
        self.assertEqual(record["pending"], [])


if __name__ == "__main__":
    unittest.main()
