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
    def test_profile_discovery(self):
        aid = "A000000151000000"
        session = dict(reader="contact", selectedIsd=aid, authenticated=False)
        keys = [dict(keySetVersion=1, keyIndex=i, keyType="AES", keyLength=16) for i in (1, 2, 3)]
        def profile(extra=(), kv=None):
            options = SimpleNamespace(reader=None, isd=None, kv=kv)
            client = Mock()
            client.call.side_effect = [session, {"cplc": {"icSerialNumber": "12345678"}},
                                       {"keys": keys + list(extra)}]
            smoke.discover_profile(client, options)
            self.assertEqual(client.call.call_args_list[0].args, ("open_session",))
            self.assertEqual(client.call.call_args_list[0].kwargs, {})
            return options
        result = profile()
        self.assertEqual((result.reader, result.isd, result.kv), ("contact", aid, 1))
        second_set = [dict(key, keySetVersion=2) for key in keys]
        with self.assertRaises(smoke.CardError):
            profile(second_set)
        self.assertEqual(profile(second_set, kv=2).kv, 2)
        with self.assertRaises(smoke.CardError):
            profile(kv=3)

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
