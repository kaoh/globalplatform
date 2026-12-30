"""Cardless release-runner regression tests."""
import copy
import importlib.util
from pathlib import Path
import sys
import subprocess
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "smoke", Path(__file__).resolve().parents[1] / "examples/gpshell3/smoke-test.py")
smoke = importlib.util.module_from_spec(spec)
with patch.object(sys, "path", [str(Path(spec.origin).parent), *sys.path]):
    spec.loader.exec_module(smoke)
BASE = dict(applications={"EXISTING": {"lifeCycle": "selectable"}}, loadFiles={"FACTORY": {}}, securityDomains={"ISD": {}},
            keys=[dict(keySetVersion=1)])


class SmokeTest(unittest.TestCase):
    def test_default_isd_key_requires_confirmation(self):
        for answer in ("yes", "Ja", "", "?"):
            with self.subTest(answer=answer), patch("builtins.input", return_value=answer), \
                    patch.object(smoke.getpass, "getpass") as hidden:
                if answer in ("yes", "Ja"):
                    self.assertEqual(smoke.prompt_isd_key(), "404142434445464748494A4B4C4D4E4F")
                else:
                    with self.assertRaises(smoke.CardError):
                        smoke.prompt_isd_key()
                hidden.assert_not_called()

    def test_custom_isd_key(self):
        for key in ("ab" * 16, "ab" * 24, "ab" * 32, "", "invalid"):
            with self.subTest(length=len(key)), patch("builtins.input", return_value="no"), \
                    patch.object(smoke.getpass, "getpass", return_value=key) as hidden:
                if key in ("", "invalid"):
                    with self.assertRaises(smoke.CardError):
                        smoke.prompt_isd_key()
                else:
                    self.assertEqual(smoke.prompt_isd_key(), key)
                hidden.assert_called_once()

    def test_examples_create_expected_objects(self):
        for flow, targets in (("install", []),
                              ("dm", [(0x70,), (0x71,), (smoke.SD,)])):
            with self.subTest(flow=flow):
                run = Mock(record={})
                smoke.EXAMPLES[flow](run, smoke.CAP)
                self.assertEqual([call.args[0] for call in run.create.call_args_list],
                                 targets + [(smoke.PACKAGE, smoke.APP)])
                install = run.create.call_args
                self.assertEqual(install.args[1], "install")
                expected = {"dm": {"loadToken", "installToken", "hash"}}
                self.assertEqual(set(install.kwargs), {"capFile"} | expected.get(flow, set()))

    def test_dap_issuer_load_and_separate_instance(self):
        run = Mock(record={})
        smoke.EXAMPLES["dap"](run, smoke.CAP)
        calls = run.method_calls
        load = run.create.call_args_list[1]
        self.assertEqual(load.args, ((smoke.PACKAGE,), "install"))
        self.assertTrue(load.kwargs["loadOnly"])
        self.assertEqual(load.kwargs["dapSd"], smoke.SD)
        self.assertIn("dap", load.kwargs)
        create_indices = [i for i, c in enumerate(calls) if c[0] == "create"]
        self.assertEqual(calls[create_indices[1] - 1], ("open", (), {}))
        run.create.assert_called_with((smoke.APP,), "install", installOnly=True,
                                      module=smoke.APP, applet=smoke.APP, loadFile=smoke.PACKAGE)

    @unittest.skipIf(os.name == "nt", "POSIX shell entry points")
    def test_shell_suite_stops_on_reserved_aid(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "gpshell3"
            stub.write_text("""#!/bin/sh
echo "$*" >> "$CALLS"
case " $* " in
    *" inspect-card "*) data='{"cardPresent":true,"reader":"contact","selectedIsd":"ISD","cplc":{"icSerialNumber":"12345678"}}' ;;
    *" list-apps "*) data='{"applications":[{"aid":"D0D1D2D3D4D50101"}],"loadFiles":[{"aid":"factory"}],"securityDomains":[{"aid":"ISD"}]}' ;;
    *" list-keys "*) data='{"keys":[{"keySetVersion":1}]}' ;;
    *) exit 99 ;;
esac
printf '{"ok":true,"result":%s}\\n' "$data"
""")
            stub.chmod(0o755)
            calls = Path(tmp) / "calls"
            result = subprocess.run(["bash", str(smoke.HERE / "run-examples.sh")],
                                    env=dict(os.environ, GPSHELL3_BIN=str(stub), CALLS=str(calls)),
                                    input="J3R452\nyes\n", text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("already in use", result.stderr)
            for line in calls.read_text().splitlines():
                self.assertRegex(line, r" (inspect-card|list-apps|list-keys)( |$)")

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
        smoke.validate_baseline(BASE)
        for group, value in (("applications", smoke.APP), ("loadFiles", smoke.PACKAGE),
                             ("securityDomains", smoke.SD)):
            state = copy.deepcopy(BASE)
            state[group][value] = {}
            with self.assertRaises(smoke.CardError):
                smoke.validate_baseline(state)
        state = copy.deepcopy(BASE)
        state["keys"].append(dict(keySetVersion=0x70))
        with self.assertRaises(smoke.CardError):
            smoke.validate_baseline(state)

    def test_wrong_card(self):
        client = Mock()
        run = smoke.Run(client, SimpleNamespace(reader="contact"), {}, "original", {})
        with patch.object(smoke, "identity", return_value="different"):
            with self.assertRaises(smoke.CardError):
                run.open()
        client.call.assert_not_called()

    def test_cleanup_after_partial_install_and_token_key(self):
        state = copy.deepcopy(BASE)
        state["loadFiles"][smoke.PACKAGE] = {"executableModules": [smoke.APP]}
        state["keys"].append(dict(keySetVersion=0x70, keyIndex=1))
        owned = [smoke.PACKAGE, 0x70]
        record = dict(baseline=BASE, pending=owned.copy(), created=owned.copy(),
                      entries={str(i): smoke.test_entry(state, i) for i in owned})
        operations = []

        def mutate(name, apdu):
            self.assertEqual(name, "apdu")
            operations.append(apdu)
            if apdu == "80E40000094F07" + smoke.PACKAGE + "00":
                del state["loadFiles"][smoke.PACKAGE]
            elif apdu == "80E4008006D00101D2017000":
                state["keys"].pop()
            else:
                self.fail("Unexpected delete command")
            return {"statusWord": "9000"}

        with tempfile.TemporaryDirectory() as tmp:
            run = smoke.Run(SimpleNamespace(call=mutate),
                            SimpleNamespace(journal=Path(tmp) / "journal.json"), {}, "", record)
            with patch.object(run, "open"), patch.object(smoke, "inventory", return_value=state):
                run.cleanup()
        self.assertEqual(len(operations), 2)
        self.assertEqual(state, BASE)
        self.assertEqual(record["pending"], [])

    def test_personalized_domain_recovery(self):
        domain = dict(aid=smoke.SD, associatedSecurityDomainAid="ISD",
                      lifeCycle="selectable", privileges="sd,mandated-dap")
        for scenario in ("old journal", "new checkpoint", "changed privileges",
                         "changed parent", "locked", "no checkpoint", "unconfirmed"):
            with self.subTest(scenario=scenario):
                state = copy.deepcopy(BASE)
                entry = dict(domain, lifeCycle="personalized")
                state["applications"][smoke.SD] = entry
                record = dict(baseline=BASE, entries={smoke.SD: domain}, created=[smoke.SD],
                              pending=[smoke.SD, smoke.PACKAGE, smoke.APP])
                if scenario == "new checkpoint":
                    record.update(pending=[smoke.SD], domainPersonalized=True)
                elif scenario == "changed privileges":
                    entry["privileges"] = "sd"
                elif scenario == "changed parent":
                    entry["associatedSecurityDomainAid"] = "OTHER"
                elif scenario == "locked":
                    entry["lifeCycle"] = "locked"
                elif scenario == "no checkpoint":
                    record["pending"] = [smoke.SD]
                elif scenario == "unconfirmed":
                    record["created"] = []
                client = Mock()
                client.call.return_value = {"statusWord": "9000"}
                run = smoke.Run(client, None, {}, "", record)
                with patch.object(run, "open"), patch.object(run, "save"), \
                        patch.object(smoke, "inventory", side_effect=[state, BASE]):
                    if scenario in ("old journal", "new checkpoint"):
                        run.cleanup()
                        client.call.assert_called_once_with("apdu", apdu="80E400000A4F08" + smoke.SD + "00")
                    else:
                        with self.assertRaises(smoke.CardError):
                            run.cleanup()
                        client.call.assert_not_called()

    def test_unknown_changes_block_all_deletion(self):
        for change in ("unknown app", "missing original", "new key index", "extra module",
                       "unconfirmed create", "changed test package", "old journal"):
            with self.subTest(change=change):
                state = copy.deepcopy(BASE)
                state["loadFiles"][smoke.PACKAGE] = {"executableModules": [smoke.APP]}
                record = dict(baseline=BASE, pending=[smoke.PACKAGE], created=[smoke.PACKAGE],
                              entries={smoke.PACKAGE: copy.deepcopy(state["loadFiles"][smoke.PACKAGE])})
                if change == "unknown app":
                    state["applications"]["OTHER"] = {"associatedSecurityDomainAid": smoke.SD}
                elif change == "missing original":
                    state["applications"].clear()
                elif change == "new key index":
                    state["keys"].append(dict(keySetVersion=0x70, keyIndex=2))
                elif change == "extra module":
                    state["loadFiles"][smoke.PACKAGE]["executableModules"].append("OTHER")
                elif change == "unconfirmed create":
                    record["created"] = []
                elif change == "changed test package":
                    state["loadFiles"][smoke.PACKAGE]["version"] = "9.0"
                else:
                    del record["created"]
                client = Mock()
                run = smoke.Run(client, None, {}, "", record)
                with patch.object(run, "open"), patch.object(smoke, "inventory", return_value=state):
                    with self.assertRaises(smoke.CardError):
                        run.cleanup()
                client.call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
