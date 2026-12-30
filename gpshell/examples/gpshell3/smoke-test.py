#!/usr/bin/env python3
"""Contact-only J3R452 release check; see README.md for the card profile."""
import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

SD = "D4D4D4D4D4010101"
PACKAGE = "D0D1D2D3D4D501"
APP = PACKAGE + "01"
HERE = Path(__file__).resolve().parent
CAP = HERE / "helloworld.cap"


class CardError(RuntimeError):
    pass


class Client:
    def __init__(self, binary, directory):
        self.binary = binary
        self.directory = directory
        self.environment = os.environ.copy()
        self.environment.pop("GLOBALPLATFORM_DEBUG", None)
        self.environment.pop("GLOBALPLATFORM_LOGFILE", None)
        self.process = subprocess.Popen(
            [binary, "--mcp"], cwd=directory, env=self.environment, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True, encoding="utf-8")
        self.sequence = 0

    def request(self, method, params):
        self.sequence += 1
        self.process.stdin.write(json.dumps(dict(jsonrpc="2.0", id=self.sequence,
                                                 method=method, params=params)) + "\n")
        self.process.stdin.flush()
        reply = json.loads(self.process.stdout.readline())
        if reply.get("id") != self.sequence or "error" in reply:
            raise CardError(f"{method} failed")
        return reply["result"]

    def call(self, name, **args):
        reply = self.request("tools/call", {"name": "gpshell3_" + name, "arguments": args})
        if reply.get("isError"):
            detail = reply.get("error", {})
            raise CardError(f"{name} failed ({detail.get('code', 'card error')})")
        return reply.get("structuredContent", {})

    def offline(self, *args):
        result = subprocess.run([self.binary, *args], cwd=self.directory, check=True,
                                capture_output=True, text=True, env=self.environment).stdout.strip()
        if not re.fullmatch(r"(?:[\da-fA-F]{2})+", result):
            raise CardError(f"Invalid output from {args[0]}")
        return result

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()


def open_read_only(client, reader):
    session = client.call("open_session", **({"reader": reader} if reader else {}))
    if not session.get("reader") or (reader and session["reader"] != reader) or session.get("authenticated") is not False:
        raise CardError("Unexpected reader or session")
    return session


def fingerprint(client):
    card = client.call("cplc")["cplc"]
    serial = card["icSerialNumber"].upper()
    if not re.fullmatch("[0-9A-F]{8}", serial) or serial in ("00000000", "FFFFFFFF"):
        raise CardError("A distinctive CPLC serial is required")
    return hashlib.sha256(json.dumps(card, sort_keys=True).encode()).hexdigest()


def identity(client, reader):
    open_read_only(client, reader)
    return fingerprint(client)


def discover_profile(client, options):
    session = open_read_only(client, options.reader)
    options.reader = session["reader"]
    selected = session.get("selectedIsd", "").upper()
    if not re.fullmatch(r"(?:[0-9A-F]{2}){5,16}", selected) or (options.isd and options.isd != selected):
        raise CardError("Cannot confirm selected ISD AID")
    options.isd = selected
    card = fingerprint(client)
    try:
        keys = client.call("list_keys")["keys"]
    except CardError:
        if options.kv is None:
            raise CardError("Key metadata unavailable; specify a confirmed --kv") from None
        print("Key metadata unavailable; using the explicitly supplied version.")
        return card
    versions = sorted({key["keySetVersion"] for key in keys})
    candidates = []
    for version in versions:
        auth_keys = [key for key in keys if key["keySetVersion"] == version and key["keyIndex"] in (1, 2, 3)]
        if (version and sorted(key["keyIndex"] for key in auth_keys) == [1, 2, 3]
                and all(key["keyType"] == "AES" for key in auth_keys)
                and {key["keyLength"] for key in auth_keys} in ({16}, {24}, {32})):
            candidates.append(version)
    if options.kv is None and len(candidates) == 1:
        options.kv = candidates[0]
    if options.kv not in candidates:
        raise CardError(f"Select a confirmed SCP03 --kv from the matching AES key sets: {candidates}")
    return card


def inventory(client):
    registry = client.call("list_apps")
    groups = {}
    for name in ("applications", "loadFiles", "securityDomains"):
        entries = registry[name]
        groups[name] = {entry["aid"].upper(): entry for entry in entries}
        if len(entries) != len(groups[name]):
            raise CardError("Ambiguous registry")
    keys = client.call("list_keys")["keys"]
    if not groups["securityDomains"] or not groups["loadFiles"] or not keys:
        raise CardError("Incomplete card inventory")
    groups["keys"] = sorted(keys, key=lambda item: json.dumps(item, sort_keys=True))
    return groups


def validate_baseline(state):
    aids = set(state["applications"]) | set(state["loadFiles"]) | set(state["securityDomains"])
    for entry in state["loadFiles"].values():
        aids.update(aid.upper() for aid in entry.get("executableModules", []))
    versions = {key["keySetVersion"] for key in state["keys"]}
    if aids.intersection((APP, PACKAGE, SD)) or versions.intersection((0x70, 0x71)):
        raise CardError("Test AID or ISD key version is already present")


def test_entry(state, item):
    if item in (0x70, 0x71):
        return [key for key in state["keys"] if key["keySetVersion"] == item and key["keyIndex"] == 1]
    group = "loadFiles" if item == PACKAGE else "applications"
    return state[group].get(item)


def check_cleanup_inventory(state, baseline, created):
    # Compare everything except additions from confirmed successful test operations.
    for group, allowed in (("applications", (APP, SD)), ("loadFiles", (PACKAGE,)),
                           ("securityDomains", (SD,))):
        original = {aid: entry for aid, entry in state[group].items()
                    if aid not in allowed or aid not in created}
        if original != baseline[group]:
            raise CardError(f"Unexpected {group} change; stopping before deletion")
    package = state["loadFiles"].get(PACKAGE)
    if package is not None and package.get("executableModules") != [APP]:
        raise CardError("Unexpected test package modules; stopping before deletion")
    original_keys = [key for key in state["keys"]
                     if key["keySetVersion"] not in (0x70, 0x71)
                     or key["keySetVersion"] not in created or key["keyIndex"] != 1]
    if original_keys != baseline["keys"]:
        raise CardError("Unexpected key inventory change; stopping before deletion")



class Run:
    def __init__(self, client, options, auth, fingerprint, record):
        self.client = client
        self.options = options
        self.auth = auth
        self.fingerprint = fingerprint
        self.record = record
        self.authentication_failed = False

    def open(self, domain=None, auth=None):
        if identity(self.client, self.options.reader) != self.fingerprint:
            raise CardError("Card changed")
        args = dict(reader=self.options.reader, authentication=auth or self.auth,
                    sd=domain or self.options.isd)
        self.authentication_failed = True
        result = self.client.call("open_session", **args)
        if not result.get("authenticated") or result.get("reader") != self.options.reader:
            raise CardError("Unexpected authenticated session")
        if result.get("selectedIsd", "").upper() != (domain or self.options.isd):
            raise CardError("Unexpected selected domain")
        self.authentication_failed = False

    def save(self):
        path = self.options.journal
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
            json.dump(self.record, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(out.name, path)

    def claim(self, *items):
        self.record["pending"].extend(items)
        self.save()

    def create(self, items, command, **args):
        self.claim(*items)
        self.client.call(command, **args)
        self.open()
        state = inventory(self.client)
        entries = {str(item): test_entry(state, item) for item in items}
        if not all(entries.values()):
            raise CardError("Cannot verify newly created test entries")
        self.record["entries"].update(entries)
        self.record["created"].extend(items)
        self.save()

    def cleanup(self):
        baseline = self.record["baseline"]
        validate_baseline(baseline)
        # Older journals record intentions only. They cannot establish ownership.
        created = set(self.record.get("created", []))
        if not created.issubset(self.record["pending"]):
            raise CardError("Inconsistent cleanup journal")
        self.open()
        state = inventory(self.client)
        for item in (APP, PACKAGE, SD, 0x70, 0x71):
            check_cleanup_inventory(state, baseline, created)
            for owned in created:
                entry = test_entry(state, owned)
                if entry and entry != self.record.get("entries", {}).get(str(owned)):
                    raise CardError("Test entry no longer matches journal; stopping before deletion")
            if item not in created:
                continue
            if not test_entry(state, item):
                if item in state["securityDomains"]:
                    raise CardError("Cannot verify test domain instance; stopping before deletion")
                continue
            if isinstance(item, str):
                # DELETE this AID only (P2=00), never its related objects.
                length = len(bytes.fromhex(item))
                command = f"80E40000{length + 2:02X}4F{length:02X}{item}00"
            else:
                # Both test ISD keys are installed at index 1. Scope DELETE to that index and version.
                command = f"80E4008006D00101D201{item:02X}00"
            if self.client.call("apdu", apdu=command).get("statusWord") != "9000":
                raise CardError("Card refused targeted deletion; retain cleanup journal")
            created.remove(item)
            self.record["created"].remove(item)
            self.record["entries"].pop(str(item))
            self.save()
            self.open()
            state = inventory(self.client)
        if state != baseline:
            raise CardError("Final registry or key inventory differs from baseline")
        self.record.update(pending=[], created=[], entries={})
        self.save()

    def phase(self, flow):
        self.open()
        if inventory(self.client) != self.record["baseline"]:
            raise CardError("Card inventory changed before test phase")
        call = self.client.call
        install = {"capFile": str(CAP)}
        if flow != "install":
            digest = self.client.offline("hash", "--sha256", str(CAP))
            install["hash"] = digest
            if flow == "dap":
                install["dap"] = self.client.offline("sign-dap", "ecc", digest, "private.pem")
                install["dapSd"] = SD
            else:
                install["loadToken"] = self.client.offline(
                    "sign-load-token", str(CAP), SD, digest, "private.pem")
                install["installToken"] = self.client.offline(
                    "sign-install-token", PACKAGE, APP, APP, "private.pem")
                self.create((0x70,), "put_dm_token", keySetVersion=0, newKeySetVersion=0x70,
                     tokenType="ecc", pem="public.pem")
                self.create((0x71,), "put_dm_receipt", keySetVersion=0, newKeySetVersion=0x71,
                     receiptType="aes", key=secrets.token_hex(32))

            privileges = "dap-verif,mandated-dap" if flow == "dap" else "delegated-mgmt"
            self.create((SD,), "install_sd", loadFile="A0000001515350", module="A000000151535041",
                 privileges=privileges, instanceAid=SD)
            self.open(SD)
            domain_key = secrets.token_hex(16)
            call("put_auth", keySetVersion=0, newKeySetVersion=1, type="aes", key=domain_key)
            self.open(SD, dict(scp="scp03", keySetVersion=1, key=domain_key))
            if flow == "dap":
                call("put_dap_key", keySetVersion=0, newKeySetVersion=0x73,
                     keyType="ecc", pem="public.pem")

        self.create((PACKAGE, APP), "install", **install)
        self.open()
        state = inventory(self.client)
        if APP not in state["applications"] or PACKAGE not in state["loadFiles"]:
            raise CardError("Installed applet or load file missing")
        self.cleanup()
        print(f"{flow}: passed; original authenticated inventory restored")


def execute(client, options):
    client.request("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                                      clientInfo=dict(name="gpshell3-smoke", version="1")))
    fingerprint = discover_profile(client, options)
    journal = options.journal
    if options.cleanup:
        record = json.loads(journal.read_text())
        if record["card"] != fingerprint or record["isd"] != options.isd:
            raise CardError("Journal belongs to a different card or ISD")
    elif journal.exists():
        raise CardError("Unfinished journal; inspect it and resume with --cleanup")
    else:
        record = dict(card=fingerprint, isd=options.isd, pending=[], created=[], entries={})
    print(f"Reader: {options.reader}\nCard fingerprint: {fingerprint}\nISD: {options.isd}\nSCP03 key version: {options.kv}")
    if input("Confirm the contact reader, J3R452, SCP03 profile and key version. Type J3R452: ") != "J3R452":
        raise CardError("Cancelled")
    key = getpass.getpass("Confirmed SCP03 ISD key (shared ENC/MAC/DEK, hex): ")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64})", key):
        raise CardError("Invalid key length or encoding")
    run = Run(client, options, dict(scp="scp03", keySetVersion=options.kv, key=key),
              fingerprint, record)
    run.open()
    if options.cleanup:
        run.cleanup()
    else:
        if hashlib.sha256(CAP.read_bytes()).hexdigest() != (
                "728ea21d93b4306c29b779c033a1081659ed0e69eeb1077de80481d8f9652d97"):
            raise CardError("Unexpected CAP file; the journal only covers the bundled HelloWorld AIDs")
        record["baseline"] = inventory(client)
        validate_baseline(record["baseline"])
        print(json.dumps(record["baseline"], indent=2))
        if input("Use this inventory as the protected baseline. Type RUN: ") != "RUN":
            raise CardError("Cancelled")
        with journal.open("x") as out:
            json.dump(record, out)
            out.flush()
            os.fsync(out.fileno())
        try:
            for flow in (("install", "dap", "dm") if options.flow == "all" else (options.flow,)):
                run.phase(flow)
        except (Exception, KeyboardInterrupt):
            if not run.authentication_failed:
                run.cleanup()
                journal.unlink()
            raise
    if journal.exists():
        journal.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", help="exact contact reader name")
    parser.add_argument("--isd", type=str.upper, help="confirmed ISD AID")
    parser.add_argument("--kv", type=lambda s: int(s, 0))
    parser.add_argument("--scp", required=True, choices=["03"], help="confirmed test SD profile")
    parser.add_argument("--factory-app", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--flow", choices=["all", "install", "dap", "dm"], default="all")
    parser.add_argument("--cleanup", action="store_true")
    parser.add_argument("--journal", type=Path, default=Path("j3r452-cleanup.json"))
    parser.add_argument("--binary", default=os.environ.get("GPSHELL3_BIN", "gpshell3"))
    options = parser.parse_args()
    binary = shutil.which(options.binary)
    if (not binary or (options.kv is not None and not 1 <= options.kv <= 255)
            or (options.isd and not re.fullmatch(r"(?:[0-9A-F]{2}){5,16}", options.isd))):
        parser.error("check the binary, ISD AID and key version")
    with tempfile.TemporaryDirectory() as directory:
        for kind in ("private", "public"):
            filename = f"ecc_{kind}_key_test.pem"
            fixture = HERE / filename
            if not fixture.exists():
                fixture = HERE.parents[2] / "globalplatform" / "src" / filename
            shutil.copyfile(fixture, Path(directory) / f"{kind}.pem")
        client = Client(str(Path(binary).resolve()), directory)
        try:
            execute(client, options)
        finally:
            client.close()


if __name__ == "__main__":
    try:
        main()
    except (CardError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Smoke test failed: {error}")
