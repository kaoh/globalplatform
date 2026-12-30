"""Record native dependency versions selected by a packaging build."""

import argparse
import json
import re
import subprocess
from pathlib import Path
from urllib.parse import quote
from zipfile import ZipFile

VENDORS = {
    "openssl": "openssl", "zlib": "zlib", "pcsc-lite": "muscle",
    "cjson": "cjson_project", "minizip": "minizip_project",
}
ROOT = Path(__file__).resolve().parents[2]


def component(name, version):
    purl = f"pkg:generic/{name}@{version}"
    return {"type": "library", "name": name, "version": version,
            "bom-ref": purl, "purl": purl,
            "cpe": f"cpe:2.3:a:{VENDORS[name]}:{name}:{version}:*:*:*:*:*:*:*"}


def write_inventory(directory, target, components, properties=None):
    if not components:
        raise ValueError(f"Empty inventory for {target}")
    inventory = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                 "metadata": {"component": {"type": "application", "name": target}},
                 "components": components}
    if properties:
        inventory["metadata"]["properties"] = properties
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"native-{target}.cdx.json").write_text(
        json.dumps(inventory, indent=2) + "\n", encoding="utf-8")


def value(path, expression):
    match = re.search(expression, path.read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise ValueError(f"Missing version in {path}")
    return match[1]


def verify_windows_bundle(pattern, versions):
    archive, = Path.cwd().glob(pattern)
    with ZipFile(archive) as bundle:
        for name, prefix, banner in (("openssl", "libcrypto", "OpenSSL"),
                                     ("zlib", "zlib", "inflate")):
            dlls = [path for path in bundle.namelist()
                    if Path(path).name.lower().startswith(prefix) and path.lower().endswith(".dll")]
            expected = f"{banner} {versions[name]} ".encode("ascii")
            if not dlls or any(expected not in bundle.read(path) for path in dlls):
                raise ValueError(f"{archive}: missing or mismatched {name} DLL")


def build(args):
    cache = dict(re.findall(r"^([\w-]+):\w+=(.*)$",
                            (args.build / "CMakeCache.txt").read_text(encoding="utf-8"), re.M))
    openssl = Path(cache["OPENSSL_INCLUDE_DIR"]) / "openssl/opensslv.h"
    zlib = Path(cache["ZLIB_INCLUDE_DIR"]) / "zlib.h"
    versions = {
        "openssl": value(openssl, r'^#\s*define OPENSSL_VERSION_STR\s+"([^"]+)"'),
        "zlib": value(zlib, r'^#\s*define ZLIB_VERSION\s+"([^"]+)"'),
        "minizip": value(ROOT / "globalplatform/src/unzip/unzip.c", r"^\s*Version ([\w.]+),"),
    }
    if cache["TOOLS"] == "ON":
        header = ROOT / "gpshell/src/cJSON.h"
        versions["cjson"] = ".".join(value(header, rf"^#define CJSON_VERSION_{part}\s+(\d+)")
                                     for part in ("MAJOR", "MINOR", "PATCH"))
    if args.target.startswith("linux-"):
        versions["pcsc-lite"] = cache["PCSC_VERSION"]
    if args.zip:
        verify_windows_bundle(args.zip, versions)

    components = []
    packages = {"openssl": "libssl-dev", "zlib": "zlib1g-dev", "pcsc-lite": "libpcsclite-dev"}
    for name, version in versions.items():
        if not version:
            raise ValueError(f"Missing {name} version")
        record = component(name, version)
        if args.target.startswith("linux-") and name in packages:
            # Package jobs install these libraries from the Ubuntu runner's apt archive.
            source, revision = subprocess.check_output(
                ["dpkg-query", "-W", "-f=${source:Package} ${source:Version}", packages[name]],
                text=True).split()
            purl = f"pkg:deb/ubuntu/{source}@{quote(revision, safe='')}"
            record.update(name=source, version=revision, purl=purl)
            record["bom-ref"] = purl
        components.append(record)
    properties = []
    if args.target.startswith("linux-"):
        release = value(Path("/etc/os-release"), r'^VERSION_ID="([0-9.]+)"')
        properties.append({"name": "ubuntu:version", "value": release})
    write_inventory(args.output, args.target, components, properties)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("target")
    parser.add_argument("--zip", help="Validate DLL versions in exactly one matching Windows ZIP")
    parser.add_argument("--output", type=Path, default=Path("inventories"))
    build(parser.parse_args())
