"""Load the inventories for GitHub's latest published stable release."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from inventory import component, write_inventory

RELEASE_TARGETS = ("linux-static", "macos-static", "windows-static", "sdk-x64", "sdk-x86")
LEGACY_CHECKSUMS = "1f152c1cb1ea1c39592e26c2d22d2ada583471cefe4e438eaad379f72a0df9ae"


def download(repo, asset):
    data = subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream",
                                    f"repos/{repo}/releases/assets/{asset['id']}"])
    if "sha256:" + hashlib.sha256(data).hexdigest() != asset["digest"]:
        raise ValueError(f"Digest mismatch: {asset['name']}")
    return data


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    release = json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/releases/latest"]))
    tag = release["tag_name"]
    print(f"Scanning {repo} release {tag}", flush=True)
    assets = {asset["name"]: asset for asset in release["assets"]}
    checksums = download(repo, assets["SHA256SUMS"])
    manifest = {}
    for line in checksums.decode().splitlines():
        digest, name = line.split(maxsplit=1)
        if name in manifest or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Invalid checksum manifest")
        manifest[name] = "sha256:" + digest
    if manifest != {name: asset["digest"] for name, asset in assets.items() if name != "SHA256SUMS"}:
        raise ValueError("Release asset digests do not match SHA256SUMS")

    directory = Path("inventories")
    directory.mkdir()
    if tag == "3.0.0" and hashlib.sha256(checksums).hexdigest() == LEGACY_CHECKSUMS:
        # Versions recovered from these exact release assets. The release predates SBOMs.
        for target in RELEASE_TARGETS:
            versions = {"minizip": "1.01e", "openssl": "3.6.3", "zlib": "1.3.1"}
            if target == "linux-static":
                versions.update({"openssl": "3.0.2", "zlib": "1.2.11", "pcsc-lite": "1.9.5"})
            elif target == "macos-static":
                versions["zlib"] = "1.2.12"  # System dylib interface recorded in the Mach-O.
            write_inventory(directory, target, [component(k, v) for k, v in versions.items()])
    else:
        for target in RELEASE_TARGETS:
            name = f"native-{target}.cdx.json"
            (directory / name).write_bytes(download(repo, assets[name]))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print(f"Release: [{tag}]({release['html_url']})", file=summary)


if __name__ == "__main__":
    main()
