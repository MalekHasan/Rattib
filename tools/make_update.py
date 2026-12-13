#!/usr/bin/env python3
"""Writes rattib-update.json for a release, and signs it.

    python3 tools/make_update.py <folder with the release files> <version>

The folder holds the files people download (rattib-windows-x64.exe,
rattib-linux-x64, rattib-macos-arm64.dmg, rattib-macos-x86_64.dmg; any that are
missing are left out). The list gets each file's size and SHA-256, and the notes
for this version from res/notes.json if there are any.

With RATTIB_SIGN_KEY set (the release key's 32-byte secret as 64 hex digits) it
also writes rattib-update.json.sig. Rattib installs an update only if that
signature matches one of the keys in res/update-key.txt.
Needs: pip install cryptography (only for signing).
"""

import hashlib
import json
import os
import sys

FILES = {
    "windows-x64": "rattib-windows-x64.exe",
    "linux-x64": "rattib-linux-x64",
    "macos-arm64": "rattib-macos-arm64.dmg",
    # (the workflow names the Intel build after its architecture)
    "macos-x64": "rattib-macos-x86_64.dmg",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    folder, version = sys.argv[1], sys.argv[2].lstrip("v")
    if len(version.split(".")) != 3 or not all(p.isdigit() for p in version.split(".")):
        print(f"not a release version: {version}")
        return 2
    files = {}
    for platform, name in FILES.items():
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            files[platform] = {"name": name, "size": os.path.getsize(path), "sha256": sha256(path)}
    if not files:
        print(f"none of {', '.join(FILES.values())} in {folder}")
        return 1
    notes = {}
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        with open(os.path.join(here, "..", "res", "notes.json"), encoding="utf-8") as f:
            notes = json.load(f).get(version, {})
    except FileNotFoundError:
        pass
    manifest = {"app": "rattib", "version": version, "notes": notes, "files": files}
    data = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode("utf-8")
    out = os.path.join(folder, "rattib-update.json")
    with open(out, "wb") as f:
        f.write(data)
    print(f"wrote {out}: {version}, {', '.join(files)}")

    key = os.environ.get("RATTIB_SIGN_KEY", "").strip()
    if not key:
        print("RATTIB_SIGN_KEY is not set: the list is NOT signed, and Rattib will not offer this release as an update")
        return 0
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key))
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    with open(os.path.join(here, "..", "res", "update-key.txt"), encoding="utf-8") as f:
        known = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if pub not in known:
        print(f"the signing key {pub} is not in res/update-key.txt: Rattib would refuse this update")
        return 1
    with open(out + ".sig", "w") as f:
        f.write(k.sign(data).hex() + "\n")
    print(f"signed with {pub}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
