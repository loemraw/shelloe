#!/usr/bin/env python3
"""Vendor xterm.js and its add-ons into web/vendor/.

The pins are in vendor-xterm.json, next to this script: each npm package's
version, its tarball's sha512 integrity, the files to take from it, and its
TypeScript declarations.

Downloads the pinned npm tarballs, checks each against its pinned integrity,
and writes the listed files unmodified into web/vendor/. Anything else in
web/vendor/ is deleted. Nothing is written if a download fails
verification or a listed file is missing from its tarball.

With --types, writes the declarations too, for checking the types of the
page's JavaScript. The page itself doesn't use them.

To move to a new version, change the version and the integrity in the pins.
The integrity is the registry's dist.integrity:

    curl -s https://registry.npmjs.org/<name>/<version>

js-base64 is bundled inside addon-clipboard.mjs and only its license is
shipped. Pin the version that bundle contains: the VERSION it exports.
"""

import base64
import hashlib
import io
import json
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

PINS = json.loads(Path(__file__).resolve().with_suffix(".json").read_text())

VENDOR_DIR = Path(__file__).resolve().parent.parent / "web" / "vendor"


def tarball_url(name, version):
    bare_name = name.split("/")[-1]
    return f"https://registry.npmjs.org/{name}/-/{bare_name}-{version}.tgz"


def fetch_verified(pin):
    with urllib.request.urlopen(tarball_url(pin["name"], pin["version"])) as response:
        data = response.read()
    digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
    if "sha512-" + digest != pin["integrity"]:
        sys.exit(f"integrity mismatch for {pin['name']}@{pin['version']}")
    return data


def read_members(pin, files, data):
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member_path, out_name in files.items():
            try:
                member = tar.extractfile(member_path)
            except KeyError:
                member = None
            if member is None:
                sys.exit(f"{pin['name']}@{pin['version']}: missing {member_path}")
            contents[out_name] = member.read()
    return contents


def main():
    with_types = "--types" in sys.argv[1:]
    outputs = {}
    for pin in PINS:
        data = fetch_verified(pin)
        outputs.update(read_members(pin, pin["files"], data))
        if with_types and "types" in pin:
            types = read_members(pin, pin["types"], data)
            outputs.update(types)
            # The declarations name the package. This gives them to the file the page imports.
            for name in types:
                shim = name.removesuffix(".d.ts") + ".d.mts"
                outputs[shim] = f'export * from "{pin["name"]}";\n'.encode()

    VENDOR_DIR.mkdir(parents=True, exist_ok=True)
    for out_name, content in sorted(outputs.items()):
        (VENDOR_DIR / out_name).write_bytes(content)
        print(f"wrote web/vendor/{out_name}")
    for path in VENDOR_DIR.iterdir():
        if path.name in outputs:
            continue
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
        print(f"removed web/vendor/{path.name}")


main()
