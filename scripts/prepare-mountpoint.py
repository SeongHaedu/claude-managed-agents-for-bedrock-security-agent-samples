#!/usr/bin/env python3
"""Prepare pinned Mountpoint and libfuse files on the online host, without installing packages."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import urllib.request

from _common import ROOT, emit, run_main
from assets import check_elf, sha256


def archive_bytes(spec, local):
    if local:
        data = local.read_bytes()
    else:
        with urllib.request.urlopen(spec["url"], timeout=60) as response:
            data = response.read(256 * 1024 * 1024 + 1)
    if len(data) > 256 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != spec["sha256"]:
        raise ValueError(f"Archive SHA-256/size mismatch for {spec['url']}")
    return data


def copy_members(data, mapping, destination):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        available = {item.name.removeprefix("./"): item for item in archive.getmembers()}
        for original, target in mapping.items():
            member = available.get(original)
            if member is None or not member.isfile():
                raise ValueError(f"Archive lacks a regular file: {original}")
            path = destination / target
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as stream:
                path.write_bytes(stream.read())
            path.chmod(0o755 if target == "mount-s3" else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--mountpoint-archive", type=Path, help="Use an already downloaded pinned release instead of HTTPS.")
    parser.add_argument("--libfuse-deb", type=Path, help="Use an already downloaded pinned package instead of HTTPS.")
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("The dependency destination exists; choose a new directory.")
    pins = json.loads((ROOT / "container/dependencies.json").read_text())
    mount_data = archive_bytes(pins["mountpoint"], args.mountpoint_archive)
    fuse_data = archive_bytes(pins["libfuse"], args.libfuse_deb)
    # `ar` reads a .deb as an archive; no dpkg/apt installation or package
    # maintainer script is run. Python itself comes from the prepared base.
    with tempfile.TemporaryDirectory(prefix="cma-libfuse-") as temporary:
        package = Path(temporary) / "libfuse.deb"
        package.write_bytes(fuse_data)
        members = subprocess.check_output(["ar", "t", str(package)], text=True).splitlines()
        names = [name.strip() for name in members if name.strip().startswith("data.tar.")]
        if len(names) != 1:
            raise ValueError("libfuse package must have one data.tar archive.")
        payload = subprocess.check_output(["ar", "p", str(package), names[0]])
    args.output.mkdir(parents=True)
    args.output.chmod(0o700)
    copy_members(mount_data, {
        "bin/mount-s3": "mount-s3",
        "LICENSE": "licenses/mountpoint-s3/LICENSE",
        "NOTICE": "licenses/mountpoint-s3/NOTICE",
        "THIRD_PARTY_LICENSES": "licenses/mountpoint-s3/THIRD_PARTY_LICENSES",
    }, args.output)
    copy_members(payload, {
        "lib/aarch64-linux-gnu/libfuse.so.2.9.9": "libfuse.so.2",
        "usr/share/doc/libfuse2/copyright": "licenses/libfuse2/copyright",
    }, args.output)
    hashes = {}
    for name in ["mount-s3", "libfuse.so.2"]:
        path = args.output / name
        hashes[name] = sha256(path)
        check_elf(path, hashes[name])
    emit({"directory": str(args.output.resolve()), "sha256": hashes, "archives": pins},
         args.output / "dependency-manifest.json")


if __name__ == "__main__":
    run_main(main)
