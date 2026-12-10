"""Prepare dependencies online, then build from an allowlisted offline context."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tempfile
import zipfile

from _common import ROOT, command, emit, run_main


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def check_elf(path, expected):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("Supply a 64-character SHA-256 obtained from a trusted source.")
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Expected a regular binary file: {path}")
    with path.open("rb") as stream:
        header = stream.read(64)
    if len(header) < 64 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack("<H", header[18:20])[0] != 183:
        raise ValueError(f"Not a little-endian Linux AArch64 ELF64 binary: {path}")
    if sha256(path) != expected.lower():
        raise ValueError(f"SHA-256 mismatch: {path}")


def runner_path(directory):
    candidates = [directory / "bin/cma-tool-runner-linux-arm64",
                  directory / "cma-tool-runner-linux-arm64", directory / "cma-tool-runner"]
    found = [path for path in candidates if path.is_file()]
    if len(found) != 1:
        raise ValueError("runner-dir must contain exactly one cma-tool-runner-linux-arm64 (or bin/ version).")
    return found[0]


def notice_path(directory, name):
    candidates = [directory / name, directory / "image" / name]
    found = [path for path in candidates if path.is_file() and not path.is_symlink()]
    if not found:
        raise ValueError(f"Official runner distribution is missing {name}.")
    return found[0]


def unpack_runner(archive_path, destination):
    """Read only the ARM64 binary and notices; do not extract an archive tree."""
    requested = {"cma-tool-runner-linux-arm64": "cma-tool-runner-linux-arm64",
                 "LICENSE": "LICENSE", "NOTICE": "NOTICE", "THIRD-PARTY-NOTICES": "THIRD-PARTY-NOTICES"}
    with zipfile.ZipFile(archive_path) as archive:
        for basename, output in requested.items():
            candidates = [member for member in archive.infolist()
                          if Path(member.filename).name == basename and not member.is_dir()]
            if not candidates:
                raise ValueError(f"Official runner ZIP is missing {basename}.")
            # A release can place notices both at its root and under image/.
            # Prefer the shallower path without extracting unrelated code.
            candidates.sort(key=lambda member: len(Path(member.filename).parts))
            selected = candidates[0]
            if selected.file_size > (256 * 1024 * 1024 if basename.startswith("cma-tool") else 4 * 1024 * 1024):
                raise ValueError(f"Unexpected archive member size: {basename}")
            mode = selected.external_attr >> 16
            if (mode & 0o170000) == 0o120000:
                raise ValueError(f"Archive member must not be a symlink: {basename}")
            (destination / output).write_bytes(archive.read(selected))


def check_notices(directory):
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("--mount-licenses must be a directory of Mountpoint/libfuse licenses and notices.")
    paths = []
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if path.is_symlink() or any(part.startswith(".") for part in relative.parts):
            raise ValueError(f"Unexpected symlink or hidden item in notices: {path}")
        if path.is_file():
            if path.name.lower() in {"credentials", "config"} or path.suffix in {".pem", ".key"}:
                raise ValueError(f"Credential-like file cannot be staged as a notice: {path}")
            if path.stat().st_size > 2 * 1024 * 1024:
                raise ValueError(f"Notice file is too large: {path}")
            path.read_text(encoding="utf-8")  # Notices must be text, not unrelated binaries.
            paths.append(path)
    if not paths:
        raise ValueError("No license or notice files were supplied for Mountpoint/libfuse.")
    return paths


def prepare(args):
    runner = runner_path(args.runner_dir)
    for binary, expected in [(runner, args.runner_sha256),
                             (args.mount_s3, args.mount_s3_sha256),
                             (args.libfuse, args.libfuse_sha256)]:
        check_elf(binary, expected)
    notices = [(name, notice_path(args.runner_dir, name))
               for name in ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"]]
    mount_notices = check_notices(args.mount_licenses)
    if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", args.base_image):
        raise ValueError("--base-image must be pinned with @sha256:<digest>.")
    if args.output.exists():
        raise ValueError("The assets destination already exists; use a new directory.")
    # Only the preparation host needs registry access. Docker handles host
    # credentials; none are passed through ARG/ENV, RUN, or the build context.
    if not args.skip_base_pull:
        command(["docker", "pull", "--platform", "linux/arm64", args.base_image])
    metadata = json.loads(command(["docker", "image", "inspect", args.base_image], capture=True))[0]
    if metadata["Architecture"] != "arm64" or metadata["Os"] != "linux":
        raise ValueError("The prepared base must be Linux ARM64.")
    args.output.mkdir(parents=True)
    os.chmod(args.output, 0o700)
    context = args.output / "context"
    context.mkdir()
    (context / "runner-notices").mkdir()
    (context / "mount-notices").mkdir()
    (context / "workspace").mkdir()
    (context / "workspace/.keep").write_text("", encoding="utf-8")
    for source, destination in [
        (runner, "cma-tool-runner"), (args.mount_s3, "mount-s3"), (args.libfuse, "libfuse.so.2"),
        (ROOT / "container/Dockerfile", "Dockerfile"), (ROOT / "scripts/network-check.py", "network-check.py"),
    ]:
        shutil.copyfile(source, context / destination)
    for name, path in notices:
        shutil.copyfile(path, context / "runner-notices" / name)
    for path in mount_notices:
        destination = context / "mount-notices" / path.relative_to(args.mount_licenses)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    local_base = "cma-security-python-base:" + metadata["Id"].split(":")[-1]
    command(["docker", "tag", args.base_image, local_base])
    command(["docker", "save", "--output", args.output / "base-image.tar", local_base])
    manifest = {
        "version": 1, "base_source": args.base_image, "base_image_id": metadata["Id"],
        "local_base": local_base,
        "files": {path.relative_to(args.output).as_posix(): sha256(path)
                  for path in sorted(args.output.rglob("*")) if path.is_file()},
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    emit({"assets": str(args.output.resolve()), "manifest": str((args.output / "manifest.json").resolve()),
          "next": "Transfer this entire private assets directory to the offline Docker builder."})


def verified_manifest(assets):
    manifest = json.loads((assets / "manifest.json").read_text())
    if manifest.get("version") != 1:
        raise ValueError("Unsupported assets manifest version.")
    expected = manifest["files"]
    if not isinstance(expected, dict):
        raise ValueError("Invalid asset checksums.")
    actual = set()
    for path in assets.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are forbidden in build assets: {path}")
        if path.is_file() and path != assets / "manifest.json":
            actual.add(path.relative_to(assets).as_posix())
    if actual != set(expected):
        raise ValueError("The asset file inventory changed after preparation.")
    for relative, digest in expected.items():
        if relative.startswith("/") or ".." in Path(relative).parts or sha256(assets / relative) != digest:
            raise ValueError(f"Build asset checksum mismatch: {relative}")
    # Do not accept a substituted Dockerfile or diagnostics from a different
    # sample revision. Re-prepare assets after updating this repository.
    for source, target in [(ROOT / "container/Dockerfile", assets / "context/Dockerfile"),
                           (ROOT / "scripts/network-check.py", assets / "context/network-check.py")]:
        if sha256(source) != sha256(target):
            raise ValueError("Prepared assets were created from another sample revision; prepare them again.")
    required = {"Dockerfile", "cma-tool-runner", "mount-s3", "libfuse.so.2", "network-check.py",
                "runner-notices", "mount-notices", "workspace"}
    if {path.name for path in (assets / "context").iterdir()} != required:
        raise ValueError("The build context contains unexpected files.")
    return manifest


def build(args):
    manifest = verified_manifest(args.assets)
    command(["docker", "load", "--input", args.assets / "base-image.tar"])
    metadata = json.loads(command(["docker", "image", "inspect", manifest["local_base"]], capture=True))[0]
    if metadata["Id"] != manifest["base_image_id"] or metadata["Architecture"] != "arm64":
        raise ValueError("Loaded base identity/architecture does not match the manifest.")
    # Use the docker driver, which shares the engine's loaded image store.
    # A docker-container builder cannot see `docker load`'s local images.
    builder = args.builder or command(["docker", "context", "show"], capture=True).strip()
    inspection = command(["docker", "buildx", "inspect", builder], capture=True)
    driver = next((line.split(":", 1)[1].strip() for line in inspection.splitlines()
                   if line.strip().startswith("Driver:")), None)
    if driver != "docker":
        raise ValueError("Offline builds require --builder NAME using the docker driver for the current Docker engine.")
    command([
        "docker", "buildx", "build", "--builder", builder, "--pull=false", "--network=none",
        "--platform", "linux/arm64", "--load", "--tag", args.tag,
        "--build-arg", f"BASE_IMAGE={manifest['local_base']}",
        "--file", args.assets / "context/Dockerfile", args.assets / "context",
    ])
    smoke = "skipped"
    if not args.skip_smoke:
        command([
            "docker", "run", "--rm", "--network=none", "--platform", "linux/arm64",
            "--user", "65534:65534", "--entrypoint", "/bin/sh", args.tag, "-eu", "-c",
            "python3 -c 'import ctypes,os,sqlite3,ssl,sys; assert os.getuid()==65534; "
            "assert sys.version_info[:2]==(3,12); ctypes.CDLL(\"libfuse.so.2\"); "
            "assert sqlite3.connect(\":memory:\").execute(\"select 1\").fetchone()==(1,); "
            "assert ssl.create_default_context().get_ca_certs()'; "
            "/usr/local/bin/mount-s3 --version",
        ])
        # The runner does not implement --help. Start its real AgentCore
        # listener on loopback inside a network-disabled container instead.
        ping_check = """
import subprocess, time, urllib.request
runner = subprocess.Popen(
    ["/opt/cma/bin/cma-tool-runner", "agentcore", "--tool-user=65534:65534"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if runner.poll() is not None:
            raise RuntimeError("tool runner exited before becoming healthy")
        try:
            with urllib.request.urlopen("http://127.0.0.1:8080/ping", timeout=1) as response:
                assert response.status == 200
                print("tool runner /ping: HTTP 200")
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("tool runner /ping did not become healthy")
finally:
    runner.terminate()
    try:
        runner.wait(timeout=3)
    except subprocess.TimeoutExpired:
        runner.kill()
        runner.wait()
"""
        command([
            "docker", "run", "--rm", "--network=none", "--platform", "linux/arm64",
            "--user", "0:0", "--entrypoint", "python3", args.tag, "-c", ping_check,
        ])
        smoke = "passed"
    emit({"image": args.tag, "platform": "linux/arm64", "container_smoke": smoke,
          "published": False, "runtime_mount_test": "requires AgentCore Runtime V2"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    stage = commands.add_parser("prepare", help="Online preparation; local files only, no AWS resource changes or pushes.")
    runner_source = stage.add_mutually_exclusive_group(required=True)
    runner_source.add_argument("--runner-dir", type=Path, help="Extracted official distribution.")
    runner_source.add_argument("--runner-archive", type=Path, help="Official user-downloaded runner ZIP (not redistributed).")
    stage.add_argument("--runner-sha256", required=True)
    stage.add_argument("--mount-s3", type=Path, required=True)
    stage.add_argument("--mount-s3-sha256", required=True)
    stage.add_argument("--libfuse", type=Path, required=True)
    stage.add_argument("--libfuse-sha256", required=True)
    stage.add_argument("--mount-licenses", type=Path, required=True)
    stage.add_argument("--base-image", required=True,
                       help="Pinned Python 3.12 Bookworm ARM64 image, from an approved registry or ECR mirror.")
    stage.add_argument("--skip-base-pull", action="store_true",
                       help="Use the specified digest already in the local Docker image store; no registry pull.")
    stage.add_argument("--output", type=Path, required=True)
    build_parser = commands.add_parser("build", help="Copy-only final build from a complete prepared assets directory.")
    build_parser.add_argument("--assets", type=Path, required=True)
    build_parser.add_argument("--tag", required=True)
    build_parser.add_argument("--builder", help="Docker-driver builder on the current engine; defaults to the current context name.")
    build_parser.add_argument("--skip-smoke", action="store_true", help="Skip local ARM64 execution if no emulator is installed.")
    args = parser.parse_args()
    if args.phase == "prepare" and args.runner_archive:
        # Temp extraction includes only allowlisted bytes; no archive paths
        # are joined to the filesystem and no archive code is executed.
        with tempfile.TemporaryDirectory(prefix="cma-runner-") as temporary:
            directory = Path(temporary)
            unpack_runner(args.runner_archive, directory)
            args.runner_dir = directory
            prepare(args)
    elif args.phase == "prepare":
        prepare(args)
    else:
        build(args)


if __name__ == "__main__":
    run_main(main)
