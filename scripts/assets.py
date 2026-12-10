"""Stage private assets in S3, then fetch them with a BuildKit secret."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import tarfile
import tempfile
import zipfile

from _common import ROOT, aws, command, emit, run_main
from deploy import image_digest, selected_foundation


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


def mirror_image(region, values, source, label):
    if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", source):
        raise ValueError(f"{label} image must be pinned with @sha256:<digest>.")
    command(["docker", "pull", "--platform", "linux/arm64", source])
    metadata = json.loads(command(["docker", "image", "inspect", source], capture=True))[0]
    if metadata["Architecture"] != "arm64" or metadata["Os"] != "linux":
        raise ValueError("Build images must be Linux ARM64.")
    tag = label + "-" + metadata["Id"].split(":")[-1]
    digest = image_digest(region, values["RepositoryName"], tag)
    if digest is None:
        uri = values["RepositoryUri"] + ":" + tag
        command(["docker", "tag", source, uri])
        command(["docker", "push", uri])
        digest = image_digest(region, values["RepositoryName"], tag)
    if digest is None:
        raise ValueError("ECR did not return the mirrored image digest.")
    return values["RepositoryUri"] + "@" + digest


def registry_login(region, values):
    password = command(["aws", "--region", region, "ecr", "get-login-password"], capture=True)
    command(["docker", "login", "--username", "AWS", "--password-stdin",
             values["RepositoryUri"].split("/")[0]], input_text=password)


def prepare(args):
    runner = runner_path(args.runner_dir)
    for binary, expected in [(runner, args.runner_sha256),
                             (args.mount_s3, args.mount_s3_sha256),
                             (args.libfuse, args.libfuse_sha256)]:
        check_elf(binary, expected)
    notices = [(name, notice_path(args.runner_dir, name))
               for name in ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"]]
    mount_notices = check_notices(args.mount_licenses)
    for image in (args.base_image, args.fetch_image):
        if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image):
            raise ValueError("Both build images must be pinned with @sha256:<digest>.")
    if args.output.exists():
        raise ValueError("The assets destination already exists; use a new directory.")
    foundation, values = selected_foundation(args)
    registry_login(args.region, values)
    base = mirror_image(args.region, values, args.base_image, "build-python")
    fetch = mirror_image(args.region, values, args.fetch_image, "build-awscli")
    args.output.mkdir(parents=True)
    os.chmod(args.output, 0o700)
    # Only these files enter the content-addressed bundle. No directory tree
    # from the user's machine, AWS profile, or source repository is archived.
    files = [
        (runner, "cma-tool-runner"), (args.mount_s3, "mount-s3"),
        (args.libfuse, "libfuse.so.2"), (ROOT / "scripts/network-check.py", "network-check.py"),
        *[(path, "runner-notices/" + name) for name, path in notices],
        *[(path, "mount-notices/" + path.relative_to(args.mount_licenses).as_posix())
          for path in mount_notices],
    ]
    bundle = args.output / "assets.tar"
    with tarfile.open(bundle, "w") as archive:
        for path, name in files:
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Build input must be a regular file: {path}")
            info = archive.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            info.mode = 0o644
            with path.open("rb") as stream:
                archive.addfile(info, stream)
    digest = sha256(bundle)
    key = f"build-inputs/{digest}/assets.tar"
    aws(args.region, "s3api", "put-object", "--bucket", values["BuildAssetsBucketName"],
        "--key", key, "--body", str(bundle), "--checksum-algorithm", "SHA256")
    context = args.output / "context"
    context.mkdir()
    shutil.copyfile(ROOT / "container/Dockerfile", context / "Dockerfile")
    manifest = {
        "version": 2, "region": args.region, "stack": args.stack,
        "foundation_stack_id": foundation["StackId"],
        "base_image": base, "fetch_image": fetch,
        "artifact_s3_uri": f"s3://{values['BuildAssetsBucketName']}/{key}",
        "artifact_sha256": digest,
        "dockerfile_sha256": sha256(ROOT / "container/Dockerfile"),
        "diagnostic_sha256": sha256(ROOT / "scripts/network-check.py"),
        "inputs": {name: sha256(path) for path, name in files},
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    emit({"assets": str(args.output.resolve()), "manifest": str((args.output / "manifest.json").resolve()),
          "artifact_s3_uri": manifest["artifact_s3_uri"],
          "next": "Run build-image.sh; its fetch stage reads S3 using temporary read-only credentials."})


def verified_manifest(assets):
    manifest = json.loads((assets / "manifest.json").read_text())
    if manifest.get("version") != 2:
        raise ValueError("Prepare a new S3 assets bundle with this sample revision.")
    if not re.fullmatch(r"[a-f0-9]{64}", manifest["artifact_sha256"]):
        raise ValueError("Invalid build bundle digest.")
    for path in assets.rglob("*"):
        if path.is_symlink():
            raise ValueError("Symbolic links are forbidden in build assets.")
    if {path.name for path in (assets / "context").iterdir()} != {"Dockerfile"}:
        raise ValueError("The build context must contain only the Dockerfile.")
    if (sha256(assets / "context/Dockerfile") != manifest["dockerfile_sha256"]
            or sha256(ROOT / "container/Dockerfile") != manifest["dockerfile_sha256"]
            or sha256(ROOT / "scripts/network-check.py") != manifest["diagnostic_sha256"]
            or sha256(assets / "assets.tar") != manifest["artifact_sha256"]):
        raise ValueError("Build inputs changed; prepare a new bundle.")
    return manifest


def build(args):
    manifest = verified_manifest(args.assets)
    args.region, args.stack = manifest["region"], manifest["stack"]
    foundation, values = selected_foundation(args)
    expected_uri = (f"s3://{values['BuildAssetsBucketName']}/build-inputs/"
                    f"{manifest['artifact_sha256']}/assets.tar")
    if foundation["StackId"] != manifest["foundation_stack_id"] or manifest["artifact_s3_uri"] != expected_uri:
        raise ValueError("Build assets do not belong to this foundation.")
    for key in ("base_image", "fetch_image"):
        if not re.fullmatch(re.escape(values["RepositoryUri"]) + r"@sha256:[a-f0-9]{64}", manifest[key]):
            raise ValueError("Build images must be digests in this foundation's ECR.")
    registry_login(args.region, values)
    # The deployment credentials stay on the host. Only this short-lived,
    # GetObject-only role enters BuildKit, outside the build context.
    credentials = aws(args.region, "sts", "assume-role", "--role-arn", values["BuildAssetsRoleArn"],
                      "--role-session-name", "cma-security-build", "--duration-seconds", "3600")["Credentials"]
    with tempfile.TemporaryDirectory(prefix="cma-build-secret-") as directory:
        secret = Path(directory) / "credentials"
        with secret.open("w", encoding="utf-8") as stream:
            os.chmod(secret, 0o600)
            stream.write("[default]\n"
                         f"aws_access_key_id={credentials['AccessKeyId']}\n"
                         f"aws_secret_access_key={credentials['SecretAccessKey']}\n"
                         f"aws_session_token={credentials['SessionToken']}\n")
        command([
            "docker", "buildx", "build",
            *(["--builder", args.builder] if args.builder else []),
            "--platform", "linux/arm64", "--load", "--tag", args.tag,
            "--no-cache-filter", "s3",
            "--secret", f"id=aws,src={secret}",
            "--build-arg", f"BASE_IMAGE={manifest['base_image']}",
            "--build-arg", f"FETCH_IMAGE={manifest['fetch_image']}",
            "--build-arg", f"ASSETS_S3_URI={manifest['artifact_s3_uri']}",
            "--build-arg", f"ASSETS_SHA256={manifest['artifact_sha256']}",
            "--build-arg", f"AWS_REGION={args.region}",
            "--file", args.assets / "context/Dockerfile", args.assets / "context",
        ])
    smoke_test(args)


def smoke_test(args):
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
    stage = commands.add_parser("prepare", help="Prepare assets in the foundation's private S3 and mirror bases to ECR.")
    stage.add_argument("--stack", required=True)
    stage.add_argument("--region", default=os.environ.get("AWS_REGION"), required=not os.environ.get("AWS_REGION"))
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
    stage.add_argument("--fetch-image", required=True, help="Pinned official AWS CLI ARM64 image for the S3 stage.")
    stage.add_argument("--output", type=Path, required=True)
    build_parser = commands.add_parser("build", help="Build using the S3 fetch stage and temporary read-only credentials.")
    build_parser.add_argument("--assets", type=Path, required=True)
    build_parser.add_argument("--tag", required=True)
    build_parser.add_argument("--builder", help="Optional Docker Buildx builder name.")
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
