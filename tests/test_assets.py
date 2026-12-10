"""Stage B asset isolation and credential regressions; AWS and Docker are mocked."""
from __future__ import annotations

import configparser
import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import _common
import assets
import deploy


REGION = "us-west-2"
ACCOUNT = "0" * 12
STACK = "asset-test"
STACK_ID = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/{STACK}/original"
REPOSITORY = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/owned-images"
BASE_DIGEST = "sha256:" + "a" * 64
FETCH_DIGEST = "sha256:" + "b" * 64
HOST_SECRETS = ("host-access-key", "host-secret-key", "host-session-token")
ROLE_SECRETS = {
    "AccessKeyId": "temporary-build-access-key",
    "SecretAccessKey": "temporary-build-secret-key",
    "SessionToken": "temporary-build-session-token",
}
LOGIN_PASSWORD = "mock-ecr-login-password"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def elf(path):
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", header, 18, 183)
    return write_file(path, bytes(header) + path.name.encode())


@pytest.fixture
def staged(tmp_path, monkeypatch):
    """Use real preparation/validation with synthetic, isolated local inputs."""
    source = tmp_path / "source"
    for relative in ("container/Dockerfile", "scripts/network-check.py"):
        write_file(source / relative, (ROOT / relative).read_bytes())
    runner_dir = tmp_path / "distribution"
    runner = elf(runner_dir / "bin/cma-tool-runner-linux-arm64")
    mount = elf(tmp_path / "mount-s3")
    fuse = elf(tmp_path / "libfuse.so.2")
    expected_files = {
        "cma-tool-runner": runner,
        "mount-s3": mount,
        "libfuse.so.2": fuse,
        "network-check.py": source / "scripts/network-check.py",
    }
    for name in ("LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"):
        expected_files["runner-notices/" + name] = write_file(
            runner_dir / name, f"Official runner {name}\n".encode())
    notices = tmp_path / "mount-licenses"
    for name in ("LICENSE", "libfuse/COPYING"):
        expected_files["mount-notices/" + name] = write_file(
            notices / name, f"Mountpoint/libfuse {name}\n".encode())

    # These files would leak if preparation archived a directory or the repo.
    private_content = "\n".join(HOST_SECRETS).encode()
    for directory in (source, runner_dir, tmp_path / "home"):
        write_file(directory / ".aws/credentials", private_content)
        write_file(directory / ".aws/config", b"[profile deployment]\n")
        write_file(directory / ".git/config", b"private repository metadata\n")
        write_file(directory / "unrelated.py", b"private source code\n")
    write_file(runner_dir / "Dockerfile", b"FROM unrelated\n")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "home/.aws/credentials"))
    for name, value in zip(
        ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"), HOST_SECRETS
    ):
        monkeypatch.setenv(name, value)

    values = {
        "RepositoryName": "owned-images", "RepositoryUri": REPOSITORY,
        "BuildAssetsBucketName": "owned-build-assets",
        "BuildAssetsRoleArn": f"arn:aws:iam::{ACCOUNT}:role/build-assets",
        "SourceBucketName": "owned-source", "ResultsBucketName": "owned-results",
    }
    foundation = {
        "StackId": STACK_ID, "StackStatus": "CREATE_COMPLETE",
        "Tags": [{"Key": "Sample", "Value": "cma-security-review"}],
        "Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in values.items()],
    }
    state = SimpleNamespace(
        source=source, values=values, foundation=foundation, expected_files=expected_files,
        events=[], commands=[], uploads=[], emitted=[], on_build=None,
    )

    def stack(region, name):
        assert (region, name) == (REGION, STACK)
        state.events.append("foundation")
        return foundation

    def aws(region, service, operation, *arguments):
        assert region == REGION
        state.events.append((service, operation, arguments))
        flags = dict(zip(arguments[::2], arguments[1::2]))
        if (service, operation) == ("s3api", "put-object"):
            state.uploads.append((flags, Path(flags["--body"]).read_bytes()))
            return {}
        if (service, operation) == ("ecr", "describe-images"):
            assert flags["--repository-name"] == values["RepositoryName"]
            tag = flags["--image-ids"]
            assert tag.startswith(("imageTag=build-python-", "imageTag=build-awscli-"))
            remote_digest = BASE_DIGEST if tag.startswith("imageTag=build-python-") else FETCH_DIGEST
            return {"imageDetails": [{"imageDigest": remote_digest}]}
        if (service, operation) == ("sts", "assume-role"):
            assert flags["--role-arn"] == values["BuildAssetsRoleArn"]
            assert flags["--duration-seconds"] == "3600"
            return {"Credentials": dict(ROLE_SECRETS)}
        raise AssertionError(f"Unexpected AWS operation: {(service, operation, arguments)}")

    def command(arguments, *, capture=False, input_text=None, env=None):
        argv = [str(item) for item in arguments]
        state.commands.append((argv, input_text))
        state.events.append(tuple(argv[:3]))
        if argv == ["aws", "--region", REGION, "ecr", "get-login-password"]:
            assert capture
            return LOGIN_PASSWORD
        if argv[:2] == ["docker", "login"]:
            assert "--password-stdin" in argv and input_text == LOGIN_PASSWORD
            assert argv[-1] == REPOSITORY.split("/")[0]
            return None
        if argv[:2] == ["docker", "pull"]:
            assert argv[2:4] == ["--platform", "linux/arm64"]
            return None
        if argv[:3] == ["docker", "image", "inspect"]:
            return json.dumps([{"Architecture": "arm64", "Os": "linux", "Id": "sha256:" + "c" * 64}])
        if argv[:3] == ["docker", "buildx", "build"]:
            assert state.on_build is not None, "Build must inspect the live secret before cleanup."
            return state.on_build(argv)
        raise AssertionError(f"Unexpected command: {argv}")

    def forbid_subprocess(*args, **kwargs):
        raise AssertionError("Tests must never launch AWS, Docker, or another subprocess.")

    monkeypatch.setattr(assets, "ROOT", source)
    monkeypatch.setattr(deploy, "stack", stack)
    for module in (assets, deploy, _common):
        monkeypatch.setattr(module, "aws", aws)
        monkeypatch.setattr(module, "command", command)
    monkeypatch.setattr(assets, "emit", state.emitted.append)
    monkeypatch.setattr(subprocess, "run", forbid_subprocess)
    state.prepare_args = SimpleNamespace(
        runner_dir=runner_dir, runner_sha256=digest(runner),
        mount_s3=mount, mount_s3_sha256=digest(mount),
        libfuse=fuse, libfuse_sha256=digest(fuse), mount_licenses=notices,
        base_image="approved/python@sha256:" + "d" * 64,
        fetch_image="approved/awscli@sha256:" + "e" * 64,
        output=tmp_path / "prepared", region=REGION, stack=STACK,
    )
    assets.prepare(state.prepare_args)
    state.directory = state.prepare_args.output
    state.manifest = json.loads((state.directory / "manifest.json").read_text())
    state.build_args = SimpleNamespace(
        assets=state.directory, tag="security:test", builder="isolated-builder", skip_smoke=True,
    )
    return state


def rewrite_manifest(staged):
    (staged.directory / "manifest.json").write_text(json.dumps(staged.manifest))


def test_prepare_uploads_only_allowlisted_files_and_dockerfile_only_context(staged):
    bundle = staged.directory / "assets.tar"
    with tarfile.open(bundle) as archive:
        members = archive.getmembers()
        assert len(members) == len(staged.expected_files)
        assert {member.name for member in members} == set(staged.expected_files)
        for member in members:
            assert member.isfile(), f"Only regular files are allowed: {member.name}"
            assert archive.extractfile(member).read() == staged.expected_files[member.name].read_bytes()
            assert (member.uid, member.gid, member.uname, member.gname, member.mtime) == (0, 0, "", "", 0)
    assert sorted(path.name for path in (staged.directory / "context").iterdir()) == ["Dockerfile"]
    assert (staged.directory / "context/Dockerfile").read_bytes() == (staged.source / "container/Dockerfile").read_bytes()
    assert staged.manifest["version"] == 2
    assert staged.manifest["inputs"] == {name: digest(path) for name, path in staged.expected_files.items()}
    assert staged.manifest["foundation_stack_id"] == STACK_ID
    assert staged.manifest["base_image"] == REPOSITORY + "@" + BASE_DIGEST
    assert staged.manifest["fetch_image"] == REPOSITORY + "@" + FETCH_DIGEST
    assert staged.manifest["artifact_sha256"] == digest(bundle)
    expected_key = f"build-inputs/{digest(bundle)}/assets.tar"
    assert staged.manifest["artifact_s3_uri"] == f"s3://owned-build-assets/{expected_key}"
    assert len(staged.uploads) == 1
    flags, uploaded = staged.uploads[0]
    assert flags["--bucket"] == staged.values["BuildAssetsBucketName"]
    assert flags["--key"] == expected_key and flags["--checksum-algorithm"] == "SHA256"
    assert uploaded == bundle.read_bytes()
    for path in staged.directory.rglob("*"):
        if path.is_file():
            assert all(secret.encode() not in path.read_bytes() for secret in HOST_SECRETS)
    assert assets.verified_manifest(staged.directory) == staged.manifest


@pytest.mark.parametrize("target", [
    "bundle", "context-dockerfile", "source-dockerfile", "source-network-check",
])
def test_verified_manifest_rejects_modified_files(staged, target):
    path = {
        "bundle": staged.directory / "assets.tar",
        "context-dockerfile": staged.directory / "context/Dockerfile",
        "source-dockerfile": staged.source / "container/Dockerfile",
        "source-network-check": staged.source / "scripts/network-check.py",
    }[target]
    path.write_bytes(path.read_bytes() + b"\nmodified\n")
    with pytest.raises(ValueError, match="changed"):
        assets.verified_manifest(staged.directory)


@pytest.mark.parametrize("version", [None, 1, 3, "2"])
def test_verified_manifest_rejects_other_revisions(staged, version):
    staged.manifest["version"] = version
    rewrite_manifest(staged)
    with pytest.raises(ValueError, match="revision"):
        assets.verified_manifest(staged.directory)


@pytest.mark.parametrize("entry", ["credentials", ".dockerignore", "unexpected-directory"])
def test_verified_manifest_rejects_unknown_context_entries(staged, entry):
    path = staged.directory / "context" / entry
    if entry == "unexpected-directory":
        path.mkdir()
    else:
        path.write_text("unexpected input")
    with pytest.raises(ValueError, match="only the Dockerfile"):
        assets.verified_manifest(staged.directory)


@pytest.mark.parametrize("relative", ["assets.tar", "manifest.json", "context/Dockerfile", "context"])
def test_verified_manifest_rejects_symlinks_even_with_identical_contents(staged, tmp_path, relative):
    path = staged.directory / relative
    target = tmp_path / ("linked-" + path.name)
    path.rename(target)
    path.symlink_to(target, target_is_directory=target.is_dir())
    with pytest.raises(ValueError, match="Symbolic links"):
        assets.verified_manifest(staged.directory)


@pytest.mark.parametrize("failure", [False, True], ids=["success", "docker-failure"])
def test_build_uses_only_role_secret_outside_context_and_always_removes_it(staged, failure):
    staged.events.clear()
    staged.commands.clear()
    staged.emitted.clear()
    observed = {}

    def inspect_build(argv):
        options = argv[3:]
        assert options[options.index("--builder") + 1] == staged.build_args.builder
        assert options[options.index("--platform") + 1] == "linux/arm64"
        assert options[options.index("--tag") + 1] == staged.build_args.tag
        assert options[options.index("--no-cache-filter") + 1] == "s3"
        assert "--load" in options
        assert options.count("--secret") == 1
        secret_option = options[options.index("--secret") + 1]
        assert secret_option.startswith("id=aws,src=")
        secret = Path(secret_option.split("src=", 1)[1])
        observed["secret"] = secret
        context = Path(argv[-1])
        assert context == staged.directory / "context"
        assert Path(options[options.index("--file") + 1]) == context / "Dockerfile"
        assert not secret.resolve().is_relative_to(context.resolve())
        assert not secret.resolve().is_relative_to(staged.directory.resolve())
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600
        config = configparser.ConfigParser()
        config.read_string(secret.read_text())
        assert config.sections() == ["default"]
        assert dict(config["default"]) == {
            "aws_access_key_id": ROLE_SECRETS["AccessKeyId"],
            "aws_secret_access_key": ROLE_SECRETS["SecretAccessKey"],
            "aws_session_token": ROLE_SECRETS["SessionToken"],
        }
        build_args = [options[index + 1] for index, flag in enumerate(options) if flag == "--build-arg"]
        assert set(build_args) == {
            f"BASE_IMAGE={REPOSITORY}@{BASE_DIGEST}", f"FETCH_IMAGE={REPOSITORY}@{FETCH_DIGEST}",
            f"ASSETS_S3_URI={staged.manifest['artifact_s3_uri']}",
            f"ASSETS_SHA256={staged.manifest['artifact_sha256']}", f"AWS_REGION={REGION}",
        }
        if failure:
            raise subprocess.CalledProcessError(1, ["docker", "buildx", "build"], stderr="mock build failure")

    staged.on_build = inspect_build
    if failure:
        with pytest.raises(subprocess.CalledProcessError, match="non-zero exit status"):
            assets.build(staged.build_args)
        assert not staged.emitted
    else:
        assets.build(staged.build_args)
        assert staged.emitted[-1]["container_smoke"] == "skipped"
    assert "secret" in observed
    assert not observed["secret"].exists()
    assert not observed["secret"].parent.exists()
    sts_calls = [event for event in staged.events if event[:2] == ("sts", "assume-role")]
    assert len(sts_calls) == 1
    flags = dict(zip(sts_calls[0][2][::2], sts_calls[0][2][1::2]))
    assert flags["--role-arn"] == staged.values["BuildAssetsRoleArn"]
    assert flags["--duration-seconds"] == "3600"
    assert staged.events.index("foundation") < staged.events.index(sts_calls[0])
    assert staged.events.index(sts_calls[0]) < staged.events.index(("docker", "buildx", "build"))
    assert (staged.build_args.region, staged.build_args.stack) == (REGION, STACK)
    for argv, stdin in staged.commands:
        assert all(value not in " ".join(argv) for value in (*HOST_SECRETS, *ROLE_SECRETS.values(), LOGIN_PASSWORD))
        if stdin is not None:
            assert argv[:2] == ["docker", "login"] and stdin == LOGIN_PASSWORD


@pytest.mark.parametrize("identity", ["recreated-stack", "copied-manifest"])
def test_build_rejects_stack_identity_changes_before_sts(staged, identity):
    if identity == "recreated-stack":
        # The stack name, tags and all output values match, but its real ID differs.
        staged.foundation["StackId"] = STACK_ID.replace("/original", "/replacement")
    else:
        staged.manifest["foundation_stack_id"] = STACK_ID.replace(f"/{STACK}/", "/copied-stack/")
        rewrite_manifest(staged)
    assert_build_rejected_before_credentials(staged, "this foundation")


@pytest.mark.parametrize("location", [
    "source-bucket", "results-bucket", "other-bucket", "wrong-prefix", "wrong-digest", "wrong-file",
])
def test_build_rejects_unexpected_s3_location_before_sts(staged, location):
    uri = staged.manifest["artifact_s3_uri"]
    replacements = {
        "source-bucket": ("owned-build-assets", staged.values["SourceBucketName"]),
        "results-bucket": ("owned-build-assets", staged.values["ResultsBucketName"]),
        "other-bucket": ("owned-build-assets", "unrelated-build-assets"),
        "wrong-prefix": ("/build-inputs/", "/other-inputs/"),
        "wrong-digest": (staged.manifest["artifact_sha256"], "f" * 64),
        "wrong-file": ("/assets.tar", "/other.tar"),
    }
    staged.manifest["artifact_s3_uri"] = uri.replace(*replacements[location])
    rewrite_manifest(staged)
    assert_build_rejected_before_credentials(staged, "this foundation")


@pytest.mark.parametrize("image", ["base_image", "fetch_image"])
@pytest.mark.parametrize("reference", [
    "111111111111.dkr.ecr.us-west-2.amazonaws.com/owned-images@" + BASE_DIGEST,
    "000000000000.dkr.ecr.us-east-1.amazonaws.com/owned-images@" + BASE_DIGEST,
    REPOSITORY + "-other@" + BASE_DIGEST,
    REPOSITORY + "/child@" + BASE_DIGEST,
    REPOSITORY + ":latest",
    REPOSITORY + "@sha256:abcd",
    REPOSITORY + "@" + BASE_DIGEST + "\n",
])
def test_build_rejects_unexpected_ecr_or_unpinned_images_before_sts(staged, image, reference):
    staged.manifest[image] = reference
    rewrite_manifest(staged)
    assert_build_rejected_before_credentials(staged, "this foundation's ECR")


def assert_build_rejected_before_credentials(staged, message):
    staged.events.clear()
    staged.commands.clear()
    with pytest.raises(ValueError, match=message):
        assets.build(staged.build_args)
    assert staged.events == ["foundation"]
    assert not staged.commands
