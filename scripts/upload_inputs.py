"""Upload authored Skills and the local fixture; report writes belong to the controller."""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path

from _common import ROOT, aws, emit, run_main
from deploy import selected_foundation


def files_below(directory):
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError(f"Expected a regular directory: {directory}")
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not uploaded: {path}")
        if any(part.startswith(".") or part == "__pycache__" for part in relative.parts):
            continue
        if path.is_file() and path.suffix not in (".pyc", ".pyo"):
            yield path, relative.as_posix()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack", required=True)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"), required=not os.environ.get("AWS_REGION"))
    parser.add_argument("--skills", type=Path, default=ROOT / "agents",
                        help="Directory whose immediate children contain authored SKILL.md files.")
    parser.add_argument("--repository", type=Path, default=ROOT / "fixtures" / "repository")
    parser.add_argument("--output", help="Save the uploaded-key/checksum manifest locally.")
    args = parser.parse_args()
    _, values = selected_foundation(args)
    if not list(args.skills.glob("*/SKILL.md")):
        raise ValueError("--skills must contain at least one <skill-name>/SKILL.md.")
    for name in ("repository", "reference"):
        if (args.skills / name).exists():
            raise ValueError(f"The skill name '{name}' is reserved for the read-only fixtures.")
    uploads = [(path, f"skills/{relative}") for path, relative in files_below(args.skills)]
    source = [(path, f"skills/repository/{relative}") for path, relative in files_below(args.repository)]
    if not source:
        raise ValueError("The repository fixture is empty.")
    uploads.extend(source)
    # Comparison code is separate from the reviewed snapshot and is supplied
    # only for the shipped exercise, never for a user-selected repository.
    if args.repository.resolve() == (ROOT / "fixtures" / "repository").resolve():
        uploads.extend(
            (path, f"skills/reference/{relative}")
            for path, relative in files_below(ROOT / "fixtures" / "reference")
        )
    # No sync --delete: never remove keys from another run.
    manifest = []
    for path, key in uploads:
        data = path.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        aws(args.region, "s3api", "put-object", "--bucket", values["SourceBucketName"],
            "--key", key, "--body", str(path), "--server-side-encryption", "AES256",
            "--metadata", f"sha256={sha256}")
        manifest.append({"key": key, "sha256": sha256, "bytes": len(data)})
    emit({
        "bucket": values["SourceBucketName"], "skills_s3_uri": f"s3://{values['SourceBucketName']}/skills/",
        "mount_path": "/mnt/skills", "repository_path": "/mnt/skills/repository",
        "objects": manifest,
    }, args.output)


if __name__ == "__main__":
    run_main(main)
