"""Local controller utilities. Credentials are consumed by AWS CLI, never staged."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def command(args, *, capture=False, input_text=None, env=None):
    result = subprocess.run(
        [str(arg) for arg in args], check=True, text=True,
        input=input_text, stdout=subprocess.PIPE if capture else sys.stderr,
        stderr=subprocess.PIPE if capture else None, env=env,
    )
    return result.stdout if capture else None


def aws(region, *args):
    return json.loads(command(
        ["aws", "--region", region, "--no-cli-pager", *args, "--output", "json"],
        capture=True,
    ) or "{}")


def stack(region, name):
    return aws(region, "cloudformation", "describe-stacks", "--stack-name", name)["Stacks"][0]


def optional_stack(region, name):
    try:
        return stack(region, name)
    except subprocess.CalledProcessError as exc:
        if "ValidationError" in (exc.stderr or "") and "does not exist" in exc.stderr:
            return None
        raise


def outputs(value):
    return {item["OutputKey"]: item["OutputValue"] for item in value.get("Outputs", [])}


def emit(value, destination=None):
    text = json.dumps(value, indent=2) + "\n"
    if destination:
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            os.chmod(temporary, 0o600)
            stream.write(text)
        temporary.replace(path)
    print(text, end="")


def run_main(main):
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, KeyError) as exc:
        detail = getattr(exc, "stderr", None) or str(exc)
        print(f"ERROR: {detail}", file=sys.stderr)
        raise SystemExit(1) from None
