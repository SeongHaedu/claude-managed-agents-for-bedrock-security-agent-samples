from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from jsonschema import Draft202012Validator, FormatChecker

from .client import text_content
from .resources import resource_path


class InvalidResult(ValueError):
    pass


def schema_for(name: str) -> dict:
    schema = json.loads(resource_path("schemas/report.schema.json").read_text())
    selected = {}

    def include(key):
        if key in selected:
            return
        selected[key] = schema["$defs"][key]
        visit(selected[key])

    def visit(node):
        if isinstance(node, dict):
            if "$ref" in node:
                include(node["$ref"].removeprefix("#/$defs/"))
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    include(name)
    return {
        "$schema": schema["$schema"], "$ref": f"#/$defs/{name}", "$defs": selected
    }


def validate_schema(value, name):
    validator = Draft202012Validator(schema_for(name), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda error: str(error.json_path))
    if errors:
        # Do not echo untrusted model strings into terminal/error reports.
        error = errors[0]
        raise InvalidResult(f"{name}: schema violation at {error.json_path} ({error.validator})")


def strict_json(text: str, name: str):
    if len(text.encode("utf-8")) > 512 * 1024:
        raise InvalidResult("Model response exceeds 512 KiB")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InvalidResult("Duplicate JSON object key")
            result[key] = value
        return result

    def constant(value):
        raise InvalidResult("Non-finite JSON numbers are forbidden")

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise InvalidResult("Expected exactly one JSON object without prose or fences") from exc
    validate_schema(value, name)
    return value


class SourceSnapshot:
    """Only UTF-8 Python source is read; never execute the reviewed repository."""
    def __init__(self, root: Path):
        if root.is_symlink():
            raise InvalidResult("Source root cannot be a symlink")
        self.root = root.resolve(strict=True)
        self.sources = {}
        self.manifest = []
        total = 0
        for path in sorted(self.root.rglob("*")):
            if path.is_symlink():
                raise InvalidResult("Source snapshot cannot contain symlinks")
            if not path.is_file() or path.suffix != ".py":
                continue
            relative = path.relative_to(self.root).as_posix()
            if any(part.startswith(".") for part in PurePosixPath(relative).parts):
                continue
            raw = path.read_bytes()
            total += len(raw)
            if total > 512 * 1024 or len(self.sources) >= 100:
                raise InvalidResult("Exercise supports at most 100 files / 512 KiB of source")
            text = raw.decode("utf-8")
            self.sources[relative] = text
            self.manifest.append({
                "path": relative, "sha256": hashlib.sha256(raw).hexdigest(),
                "lines": len(text.splitlines()),
            })
        if not self.sources:
            raise InvalidResult("No Python source in the review snapshot")
        # Validate locally before any Workflow can create remote resources.
        validate_schema(self.manifest, "manifest")

    def validate_observed_manifest(self, observed):
        """Compare every model-reported source entry, including when findings=[].

        This checks consistency, not an attestation of the remote filesystem.
        The observed manifest is still a model self-report.
        """
        validate_schema(observed, "manifest")
        actual = {item["path"]: item for item in observed}
        expected = {item["path"]: item for item in self.manifest}
        if len(actual) != len(observed):
            raise InvalidResult("Observed source manifest contains duplicate paths")
        if actual != expected:
            raise InvalidResult("Observed full source manifest differs from the controller snapshot")

    def validate_finding(self, finding):
        validate_schema(finding, "finding")
        path = finding["path"]
        parts = PurePosixPath(path).parts
        if path.startswith("/") or ".." in parts or PurePosixPath(path).as_posix() != path:
            raise InvalidResult("Finding path must be canonical and relative")
        if path not in self.sources:
            raise InvalidResult("Finding names a file outside the source snapshot")
        lines = self.sources[path].splitlines()
        start, end = finding["start_line"], finding["end_line"]
        if not (1 <= start <= end <= len(lines)) or end - start > 79:
            raise InvalidResult("Finding line range is outside the source snapshot")
        if finding["code"] != "\n".join(lines[start - 1:end]):
            raise InvalidResult("Finding code does not exactly match the cited lines")
        expected = next(item["sha256"] for item in self.manifest if item["path"] == path)
        if finding["source_sha256"] != expected:
            raise InvalidResult("Finding source hash differs from the controller snapshot")

    def validate_investigation(self, value):
        validate_schema(value, "investigation")
        if value["status"] != "completed":
            raise InvalidResult(f"Investigation did not complete ({value['status']})")
        self.validate_observed_manifest(value["observed_manifest"])
        ids = set()
        for finding in value["findings"]:
            if finding["id"] in ids:
                raise InvalidResult("Duplicate finding ID")
            ids.add(finding["id"])
            self.validate_finding(finding)


def without_final_newline(value):
    """Normalize exactly one terminal CRLF or LF, preserving all other bytes."""
    if value.endswith("\r\n"):
        return value[:-2]
    return value[:-1] if value.endswith("\n") else value


def complete_python_script(command):
    """Recognize a whole quoted heredoc command, with no shell prefix/suffix.

    Reject other command shapes rather than bind a short fragment of model code
    to a larger program that may print something different.
    """
    if not isinstance(command, str):
        return None
    match = re.fullmatch(
        r"(?:PYTHONDONTWRITEBYTECODE=1 )?python3 - <<'([A-Za-z_][A-Za-z0-9_]*)'\n(.*)\n\1",
        without_final_newline(command), re.DOTALL,
    )
    if not match:
        return None
    delimiter, script = match.groups()
    if delimiter in script.splitlines():
        return None
    return script


def validate_verification(value, finding_id, events):
    validate_schema(value, "verification")
    if value["finding_id"] != finding_id:
        raise InvalidResult("Verification returned another candidate's ID")
    reproduction = value["reproduction"]
    if value["verdict"] == "supported" and (
        not reproduction["executed"] or reproduction["exit_code"] != 0
    ):
        raise InvalidResult("Supported verdict requires a successful reproduction claim")
    if not reproduction["executed"]:
        if value["evidence_event_ids"] or reproduction["exit_code"] is not None:
            raise InvalidResult("Unexecuted reproduction cannot claim tool evidence or an exit code")
        return
    if not reproduction["code"].strip() or not reproduction["stdout"].strip():
        raise InvalidResult("Executed reproduction requires nonempty code and stdout")
    by_id = {event["id"]: event for event in events if "id" in event}
    matching = []
    for event in events:
        # Actual CMA built-in execution produces user.tool_result events.
        if event.get("type") != "user.tool_result" or event.get("is_error") is not False:
            continue
        call = by_id.get(event.get("tool_use_id"), {})
        command = call.get("input", {}).get("command", "")
        if call.get("type") != "agent.tool_use" or call.get("name") != "bash":
            continue
        script = complete_python_script(command)
        blocks = event.get("content", [])
        if not blocks or any(
            not isinstance(block, dict) or block.get("type") != "text"
            or not isinstance(block.get("text"), str) for block in blocks
        ):
            continue
        if (
            script is not None
            and without_final_newline(reproduction["code"]) == without_final_newline(script)
            and without_final_newline(reproduction["stdout"]) == without_final_newline(text_content(event))
        ):
            matching.append(event["id"])
    requested = value["evidence_event_ids"]
    if not matching or any(eid not in matching for eid in requested):
        raise InvalidResult("Complete reproduction script/output does not match a successful bash transcript")
    # The model may not see transport event IDs. Associate only exact recorded
    # code/stdout matches; this verifies provenance, not semantic exploitability.
    value["evidence_event_ids"] = requested or matching


def validate_report(report, snapshot):
    validate_schema(report, "report")
    if report["source_manifest"] != snapshot.manifest:
        raise InvalidResult("Report snapshot manifest mismatch")
    if report["mode"] == "offline_instructor":
        if (
            report["findings"] or report["investigation_session_id"] is not None
            or report["investigation_status"] != "not_started" or report["observed_source_manifest"]
        ):
            raise InvalidResult("Offline checks must not masquerade as CMA findings")
    elif report["instructor_checks"]:
        raise InvalidResult("Instructor answers must not be attached to CMA discoveries")
    elif report["run_status"] == "completed":
        if report["investigation_status"] != "completed":
            raise InvalidResult("Completed run requires a completed investigation")
        snapshot.validate_observed_manifest(report["observed_source_manifest"])
    for record in report["findings"]:
        snapshot.validate_finding(record["candidate"])
        verification = record["verification"]
        if verification and verification["finding_id"] != record["candidate"]["id"]:
            raise InvalidResult("Candidate/verification ID mismatch")
        expected = {
            "supported": "supported_by_agent", "refuted": "refuted_by_agent",
            "inconclusive": "inconclusive",
        }.get(verification["verdict"]) if verification else "verification_failed"
        if record["review_status"] != expected:
            raise InvalidResult("Report status overstates or contradicts verification")
        if verification and verification["verdict"] == "supported":
            reproduction = verification["reproduction"]
            if not reproduction["executed"] or reproduction["exit_code"] != 0 or not verification["evidence_event_ids"]:
                raise InvalidResult("Supported report needs recorded reproduction evidence")
