from __future__ import annotations

import html
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic_json(path: Path, value):
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, allow_nan=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Journal:
    """Persist returned IDs immediately and preserve ambiguous mutation intents."""
    def __init__(self, directory: Path, run_id, config):
        self.directory = directory
        self.lock = threading.Lock()
        self.state = {
            "schema_version": "1.0", "run_id": run_id, "created_at": now(),
            "config": config, "agents": [], "sessions": [], "operations": [],
            "status": "running",
            "recovery": "Never rerun a pending create/send. Inspect IDs/events and the operation name first. No remote cleanup is automatic.",
        }
        atomic_json(self.directory / "state.json", self.state)

    def begin(self, operation, **context):
        with self.lock:
            number = len(self.state["operations"])
            self.state["operations"].append({
                "operation": operation, "context": context, "started_at": now(),
                "status": "pending_or_unknown",
            })
            atomic_json(self.directory / "state.json", self.state)
            return number

    def complete(self, number, result):
        with self.lock:
            entry = self.state["operations"][number]
            entry.update(status="response_received", result=result, ended_at=now())
            operation = entry["operation"]
            if operation == "create_agent":
                self.state["agents"].append(result)
            if operation == "create_session":
                self.state["sessions"].append(result)
            atomic_json(self.directory / "state.json", self.state)

    def event(self, session_id, event):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", session_id):
            raise ValueError("Invalid session ID for an event filename")
        with self.lock:
            path = self.directory / f"{session_id}.events.jsonl"
            descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n")
                handle.flush()

    def finish(self, status):
        with self.lock:
            self.state.update(status=status, ended_at=now())
            atomic_json(self.directory / "state.json", self.state)


def safe_text(value):
    """Render model text as literal Markdown text, never links or raw HTML."""
    value = "".join(char if char >= " " else " " for char in str(value))
    value = html.escape(value, quote=True)
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|>~])", r"\\\1", value)


def render_markdown(report):
    rows = [
        "# Security review exercise report", "",
        f"Mode: {safe_text(report['mode'])}. Run: {safe_text(report['run_id'])}.",
        f"Execution status: {safe_text(report['run_status'])}.", "",
        f"Investigation status (model-reported): {safe_text(report['investigation_status'])}.",
        f"Observed source manifest entries (model-reported): {len(report['observed_source_manifest'])}.", "",
        "Model verdicts and recorded tool output are review evidence, not independent proof.",
        "A completed run or an empty findings list does not establish that source is secure.", "",
    ]
    if report["mode"] == "offline_instructor":
        rows += ["## Instructor checks (local, deterministic; no CMA calls)", ""]
        rows += [f"- {safe_text(c['name'])}: {'PASS' if c['passed'] else 'FAIL'}." for c in report["instructor_checks"]]
    for record in report["findings"]:
        candidate = record["candidate"]
        rows += [
            "", f"## {safe_text(candidate['id'])}: {safe_text(candidate['title'])}", "",
            f"Agent-assigned severity: {safe_text(candidate['severity'])}.",
            f"Review status: {safe_text(record['review_status'])}.",
            f"Source: {safe_text(candidate['path'])}, lines {candidate['start_line']}–{candidate['end_line']}.",
            f"Source SHA-256: {safe_text(candidate['source_sha256'])}.", "",
            safe_text(candidate["description"]), "",
            f"Preconditions: {safe_text(candidate['preconditions'])}", "",
            f"Claimed impact: {safe_text(candidate['impact'])}", "",
            "Cited source:", "",
        ]
        # Every line stays in the fence, even if source itself contains fences.
        fence = "`" * max(3, max((len(s) for s in re.findall(r"`+", candidate["code"])), default=0) + 1)
        rows += [f"{fence}python", candidate["code"], fence, ""]
        verification = record["verification"]
        if verification:
            rows += [
                f"Verifier session: {safe_text(record['verification_session_id'])}.", "",
                safe_text(verification["reason"]), "",
                f"Negative control: {safe_text(verification['reproduction']['negative_control'])}", "",
                "Evidence event IDs: " + safe_text(", ".join(verification["evidence_event_ids"])),
                "",
            ]
            if verification["reproduction"]["executed"]:
                rows += [
                    "These event IDs were checked or filled by the controller using complete script/output matches.",
                    "",
                ]
            rows += [
                "Verifier notes below are the model's self-report before controller post-processing; "
                "read them alongside the final evidence IDs above.",
                "",
            ]
            rows += [f"- {safe_text(item)}" for item in verification["limitations"]]
        if record["error"]:
            rows += [f"Verification error: {safe_text(record['error'])}"]
    rows += ["", "## Workflow limitations and investigation-phase notes", ""]
    rows += [f"- {safe_text(item)}" for item in report["limitations"]]
    if report["errors"]:
        rows += ["", "## Execution errors", ""]
        rows += [f"- {safe_text(item)}" for item in report["errors"]]
    return "\n".join(rows) + "\n"


def write_reports(directory, report):
    atomic_json(directory / "report.json", report)
    path = directory / "report.md"
    # The directory belongs to this run; report.md is never a user-supplied file.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(report))


def upload_reports(s3, bucket, directory, run_id):
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Invalid run ID")
    uploaded = []
    for filename, content_type in [
        ("report.json", "application/json"), ("report.md", "text/markdown; charset=utf-8")
    ]:
        key = f"reports/{run_id}/{filename}"
        s3.put_object(
            Bucket=bucket, Key=key, Body=(directory / filename).read_bytes(),
            ContentType=content_type, ServerSideEncryption="AES256",
        )
        uploaded.append(f"s3://{bucket}/{key}")
    return uploaded
