import copy
import json
from pathlib import Path
import tempfile
import unittest

from cma_security.resources import resource_path
from cma_security.validation import (
    InvalidResult, SourceSnapshot, schema_for, strict_json,
    validate_report, validate_verification,
)
from cma_security.workflow import base_report


def candidate(snapshot, identifier="F1"):
    path = next(iter(snapshot.sources))
    return {
        "id": identifier, "title": "Candidate", "severity": "medium",
        "path": path, "start_line": 1, "end_line": 1,
        "source_sha256": snapshot.manifest[0]["sha256"],
        "code": snapshot.sources[path].splitlines()[0],
        "description": "A candidate for verification.", "preconditions": "Synthetic inputs.",
        "impact": "An unverified impact claim.",
    }


def verification(executed=False):
    return {
        "finding_id": "F1", "verdict": "inconclusive", "reason": "Needs human review.",
        "reproduction": {
            "executed": executed, "code": 'print("synthetic")' if executed else "",
            "stdout": "synthetic" if executed else "", "exit_code": 0 if executed else None,
            "negative_control": "Attempted the safe counterpart.",
        },
        "evidence_event_ids": [], "limitations": ["Bounded exercise only."],
    }


def investigation(snapshot, findings=None, status="completed", observed=None):
    return {
        "status": status,
        "observed_manifest": copy.deepcopy(snapshot.manifest if observed is None else observed),
        "findings": findings or [], "limitations": [],
    }


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = SourceSnapshot(resource_path("fixtures/repository"))

    def test_json_schema_itself_and_valid_candidate(self):
        from jsonschema import Draft202012Validator
        for name in ("investigation", "verification", "report"):
            Draft202012Validator.check_schema(schema_for(name))
        self.snapshot.validate_investigation(investigation(self.snapshot, [candidate(self.snapshot)]))

    def test_malformed_fenced_duplicate_nonfinite_and_extra_fields_rejected(self):
        valid = json.dumps(investigation(self.snapshot))
        duplicate = valid.replace('"status": "completed"', '"status": "completed", "status": "completed"')
        extra = {**investigation(self.snapshot), "extra": 1}
        for text in [
            f"```json\n{valid}\n```", duplicate, json.dumps(extra),
            '[]', valid + " explanation",
        ]:
            with self.subTest(text=text), self.assertRaises(InvalidResult):
                strict_json(text, "investigation")
        with self.assertRaisesRegex(InvalidResult, "Non-finite"):
            strict_json(valid.replace('"lines": ', '"lines": NaN, "discarded_lines": ', 1), "investigation")

    def test_hallucinated_paths_lines_snippets_hashes_are_rejected(self):
        for patch in [
            {"path": "../service.py"}, {"path": "/service.py"}, {"path": "missing.py"},
            {"path": "a/../service.py"}, {"path": "a//service.py"},
            {"start_line": 0}, {"end_line": 10000}, {"start_line": 4, "end_line": 2},
            {"code": "invented code"}, {"source_sha256": "0" * 64},
        ]:
            value = {**candidate(self.snapshot), **patch}
            with self.subTest(patch=patch), self.assertRaises(InvalidResult):
                self.snapshot.validate_finding(value)

    def test_symlink_source_cannot_escape_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "link.py").symlink_to(resource_path("fixtures/repository/service.py"))
            with self.assertRaises(InvalidResult):
                SourceSnapshot(root)

    def test_duplicate_findings_are_rejected(self):
        finding = candidate(self.snapshot)
        with self.assertRaises(InvalidResult):
            self.snapshot.validate_investigation(investigation(self.snapshot, [finding, finding]))

    def test_empty_findings_require_completed_status_and_full_observation(self):
        self.snapshot.validate_investigation(investigation(self.snapshot))
        for status in ("source_mismatch", "unreadable", "aborted"):
            with self.subTest(status=status), self.assertRaises(InvalidResult):
                self.snapshot.validate_investigation(investigation(self.snapshot, status=status))
        with self.assertRaises(InvalidResult):
            self.snapshot.validate_investigation({"findings": [], "limitations": ["Could not read source"]})

    def test_empty_findings_cannot_hide_wrong_missing_extra_or_duplicate_sources(self):
        changed_hash = copy.deepcopy(self.snapshot.manifest)
        changed_hash[0]["sha256"] = "0" * 64
        changed_lines = copy.deepcopy(self.snapshot.manifest)
        changed_lines[0]["lines"] += 1
        extra = self.snapshot.manifest + [{**self.snapshot.manifest[0], "path": "extra.py"}]
        for observed in ([], changed_hash, changed_lines, extra, self.snapshot.manifest * 2):
            with self.subTest(observed=observed), self.assertRaises(InvalidResult):
                self.snapshot.validate_investigation(investigation(self.snapshot, observed=observed))

    def test_empty_init_file_is_a_valid_zero_line_manifest_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "__init__.py").write_text("")
            snapshot = SourceSnapshot(root)
            self.assertEqual(snapshot.manifest[0]["lines"], 0)
            snapshot.validate_investigation(investigation(snapshot))
            finding = {
                **candidate(self.snapshot), "path": "__init__.py", "code": "",
                "source_sha256": snapshot.manifest[0]["sha256"],
            }
            with self.assertRaises(InvalidResult):
                snapshot.validate_finding(finding)

    def test_completed_report_requires_full_observed_manifest(self):
        report = base_report("a" * 32, self.snapshot)
        report["run_status"] = "completed"
        with self.assertRaises(InvalidResult):
            validate_report(report, self.snapshot)
        report["investigation_status"] = "completed"
        with self.assertRaises(InvalidResult):
            validate_report(report, self.snapshot)
        report["observed_source_manifest"] = self.snapshot.manifest
        validate_report(report, self.snapshot)

    def test_verdict_is_not_proof_without_executed_evidence(self):
        result = verification()
        result["verdict"] = "supported"
        with self.assertRaises(InvalidResult):
            validate_verification(result, "F1", [])
        result = verification(True)
        result["verdict"] = "supported"
        with self.assertRaises(InvalidResult):
            validate_verification(result, "F1", [])

    def test_exact_recorded_code_stdout_is_associated_but_not_asserted_as_proof(self):
        result = verification(True)
        result["verdict"] = "supported"
        events = [
            {"id": "call", "type": "agent.tool_use", "name": "bash",
             "input": {"command": "python3 - <<'PY'\nprint(\"synthetic\")\nPY"}},
            {"id": "result", "type": "user.tool_result", "tool_use_id": "call",
             "is_error": False, "content": [{"type": "text", "text": "synthetic\n"}]},
        ]
        validate_verification(result, "F1", events)
        self.assertEqual(result["evidence_event_ids"], ["result"])
        for changed in [
            {**result, "evidence_event_ids": ["imagined"]},
            {**result, "finding_id": "F2"},
        ]:
            with self.assertRaises(InvalidResult):
                validate_verification(changed, "F1", events)
        wrong = copy.deepcopy(events)
        wrong[1]["is_error"] = True
        with self.assertRaises(InvalidResult):
            validate_verification(result, "F1", wrong)
        wrong = copy.deepcopy(result)
        wrong["reproduction"]["stdout"] = "invented success"
        with self.assertRaises(InvalidResult):
            validate_verification(wrong, "F1", events)

    def test_safe_is_not_evidence_when_complete_output_says_unsafe_or_more(self):
        result = verification(True)
        result["reproduction"].update(code='print("unsafe")', stdout="safe")
        events = [
            {"id": "call", "type": "agent.tool_use", "name": "bash",
             "input": {"command": "python3 - <<'PY'\nprint(\"unsafe\")\nPY"}},
            {"id": "result", "type": "user.tool_result", "tool_use_id": "call",
             "is_error": False, "content": [{"type": "text", "text": "unsafe\n"}]},
        ]
        for text in ("unsafe\n", "safe\nWARNING: negative control failed\n", "prefix safe", "safe suffix", " safe", "safe "):
            events[1]["content"][0]["text"] = text
            with self.subTest(text=text), self.assertRaises(InvalidResult):
                validate_verification(copy.deepcopy(result), "F1", events)
        # A second text block is part of the complete output, never discarded.
        events[1]["content"] = [{"type": "text", "text": "safe"}, {"type": "text", "text": "warning"}]
        with self.assertRaises(InvalidResult):
            validate_verification(result, "F1", events)

    def test_only_one_terminal_newline_difference_is_allowed(self):
        result = verification(True)
        events = [
            {"id": "call", "type": "agent.tool_use", "name": "bash",
             "input": {"command": "PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'\nprint(\"synthetic\")\nPY\n"}},
            {"id": "result", "type": "user.tool_result", "tool_use_id": "call",
             "is_error": False, "content": [{"type": "text", "text": "synthetic"}]},
        ]
        for text in ("synthetic", "synthetic\n", "synthetic\r\n"):
            events[1]["content"][0]["text"] = text
            validate_verification(copy.deepcopy(result), "F1", events)
        events[1]["content"][0]["text"] = "synthetic\n\n"
        with self.assertRaises(InvalidResult):
            validate_verification(result, "F1", events)

    def test_substring_code_shell_suffix_and_early_heredoc_end_are_rejected(self):
        result = verification(True)
        prefix = "python3 - <<'PY'\n"
        suffix = "\nPY"
        scripts = (
            'print("synthetic")\nprint("extra")',
            '# print("synthetic")\npass',
            'print("synthetic")\nPY\necho changed',
        )
        commands = [prefix + script + suffix for script in scripts]
        commands += [
            prefix + result["reproduction"]["code"] + suffix + "\necho extra",
            "echo extra; " + prefix + result["reproduction"]["code"] + suffix,
        ]
        for command in commands:
            events = [
                {"id": "call", "type": "agent.tool_use", "name": "bash", "input": {"command": command}},
                {"id": "result", "type": "user.tool_result", "tool_use_id": "call",
                 "is_error": False, "content": [{"type": "text", "text": "synthetic\n"}]},
            ]
            with self.subTest(command=command), self.assertRaises(InvalidResult):
                validate_verification(copy.deepcopy(result), "F1", events)

    def test_report_cannot_upgrade_inconclusive_or_invent_offline_discovery(self):
        report = base_report("a" * 32, self.snapshot)
        record = {
            "candidate": candidate(self.snapshot), "verification_session_id": "session_v",
            "verification": verification(), "review_status": "supported_by_agent", "error": None,
        }
        report["findings"] = [record]
        with self.assertRaises(InvalidResult):
            validate_report(report, self.snapshot)
        record["review_status"] = "inconclusive"
        validate_report(report, self.snapshot)
        report["mode"] = "offline_instructor"
        with self.assertRaises(InvalidResult):
            validate_report(report, self.snapshot)
