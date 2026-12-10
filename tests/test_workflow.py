from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from cma_security.cli import main, parser, resolve_config
from cma_security.client import Turn
from cma_security.offline import instructor_checks
from cma_security.resources import resource_path
from cma_security.storage import Journal, render_markdown, upload_reports
from cma_security.validation import InvalidResult, SourceSnapshot, validate_report
from cma_security.workflow import Configuration, Workflow, agent_body, base_report, prompt_for
from test_validation import candidate, investigation, verification


def config():
    return Configuration(
        region="us-west-2", session_role_arn="arn:aws:iam::111122223333:role/session",
        source_bucket="source-example", runtime_arn="arn:aws:bedrock-agentcore:us-west-2:111122223333:runtime/example",
    )


class MemoryAPI:
    def __init__(self):
        self.calls = []
        self.lock = threading.Lock()

    def call(self, method, path, body, **kwargs):
        with self.lock:
            self.calls.append((method, path, body))
            return {"id": f"{path}_{len(self.calls)}", "version": 1}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = SourceSnapshot(resource_path("fixtures/repository"))

    def test_fixture_ground_truth_and_safe_counterparts(self):
        checks = instructor_checks()
        self.assertEqual(len(checks), 6)
        self.assertTrue(all(item["passed"] for item in checks), checks)

    def test_comparison_code_is_outside_review_scope_and_verifier_only(self):
        self.assertEqual([item["path"] for item in self.snapshot.manifest], ["service.py"])
        source = resource_path("fixtures/repository/service.py").read_text()
        self.assertNotIn("lookup_user_bound", source)
        self.assertNotIn("read_attachment_confined", source)
        investigation_data = json.loads(prompt_for("investigator", self.snapshot).split("\n", 1)[1])
        verification_data = json.loads(prompt_for("verifier", self.snapshot).split("\n", 1)[1])
        self.assertNotIn("comparison", investigation_data)
        comparison = verification_data["comparison"]
        self.assertEqual(comparison["root"], "/mnt/skills/reference")
        self.assertEqual(comparison["manifest"], SourceSnapshot(resource_path("fixtures/reference")).manifest)

    def test_unrelated_source_does_not_receive_fixture_comparison(self):
        with tempfile.TemporaryDirectory() as temporary:
            Path(temporary, "service.py").write_text("def unrelated(): return 1\n")
            snapshot = SourceSnapshot(Path(temporary))
            data = json.loads(prompt_for("verifier", snapshot).split("\n", 1)[1])
            self.assertNotIn("comparison", data)

    def test_copied_fixture_does_not_receive_unstaged_comparison(self):
        with tempfile.TemporaryDirectory() as temporary:
            Path(temporary, "service.py").write_bytes(resource_path("fixtures/repository/service.py").read_bytes())
            snapshot = SourceSnapshot(Path(temporary))
            self.assertEqual(snapshot.manifest, self.snapshot.manifest)
            data = json.loads(prompt_for("verifier", snapshot).split("\n", 1)[1])
            self.assertNotIn("comparison", data)

    def test_offline_command_no_aws_and_no_findings(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "offline"
            with patch("boto3.Session", side_effect=AssertionError("AWS not allowed")), redirect_stdout(io.StringIO()):
                status = main(["offline", "--output-dir", str(directory)])
            self.assertEqual(status, 0)
            report = json.loads((directory / "report.json").read_text())
            self.assertEqual(report["mode"], "offline_instructor")
            self.assertEqual(report["findings"], [])
            self.assertIsNone(report["investigation_session_id"])
            self.assertIn("not CMA discoveries", report["limitations"][0])
            original = (directory / "report.json").read_bytes()
            with patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(main(["offline", "--output-dir", str(directory)]), 2)
            self.assertEqual((directory / "report.json").read_bytes(), original)

    def test_separate_verification_sessions_and_partial_failure_preserved(self):
        api = MemoryAPI()
        prompts = []
        findings = [candidate(self.snapshot, "F1"), candidate(self.snapshot, "F2")]
        def simulated_turn(client, session_id, prompt, **kwargs):
            prompts.append((session_id, prompt))
            payload = json.loads(prompt.split("\n", 1)[1])
            if payload["role"] == "investigator":
                text = json.dumps(investigation(self.snapshot, findings))
            elif payload["candidate"]["id"] == "F1":
                text = json.dumps(verification())
            else:
                raise ValueError("verification failed")
            return Turn(text=text, stop="end_turn")
        with tempfile.TemporaryDirectory() as temporary, patch("cma_security.workflow.run_turn", side_effect=simulated_turn):
            directory = Path(temporary)
            workflow = Workflow(api, config(), self.snapshot, directory, "b" * 32)
            report = workflow.run()
            state = json.loads((directory / "state.json").read_text())
            self.assertEqual(report["run_status"], "partial")
            self.assertEqual([r["review_status"] for r in report["findings"]], ["inconclusive", "verification_failed"])
            self.assertEqual(len({sid for sid, _ in prompts}), 3)
            self.assertEqual(len(state["sessions"]), 3)
            self.assertEqual(len(state["agents"]), 2)
            self.assertTrue((directory / "report.md").exists())
            self.assertFalse(any(call[0] == "DELETE" for call in api.calls))
            for _, prompt in prompts[1:]:
                data = json.loads(prompt.split("\n", 1)[1])
                self.assertIsNotNone(data["candidate"])
                self.assertNotIn("instructor_checks", data)
                self.assertNotIn("investigation_transcript", data)

    def test_ambiguous_create_is_journaled_and_not_retried(self):
        api = Mock()
        api.call.side_effect = TimeoutError()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = Workflow(api, config(), self.snapshot, directory, "c" * 32).run()
            self.assertEqual(result["run_status"], "failed")
            api.call.assert_called_once()
            state = json.loads((directory / "state.json").read_text())
            self.assertEqual(state["operations"][0]["status"], "pending_or_unknown")
            self.assertTrue((directory / "report.json").exists())

    def test_phase_notes_preserved_without_obscuring_final_evidence(self):
        investigation_note = "Full reproduction details are not included in this investigation."
        verifier_note = "Tool event IDs are not visible to the verifier."
        for executed in (False, True):
            with self.subTest(executed=executed), tempfile.TemporaryDirectory() as temporary:
                def simulated_turn(client, session_id, prompt, **kwargs):
                    payload = json.loads(prompt.split("\n", 1)[1])
                    events = []
                    if payload["role"] == "investigator":
                        value = investigation(self.snapshot, [candidate(self.snapshot)])
                        value["limitations"] = [investigation_note]
                    else:
                        value = verification(executed)
                        value["limitations"] = [verifier_note]
                        if executed:
                            events = [
                                {"id": "call", "type": "agent.tool_use", "name": "bash",
                                 "input": {"command": "PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'\nprint(\"synthetic\")\nPY"}},
                                {"id": "result", "type": "user.tool_result", "tool_use_id": "call",
                                 "is_error": False, "content": [{"type": "text", "text": "synthetic"}]},
                            ]
                    return Turn(text=json.dumps(value), stop="end_turn", events=events)
                with patch("cma_security.workflow.run_turn", side_effect=simulated_turn):
                    report = Workflow(MemoryAPI(), config(), self.snapshot, Path(temporary), "6" * 32).run()
                self.assertEqual(report["run_status"], "completed")
                self.assertEqual(report["limitations"][-1], investigation_note)
                self.assertIn("before independent verification", report["limitations"][-2])
                result = report["findings"][0]["verification"]
                self.assertEqual(result["limitations"], [verifier_note])
                self.assertEqual(result["evidence_event_ids"], ["result"] if executed else [])
                markdown = (Path(temporary) / "report.md").read_text()
                self.assertIn("model's self-report", markdown)
                self.assertEqual("complete script/output matches" in markdown, executed)

    def test_candidates_survive_verifier_agent_creation_failure(self):
        api = MemoryAPI()
        original = api.call
        def fail_verifier(method, path, body, **kwargs):
            if path == "agents" and "verifier" in body["name"]:
                raise TimeoutError()
            return original(method, path, body, **kwargs)
        api.call = fail_verifier
        turn = Turn(text=json.dumps(investigation(self.snapshot, [candidate(self.snapshot)])), stop="end_turn")
        with tempfile.TemporaryDirectory() as temporary, patch("cma_security.workflow.run_turn", return_value=turn):
            result = Workflow(api, config(), self.snapshot, Path(temporary), "1" * 32).run()
            self.assertEqual(result["run_status"], "failed")
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(result["findings"][0]["review_status"], "verification_failed")

    def test_unfinished_or_mismatched_empty_investigation_is_failed_and_saved(self):
        cases = [
            investigation(self.snapshot, status="source_mismatch"),
            investigation(self.snapshot, status="unreadable", observed=[]),
            investigation(self.snapshot, status="aborted"),
            investigation(self.snapshot, observed=[]),
        ]
        for output in cases:
            with self.subTest(output=output), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                turn = Turn(text=json.dumps(output), stop="end_turn")
                api = MemoryAPI()
                with patch("cma_security.workflow.run_turn", return_value=turn):
                    report = Workflow(api, config(), self.snapshot, directory, "2" * 32).run()
                self.assertEqual(report["run_status"], "failed")
                self.assertEqual(report["findings"], [])
                self.assertEqual(report["observed_source_manifest"], output["observed_manifest"])
                self.assertEqual(json.loads((directory / "state.json").read_text())["status"], "failed")
                self.assertEqual(json.loads((directory / "report.json").read_text())["run_status"], "failed")
                self.assertEqual(len(api.calls), 2)  # Investigator + session only; no verifier.

    def test_empty_init_completes_and_persists_a_valid_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "repository"
            source.mkdir()
            (source / "__init__.py").write_text("")
            snapshot = SourceSnapshot(source)
            directory = root / "run"
            directory.mkdir()
            turn = Turn(text=json.dumps(investigation(snapshot)), stop="end_turn")
            with patch("cma_security.workflow.run_turn", return_value=turn):
                report = Workflow(MemoryAPI(), config(), snapshot, directory, "3" * 32).run()
            self.assertEqual(report["run_status"], "completed")
            saved = json.loads((directory / "report.json").read_text())
            self.assertEqual(saved["source_manifest"][0]["lines"], 0)
            validate_report(saved, snapshot)
            self.assertEqual(json.loads((directory / "state.json").read_text())["status"], "completed")

    def test_invalid_local_manifest_fails_before_remote_mutation(self):
        self.snapshot.manifest[0]["lines"] = -1
        api = MemoryAPI()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = Workflow(api, config(), self.snapshot, directory, "4" * 32).run()
            self.assertEqual(result["run_status"], "failed")
            self.assertEqual(api.calls, [])
            self.assertEqual(json.loads((directory / "state.json").read_text())["status"], "failed")
            self.assertTrue((directory / "failure.json").exists())

    def test_final_validation_failure_sets_terminal_failed_state(self):
        def fail_only_final(report, snapshot):
            if report["run_status"] == "completed":
                raise InvalidResult("Injected final validation failure")
            return validate_report(report, snapshot)
        turn = Turn(text=json.dumps(investigation(self.snapshot)), stop="end_turn")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch("cma_security.workflow.run_turn", return_value=turn), patch(
                "cma_security.workflow.validate_report", side_effect=fail_only_final
            ):
                report = Workflow(MemoryAPI(), config(), self.snapshot, directory, "5" * 32).run()
            self.assertEqual(report["run_status"], "failed")
            self.assertEqual(json.loads((directory / "state.json").read_text())["status"], "failed")
            self.assertIn("Injected final validation failure", (directory / "failure.json").read_text())
            self.assertFalse((directory / "report.json").exists())

    def test_cli_returns_nonzero_for_source_mismatch_without_findings(self):
        turn = Turn(text=json.dumps(investigation(self.snapshot, status="source_mismatch")), stop="end_turn")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "run"
            with patch("boto3.Session"), patch("cma_security.client.CMAClient", return_value=MemoryAPI()), patch(
                "cma_security.workflow.run_turn", return_value=turn
            ), redirect_stdout(io.StringIO()):
                result = main([
                    "run", "--region", "us-west-2", "--model", "explicit-test-model",
                    "--session-role-arn", config().session_role_arn,
                    "--runtime-arn", config().runtime_arn, "--source-bucket", config().source_bucket,
                    "--output-dir", str(directory),
                ])
            self.assertEqual(result, 2)
            self.assertEqual(json.loads((directory / "state.json").read_text())["status"], "failed")

    def test_agent_mount_has_only_read_and_bash_and_native_s3_skill(self):
        body = agent_body(config(), "investigator", "d" * 32)
        self.assertEqual(body["skills"][0]["s3_uri"], "s3://source-example/skills/")
        self.assertEqual(body["skills"][0]["mount_path"], "/mnt/skills")
        toolset = body["tools"][0]
        self.assertFalse(toolset["default_config"]["enabled"])
        self.assertEqual({item["name"] for item in toolset["configs"]}, {"read", "bash"})
        self.assertNotIn("private", json.dumps(body["skills"]))

    def test_stack_output_contract_and_explicit_override(self):
        args = parser().parse_args([
            "run", "--foundation-stack", "foundation", "--runtime-stack", "runtime",
            "--source-bucket", "override-source", "--region", "us-west-2",
        ])
        aws = Mock()
        def describe(StackName):
            values = {
                "foundation": {"SessionRoleArn": config().session_role_arn, "SourceBucketName": "stack-source", "ResultsBucketName": "stack-results", "RepositoryUri": "unused"},
                "runtime": {"RuntimeArn": config().runtime_arn},
            }[StackName]
            return {"Stacks": [{"Outputs": [{"OutputKey": key, "OutputValue": value} for key, value in values.items()]}]}
        aws.client.return_value.describe_stacks.side_effect = describe
        resolved = resolve_config(args, aws)
        self.assertEqual(resolved.source_bucket, "override-source")
        self.assertEqual(resolved.results_bucket, "stack-results")
        self.assertEqual(resolved.runtime_arn, config().runtime_arn)

    def test_markdown_model_html_links_control_characters_are_literal(self):
        report = base_report("e" * 32, self.snapshot)
        record = {
            "candidate": candidate(self.snapshot), "verification_session_id": None,
            "verification": None, "review_status": "verification_failed", "error": "not verified",
        }
        record["candidate"]["title"] = '<script>alert(1)</script>\n# Fake result [click](https://example.invalid)'
        report["findings"] = [record]
        markdown = render_markdown(report)
        self.assertNotIn("<script>", markdown)
        self.assertNotIn("\n# Fake", markdown)
        self.assertNotIn("[click](", markdown)
        self.assertIn("not independent proof", markdown)

    def test_optional_s3_storage_uploads_only_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for filename in ("report.json", "report.md", "state.json", "session.events.jsonl"):
                (directory / filename).write_text("sample")
            s3 = Mock()
            uris = upload_reports(s3, "results-example", directory, "f" * 32)
            self.assertEqual(len(uris), 2)
            self.assertEqual(s3.put_object.call_count, 2)
            for call in s3.put_object.call_args_list:
                self.assertTrue(call.kwargs["Key"].startswith("reports/" + "f" * 32 + "/report."))
                self.assertEqual(call.kwargs["ServerSideEncryption"], "AES256")
            with self.assertRaises(ValueError):
                upload_reports(s3, "results-example", directory, "../state")


if __name__ == "__main__":
    unittest.main()
