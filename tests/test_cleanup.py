from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from cma_security.cleanup import execute_cleanup, load_plan
from cma_security.cli import main
from cma_security.client import CMAHTTPError
from cma_security.storage import Journal
from dataclasses import asdict
from test_workflow import config


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.state_path = self.directory / "state.json"
        self.run_id = "a" * 32
        self.journal = Journal(self.directory, self.run_id, asdict(config()))
        for kind, eid in [("agent", "agent_owned"), ("session", "session_owned")]:
            number = self.journal.begin(f"create_{kind}", name="owned")
            self.journal.complete(number, {"id": eid, "version": 1})
        self.config, self.plan = load_plan(self.state_path)

    def session(self, status):
        return {"status": status, "metadata": {"run_id": self.run_id}, "environment_id": config().runtime_arn}

    def test_plan_only_uses_no_aws_and_lists_exact_ids(self):
        output = io.StringIO()
        with patch("boto3.Session", side_effect=AssertionError("No AWS for plan")), redirect_stdout(output):
            self.assertEqual(main(["cleanup", "--state", str(self.state_path)]), 0)
        plan = json.loads(output.getvalue())
        self.assertEqual(plan["session_ids"], ["session_owned"])
        self.assertEqual(plan["agent_ids"], ["agent_owned"])
        self.assertFalse((self.directory / "cleanup.json").exists())

    def test_cleanup_deletes_only_owned_session_then_archives_agent(self):
        client = Mock()
        client.call.side_effect = [
            self.session("idle"), {},
            {"name": f"security-sample-investigator-{self.run_id}", "archived_at": None}, {},
        ]
        result = execute_cleanup(client, self.config, self.plan, self.state_path)
        self.assertEqual(result["status"], "completed")
        self.assertEqual([(c.args[0], c.args[1]) for c in client.call.call_args_list], [
            ("GET", "sessions/session_owned"), ("DELETE", "sessions/session_owned"),
            ("GET", "agents/agent_owned"), ("POST", "agents/agent_owned/archive"),
        ])
        self.assertTrue(self.state_path.exists())

    def test_running_or_foreign_session_refuses_without_mutation(self):
        for session in [self.session("running"), {**self.session("idle"), "metadata": {"run_id": "other"}}]:
            client = Mock()
            client.call.return_value = session
            result = execute_cleanup(client, self.config, self.plan, self.state_path)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(client.call.call_count, 1)
            self.assertEqual(result["operations"], [])

    def test_explicit_interrupt_is_once_and_waits_for_idle(self):
        client = Mock()
        client.call.side_effect = [
            self.session("running"), {"data": [{"id": "interrupt"}]}, self.session("idle"), {},
            {"name": f"security-sample-verifier-{self.run_id}", "archived_at": "already"},
        ]
        with patch("cma_security.cleanup.time.sleep"):
            result = execute_cleanup(client, self.config, self.plan, self.state_path, interrupt_running=True)
        self.assertEqual(result["status"], "completed")
        posts = [c for c in client.call.call_args_list if c.args[0] == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0].args[2], {"events": [{"type": "user.interrupt"}]})

    def test_unknown_create_prevents_claim_of_complete_cleanup(self):
        self.journal.begin("create_session", name="ambiguous session name")
        _, plan = load_plan(self.state_path)
        client = Mock()
        client.call.side_effect = [
            CMAHTTPError("GET", "sessions/session_owned", 404),
            CMAHTTPError("GET", "agents/agent_owned", 404),
        ]
        result = execute_cleanup(client, self.config, plan, self.state_path)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(len(result["unresolved_creates"]), 1)

    def test_tampered_resource_without_create_receipt_rejected(self):
        state = json.loads(self.state_path.read_text())
        state["sessions"].append({"id": "session_someone_else"})
        self.state_path.write_text(json.dumps(state))
        with self.assertRaises(ValueError):
            load_plan(self.state_path)
