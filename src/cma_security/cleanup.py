"""Explicit cleanup of exactly the resources in a local run state; never list all."""
import json
from pathlib import Path
import re
import time

from .client import CMAError, CMAHTTPError, remaining
from .storage import atomic_json, now
from .workflow import Configuration, error_summary


def load_plan(state_path: Path):
    state = json.loads(state_path.read_text(encoding="utf-8"))
    run_id = state.get("run_id", "")
    if not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Cleanup state has an invalid run ID")
    config = Configuration(**state["config"])
    config.validate()

    def ids(key):
        values = [item["id"] for item in state[key]]
        if any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", value) for value in values):
            raise ValueError("Cleanup state contains an invalid resource ID")
        if len(set(values)) != len(values):
            raise ValueError("Cleanup state contains duplicate resource IDs")
        return values

    sessions, agents = ids("sessions"), ids("agents")
    operations = state["operations"]
    for operation, resource_ids in (("create_session", sessions), ("create_agent", agents)):
        recorded = {
            item.get("result", {}).get("id") for item in operations
            if item.get("operation") == operation and item.get("status") == "response_received"
        }
        if any(resource_id not in recorded for resource_id in resource_ids):
            raise ValueError("Cleanup resource lacks a successful create response in this journal")
    unresolved = [
        item for item in operations
        if item.get("operation") in ("create_session", "create_agent")
        and (item.get("status") != "response_received" or not item.get("result", {}).get("id"))
    ]
    return config, {
        "run_id": run_id, "region": config.region,
        "session_ids": sessions, "agent_ids": agents,
        "actions": ["delete tracked sessions", "archive tracked agents"],
        "unresolved_creates": unresolved,
        "note": "Only recorded IDs are targeted. Unresolved creates require manual inspection by the recorded name/title. Local files and S3 objects are retained.",
    }


def execute_cleanup(client, config, plan, state_path, *, interrupt_running=False, timeout=120):
    if timeout <= 0:
        raise ValueError("Cleanup timeout must be positive")
    output = state_path.parent / "cleanup.json"
    log = {"run_id": plan["run_id"], "started_at": now(), "status": "running", "operations": []}
    # Keep earlier attempts when an operator explicitly resumes cleanup.
    if output.exists():
        previous = json.loads(output.read_text())
        if previous.get("run_id") != plan["run_id"]:
            raise ValueError("Existing cleanup journal belongs to another run")
        log["previous_attempt"] = previous
    atomic_json(output, log)
    deadline = time.monotonic() + timeout

    def mutation(method, path, body=None):
        entry = {"method": method, "path": path, "status": "pending_or_unknown"}
        log["operations"].append(entry)
        atomic_json(output, log)
        result = client.call(method, path, body, deadline=deadline)
        entry["status"] = "response_received"
        atomic_json(output, log)
        return result

    def get(path):
        try:
            return client.call("GET", path, deadline=deadline)
        except CMAHTTPError as exc:
            if exc.status == 404:
                return None
            raise

    try:
        for session_id in plan["session_ids"]:
            path = f"sessions/{session_id}"
            session = get(path)
            if session is None:
                continue
            if session.get("metadata", {}).get("run_id") != plan["run_id"]:
                raise CMAError("Session run_id does not match the cleanup journal")
            if session.get("environment_id") != config.runtime_arn:
                raise CMAError("Session runtime does not match the cleanup journal")
            if session.get("status") == "running":
                if not interrupt_running:
                    raise CMAError("Session is running; explicitly use --interrupt-running to stop it before deletion")
                mutation("POST", f"{path}/events", {"events": [{"type": "user.interrupt"}]})
                while session.get("status") == "running":
                    time.sleep(min(1, remaining(deadline)))
                    session = get(path)
                    if session is None:
                        break
            if session is None:
                continue
            if session.get("status") not in ("idle", "terminated"):
                raise CMAError("Unknown session status; deletion refused")
            mutation("DELETE", path)
        # Do not retire agents until every known session was deleted or absent.
        for agent_id in plan["agent_ids"]:
            path = f"agents/{agent_id}"
            agent = get(path)
            if agent is None:
                continue
            expected_names = {
                f"security-sample-investigator-{plan['run_id']}",
                f"security-sample-verifier-{plan['run_id']}",
            }
            if agent.get("name") not in expected_names:
                raise CMAError("Agent name does not match the recorded run")
            if not agent.get("archived_at"):
                mutation("POST", f"{path}/archive")
        log["status"] = "partial" if plan["unresolved_creates"] else "completed"
        log["unresolved_creates"] = plan["unresolved_creates"]
    except Exception as exc:
        log.update(status="failed", error=error_summary(exc))
    log["ended_at"] = now()
    atomic_json(output, log)
    return log
