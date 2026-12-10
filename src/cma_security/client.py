"""AnthropicBedrock adapter with bounded waits and no automatic retries.

The SDK handles AWS signing, API types, and SSE decoding. This module retains
the application's turn deadline, event journal callbacks, and stop validation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import queue
import re
import threading
import time
from typing import Callable

from anthropic import (
    APIConnectionError, APIStatusError, AnthropicBedrock, DefaultHttpxClient,
)


class CMAError(RuntimeError):
    pass


class DeadlineExceeded(CMAError):
    pass


class CMAHTTPError(CMAError):
    def __init__(self, method, path, status):
        self.status = status
        super().__init__(f"{method} {path}: HTTP {status}; not retried")


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise DeadlineExceeded("Turn deadline expired; remote session may still be running")
    return seconds


def bounded(operation: Callable, deadline: float):
    """Bound even a silent/trickling connection by a wall-clock deadline.

    A timed-out POST has an UNKNOWN outcome. Never send it again automatically.
    Socket operations retain their own finite timeout. Workers are daemon threads;
    a late stream response is closed instead of leaking its connection.
    """
    result = queue.Queue(maxsize=1)
    abandoned = threading.Event()

    def worker():
        value = None
        try:
            value = operation()
            result.put((True, value))
        except Exception as exc:
            result.put((False, exc))
        finally:
            if abandoned.is_set() and hasattr(value, "close"):
                value.close()

    remaining(deadline)
    threading.Thread(target=worker, daemon=True).start()
    try:
        ok, value = result.get(timeout=remaining(deadline))
    except (queue.Empty, DeadlineExceeded):
        abandoned.set()
        # Cover the race where the worker completed just as the deadline elapsed.
        try:
            ok, value = result.get_nowait()
            if ok and hasattr(value, "close"):
                value.close()
        except queue.Empty:
            pass
        raise DeadlineExceeded("Request deadline expired; mutation outcome may be unknown") from None
    if not ok:
        raise value
    return value


def response_dict(response):
    value = response.model_dump(mode="json", exclude_unset=True)
    if not isinstance(value, dict):
        raise CMAError("Expected an SDK response object")
    if len(json.dumps(value, allow_nan=False).encode("utf-8")) > 2 * 1024 * 1024:
        raise CMAError("SDK response exceeds 2 MiB")
    return value


class EventStream:
    def __init__(self, response):
        self.response = response
        self.items = queue.Queue(maxsize=256)
        self.closed = threading.Event()
        threading.Thread(target=self._read, daemon=True).start()

    def _put(self, item):
        while not self.closed.is_set():
            try:
                self.items.put(item, timeout=0.1)
                return
            except queue.Full:
                continue

    def _read(self):
        try:
            for event in self.response:
                self._put(("event", response_dict(event)))
                if self.closed.is_set():
                    break
            self._put(("eof", None))
        except Exception as exc:
            self._put(("error", exc))
        finally:
            self.response.close()

    def next_event(self, deadline: float):
        try:
            kind, value = self.items.get(timeout=remaining(deadline))
        except queue.Empty:
            raise DeadlineExceeded("Silent SSE stream exceeded turn deadline") from None
        if kind == "error":
            raise CMAError(f"SSE read failed ({type(value).__name__}); inspect stored events")
        if kind == "eof":
            raise CMAError("SSE disconnected before end_turn; session may still be running")
        return value

    def close(self):
        self.closed.set()
        # response.close() can wait for an active blocking read. Do not hold up
        # the caller's deadline. The transport's socket timeout is finite.
        threading.Thread(target=self.response.close, daemon=True).start()


class CMAClient:
    def __init__(self, aws_session, region: str, request_timeout: float = 30, *, http_client=None):
        if not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d", region):
            raise ValueError("Invalid AWS region")
        if request_timeout <= 0:
            raise ValueError("request_timeout must be positive")
        self.aws_session = aws_session
        self.region = region
        self.request_timeout = request_timeout
        self.http_client = http_client or DefaultHttpxClient(follow_redirects=False)
        if self.http_client.follow_redirects:
            raise ValueError("SDK transport must not follow redirects")

    def _sdk(self):
        # Explicitly use the same caller role as the controller's AWS operations.
        # Refresh credentials per request without mutating a shared SDK instance.
        if os.environ.get("AWS_BEARER_TOKEN_BEDROCK"):
            raise CMAError("Unset AWS_BEARER_TOKEN_BEDROCK; this sample requires caller role credentials")
        credentials = self.aws_session.get_credentials()
        if credentials is None:
            raise CMAError("AWS role credentials are required")
        credentials = credentials.get_frozen_credentials()
        if not credentials.token:
            raise CMAError("Temporary AWS role credentials are required (IAM users are unsupported)")
        return AnthropicBedrock(
            aws_region=self.region,
            aws_access_key=credentials.access_key,
            aws_secret_key=credentials.secret_key,
            aws_session_token=credentials.token,
            default_headers={"anthropic-version": "2023-06-01"},
            max_retries=0,
            timeout=self.request_timeout,
            http_client=self.http_client,
        )

    def _request(self, method, path, body, deadline, *, stream=False):
        if body is not None and len(json.dumps(body, allow_nan=False).encode("utf-8")) > 2 * 1024 * 1024:
            raise CMAError("Request body exceeds 2 MiB")
        sdk = self._sdk()
        options = {"timeout": min(self.request_timeout, remaining(deadline))}
        match = re.fullmatch(r"(agents|sessions)/([A-Za-z0-9_-]+)(?:/(archive|events|events/stream))?", path)
        try:
            if method == "POST" and path == "agents":
                return sdk.beta.agents.create(**(body or {}), **options)
            if method == "POST" and path == "sessions":
                return sdk.beta.sessions.create(**(body or {}), **options)
            if match:
                resource, resource_id, action = match.groups()
                if resource == "agents":
                    if method == "GET" and action is None:
                        return sdk.beta.agents.retrieve(resource_id, **options)
                    if method == "POST" and action == "archive":
                        return sdk.beta.agents.archive(resource_id, **options)
                else:
                    if method == "GET" and action is None:
                        return sdk.beta.sessions.retrieve(resource_id, **options)
                    if method == "DELETE" and action is None:
                        return sdk.beta.sessions.delete(resource_id, **options)
                    if method == "POST" and action == "events":
                        return sdk.beta.sessions.events.send(resource_id, **(body or {}), **options)
                    if method == "GET" and action == "events/stream" and stream:
                        return sdk.beta.sessions.events.stream(
                            resource_id, extra_headers={"Accept": "text/event-stream"}, **options,
                        )
            raise CMAError("Unsupported operation in the sample's SDK adapter")
        except APIStatusError as exc:
            # Response bodies may echo prompts or source code.
            raise CMAHTTPError(method, path, exc.status_code) from None
        except APIConnectionError as exc:
            raise CMAError(f"SDK request failed ({type(exc).__name__}); not retried") from None

    def call(self, method, path, body=None, *, deadline=None):
        deadline = deadline or time.monotonic() + self.request_timeout

        def operation():
            return response_dict(self._request(method, path, body, deadline))

        return bounded(operation, deadline)

    def stream(self, session_id, *, deadline):
        response = bounded(
            lambda: self._request("GET", f"sessions/{session_id}/events/stream", None, deadline, stream=True),
            deadline,
        )
        return EventStream(response)


@dataclass
class Turn:
    events: list[dict] = field(default_factory=list)
    accepted_ids: list[str] = field(default_factory=list)
    stop: str = ""
    text: str = ""


def text_content(event):
    return "\n".join(
        block["text"] for block in event.get("content", [])
        if isinstance(block, dict) and block.get("type") == "text"
        and isinstance(block.get("text"), str)
    )


def run_turn(
    client, session_id, prompt, *, timeout=600,
    on_event=lambda event: None, on_send=lambda events: None,
    on_accepted=lambda ids: None,
):
    """Open first, send once, wait for accepted IDs, and fail closed on action requests."""
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    deadline = time.monotonic() + timeout
    stream = client.stream(session_id, deadline=deadline)
    turn = Turn()
    denied = set()
    seen = set()
    started = False

    def send(events):
        on_send(events)
        response = client.call(
            "POST", f"sessions/{session_id}/events", {"events": events}, deadline=deadline
        )
        ids = [e["id"] for e in response.get("data", []) if isinstance(e.get("id"), str)]
        if not ids:
            raise CMAError("Send returned no accepted IDs; inspect session before any resend")
        on_accepted(ids)
        return ids

    try:
        turn.accepted_ids = send([{
            "type": "user.message", "content": [{"type": "text", "text": prompt}]
        }])
        while True:
            event = stream.next_event(deadline)
            remaining(deadline)
            if event is None:
                continue
            eid, kind = event.get("id"), event.get("type")
            if not eid or eid in seen:
                continue
            seen.add(eid)
            on_event(event)
            started = started or eid in turn.accepted_ids
            if not started:
                continue  # An old idle/running event must not end the new turn.
            turn.events.append(event)
            if len(turn.events) > 10000:
                raise CMAError("Turn exceeded event limit")
            if kind in ("session.error", "session.status_terminated", "session.deleted", "session.status_failed"):
                raise CMAError(f"Unsuccessful session event: {kind}")
            if kind == "agent.message" and not event.get("session_thread_id"):
                turn.text = text_content(event)
            if kind != "session.status_idle":
                continue
            reason = event.get("stop_reason") or {}
            stop = reason.get("type")
            if event.get("stop_details"):
                raise CMAError("Turn refused or stopped with details; not a successful review")
            if stop == "end_turn":
                if not turn.text:
                    raise CMAError("end_turn without a final text response")
                turn.stop = stop
                return turn
            if stop != "requires_action":
                raise CMAError(f"Unsuccessful turn stop reason: {stop}")
            by_id = {item["id"]: item for item in turn.events}
            requested = reason.get("event_ids", [])
            if not requested or len(requested) > 32:
                raise CMAError("Unresolvable requires_action; session retained for inspection")
            for call_id in requested:
                call = by_id.get(call_id)
                if call is None:
                    raise CMAError("requires_action references an unknown call; no permission granted")
                if call.get("evaluated_permission") == "allow":
                    continue  # Built-in work can finish without a controller answer.
                if call_id in denied:
                    raise CMAError("Repeated action request after denial; no further send")
                denied.add(call_id)
                if len(denied) > 8:
                    raise CMAError("Action-denial limit exceeded")
                if call["type"] in ("agent.tool_use", "agent.mcp_tool_use"):
                    send([{
                        "type": "user.tool_confirmation", "tool_use_id": call_id,
                        "result": "deny", "deny_message": "This controller does not approve additional tools.",
                    }])
                elif call["type"] == "agent.custom_tool_use":
                    send([{
                        "type": "user.custom_tool_result", "custom_tool_use_id": call_id,
                        "is_error": True,
                        "content": [{"type": "text", "text": "Custom tools are disabled in this application."}],
                    }])
                else:
                    raise CMAError("Unsupported action request; no handler executed")
    finally:
        stream.close()
