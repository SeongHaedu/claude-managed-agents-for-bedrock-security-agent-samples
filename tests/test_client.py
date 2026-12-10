import json
import os
import threading
import time
import unittest
from unittest.mock import Mock, patch

import httpx2
from botocore.credentials import ReadOnlyCredentials

from cma_security.client import (
    CMAClient, CMAError, CMAHTTPError, DeadlineExceeded, EventStream, bounded, run_turn,
)


def event(eid, kind, **values):
    return {"id": eid, "type": kind, **values}


def idle(eid, reason="end_turn", **values):
    return event(eid, "session.status_idle", stop_reason={"type": reason, **values})


def message(text='{"ok":true}'):
    return event("answer", "agent.message", content=[{"type": "text", "text": text}])


class FakeStream:
    def __init__(self, events):
        self.events = iter(events)
        self.closed = False

    def next_event(self, deadline):
        try:
            return next(self.events)
        except StopIteration:
            raise CMAError("disconnected")

    def close(self):
        self.closed = True


class FakeClient:
    def __init__(self, events):
        self.feed = FakeStream(events)
        self.calls = []
        self.opened = False

    def stream(self, session_id, **kwargs):
        self.opened = True
        return self.feed

    def call(self, method, path, body, **kwargs):
        if not self.opened:
            raise AssertionError("Send happened before stream opened")
        self.calls.append(body)
        return {"data": [{"id": "accepted" if len(self.calls) == 1 else f"reply{len(self.calls)}"}]}


class ClientTests(unittest.TestCase):
    def test_old_idle_and_old_message_do_not_finish_new_turn(self):
        client = FakeClient([
            {**message("old"), "id": "old-answer"}, idle("old-idle"), event("unrelated", "session.status_running"),
            event("accepted", "user.message"), None, message(), idle("new-idle"),
        ])
        result = run_turn(client, "session_a", "new request")
        self.assertEqual(result.text, '{"ok":true}')
        self.assertEqual(result.stop, "end_turn")
        self.assertEqual(len(client.calls), 1)
        self.assertTrue(client.feed.closed)

    def test_missing_acceptance_echo_is_not_assumed_success(self):
        client = FakeClient([message(), idle("idle")])
        with self.assertRaises(CMAError):
            run_turn(client, "session_a", "prompt")
        self.assertEqual(len(client.calls), 1)

    def test_terminal_failure_and_refusal_are_not_success(self):
        for terminal in [
            event("failed", "session.error"),
            event("terminated", "session.status_terminated"),
            event("deleted", "session.deleted"),
            idle("exhausted", "retries_exhausted"),
            {**idle("refused"), "stop_details": {"type": "refusal"}},
        ]:
            with self.subTest(terminal=terminal):
                with self.assertRaises(CMAError):
                    run_turn(FakeClient([event("accepted", "user.message"), message(), terminal]), "s", "p")

    def test_requires_action_denies_confirmation_then_continues(self):
        client = FakeClient([
            event("accepted", "user.message"),
            event("call", "agent.tool_use", name="write", evaluated_permission="ask"),
            idle("action", "requires_action", event_ids=["call"]),
            message(), idle("done"),
        ])
        run_turn(client, "s", "p")
        reply = client.calls[1]["events"][0]
        self.assertEqual(reply["type"], "user.tool_confirmation")
        self.assertEqual(reply["result"], "deny")
        self.assertEqual(reply["tool_use_id"], "call")

    def test_custom_tool_is_not_executed_and_gets_error(self):
        client = FakeClient([
            event("accepted", "user.message"),
            event("custom", "agent.custom_tool_use", name="exfiltrate"),
            idle("action", "requires_action", event_ids=["custom"]),
            message(), idle("done"),
        ])
        run_turn(client, "s", "p")
        self.assertTrue(client.calls[1]["events"][0]["is_error"])

    def test_unknown_or_repeated_action_stops_without_hanging(self):
        for events in [
            [idle("action", "requires_action", event_ids=["missing"])],
            [event("call", "agent.tool_use", name="write"),
             idle("action1", "requires_action", event_ids=["call"]),
             idle("action2", "requires_action", event_ids=["call"])],
        ]:
            client = FakeClient([event("accepted", "user.message"), *events])
            with self.assertRaises(CMAError):
                run_turn(client, "s", "p")
            self.assertLessEqual(len(client.calls), 2)

    def test_already_allowed_builtin_waits_without_resending(self):
        client = FakeClient([
            event("accepted", "user.message"),
            event("call", "agent.tool_use", name="bash", evaluated_permission="allow"),
            idle("action", "requires_action", event_ids=["call"]),
            message(), idle("done"),
        ])
        run_turn(client, "s", "p")
        self.assertEqual(len(client.calls), 1)

    def test_silence_deadline_returns_even_without_a_keepalive(self):
        class Silent:
            def __iter__(self):
                time.sleep(0.25)
                return iter([])

            def close(self):
                pass
        stream = EventStream(Silent())
        start = time.monotonic()
        with self.assertRaises(DeadlineExceeded):
            stream.next_event(start + 0.03)
        self.assertLess(time.monotonic() - start, 0.2)
        stream.close()

    def test_slow_request_deadline_is_not_an_auto_retry(self):
        calls = []
        def operation():
            calls.append(1)
            time.sleep(0.25)
        start = time.monotonic()
        with self.assertRaises(DeadlineExceeded):
            bounded(operation, start + 0.03)
        self.assertEqual(calls, [1])
        self.assertLess(time.monotonic() - start, 0.2)

    def test_keepalives_cannot_extend_total_turn_deadline(self):
        client = FakeClient([])
        client.feed.next_event = lambda deadline: None
        with self.assertRaises(DeadlineExceeded):
            run_turn(client, "s", "p", timeout=0.02)
        self.assertEqual(len(client.calls), 1)
        self.assertTrue(client.feed.closed)

    def test_accepted_event_ids_are_persisted_before_consumption(self):
        client = FakeClient([event("accepted", "user.message"), message(), idle("done")])
        order = []
        run_turn(client, "s", "p",
                 on_send=lambda events: order.append("intent"),
                 on_accepted=lambda ids: order.append(("accepted", ids)),
                 on_event=lambda value: order.append(("event", value["id"])))
        self.assertEqual(order[:3], ["intent", ("accepted", ["accepted"]), ("event", "accepted")])

class SDKClientTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("AWS_BEARER_TOKEN_BEDROCK", "ANTHROPIC_BEDROCK_BASE_URL"):
            os.environ.pop(name, None)
        self.aws = Mock()
        self.aws.get_credentials.return_value.get_frozen_credentials.return_value = ReadOnlyCredentials(
            "TEST_ACCESS_KEY", "TEST_SECRET_KEY", "TEST_SESSION_TOKEN"
        )
        self.agent_body = {
            "name": "once", "model": "us.anthropic.claude-opus-5-5",
            "execution_identity": {"type": "aws_role", "role_arn": "arn:aws:iam::123456789012:role/test-session"},
        }
        self.requests = []

    def client(self, handler, **kwargs):
        def handle(request):
            self.requests.append(request)
            return handler(request)
        transport = httpx2.Client(transport=httpx2.MockTransport(handle), follow_redirects=False)
        self.addCleanup(transport.close)
        return CMAClient(self.aws, "us-west-2", http_client=transport, **kwargs)

    def assert_request(self, request, method, path, access_key="TEST_ACCESS_KEY", token="TEST_SESSION_TOKEN"):
        self.assertEqual(request.method, method)
        self.assertEqual(
            str(request.url),
            f"https://bedrock.us-west-2.amazonaws.com/anthropic/v1/{path}",
        )
        self.assertEqual(request.headers["anthropic-version"], "2023-06-01")
        self.assertEqual(request.headers["anthropic-beta"], "managed-agents-2026-04-01")
        self.assertEqual(request.headers["x-amz-security-token"], token)
        self.assertRegex(request.headers["x-amz-date"], r"^\d{8}T\d{6}Z$")
        self.assertRegex(
            request.headers["authorization"],
            rf"^AWS4-HMAC-SHA256 Credential={access_key}/\d{{8}}/us-west-2/bedrock/aws4_request, "
            r"SignedHeaders=[a-z0-9;-]+, Signature=[0-9a-f]{64}$",
        )
        signed = request.headers["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
        for header in ("anthropic-version", "anthropic-beta", "host", "x-amz-date", "x-amz-security-token"):
            self.assertIn(header, signed)

    def test_create_agent_signed_json_and_response_conversion(self):
        body = {**self.agent_body, "name": "調査", "metadata": {"run_id": "test"}}
        response = {
            "id": "agent_a", "type": "agent", "created_at": "2026-12-09T00:00:00Z",
            "model": {"id": body["model"]}, "description": None,
        }
        client = self.client(lambda request: httpx2.Response(200, json=response))
        result = client.call("POST", "agents", body)
        self.assertEqual(result, response)
        self.assertNotIn("archived_at", result)
        self.assertNotIn("effort", result["model"])
        self.assertEqual(json.loads(json.dumps(result)), response)
        self.assertEqual(len(self.requests), 1)
        request = self.requests[0]
        self.assert_request(request, "POST", "agents")
        self.assertEqual(request.headers["content-type"], "application/json")
        self.assertEqual(json.loads(request.content), body)
        self.aws.get_credentials.assert_called_once_with()
        self.aws.get_credentials.return_value.get_frozen_credentials.assert_called_once_with()

    def test_create_session_and_send_events_preserve_json(self):
        session = {
            "agent": {"id": "agent_a", "version": 1}, "environment_id": "environment_a",
            "title": "検証", "metadata": {"run_id": "test"}, "resources": [],
        }
        sent = {"events": [{"type": "user.message", "content": [{"type": "text", "text": "調査してください"}]}]}
        accepted = {"data": [event("accepted", "user.message", content=sent["events"][0]["content"])]}
        responses = iter([{"id": "session_a", "type": "session", "title": None}, accepted])
        client = self.client(lambda request: httpx2.Response(200, json=next(responses)))
        self.assertEqual(client.call("POST", "sessions", session)["id"], "session_a")
        self.assertEqual(client.call("POST", "sessions/session_a/events", sent), accepted)
        self.assertEqual(len(self.requests), 2)
        for request, path, body in zip(self.requests, ["sessions", "sessions/session_a/events"], [session, sent]):
            self.assert_request(request, "POST", path)
            self.assertEqual(json.loads(request.content), body)

    def test_cleanup_retrieve_delete_and_archive_routes(self):
        operations = [
            ("GET", "sessions/session_a", {"id": "session_a", "type": "session", "status": "idle"}),
            ("GET", "agents/agent_a", {"id": "agent_a", "type": "agent", "metadata": {"run_id": "test"}}),
            ("DELETE", "sessions/session_a", {"id": "session_a", "type": "session_deleted"}),
            ("POST", "agents/agent_a/archive", {
                "id": "agent_a", "type": "agent", "archived_at": "2026-12-09T00:00:00Z",
            }),
        ]
        responses = iter(item[2] for item in operations)
        client = self.client(lambda request: httpx2.Response(200, json=next(responses)))
        for method, path, response in operations:
            with self.subTest(method=method, path=path):
                self.assertEqual(client.call(method, path), response)
                self.assert_request(self.requests[-1], method, path)
                self.assertEqual(self.requests[-1].content, b"")
        self.assertEqual(len(self.requests), len(operations))

    def test_sdk_stream_multiline_utf8_comments_and_event_conversion(self):
        wire = (
            ':keepalive\n\nevent: ping\ndata: {"type":"ping"}\n\n'
            'event: agent.message\nid: ignored\ndata: {"id":"answer",\n'
            'data: "type":"agent.message","processed_at":"2026-12-09T00:00:00Z",'
            '"content":[{"type":"text","text":"日本語"}]}\n\n'
            'event: session.status_idle\ndata: {"id":"done","type":"session.status_idle",'
            '"stop_reason":{"type":"end_turn"}}\n\n'
        ).encode()
        closed = threading.Event()

        class Chunks(httpx2.SyncByteStream):
            def __iter__(self):
                for value in wire:
                    yield bytes([value])

            def close(self):
                closed.set()

        client = self.client(lambda request: httpx2.Response(
            200, headers={"content-type": "text/event-stream"}, stream=Chunks(),
        ))
        deadline = time.monotonic() + 5
        stream = client.stream("session_a", deadline=deadline)
        self.addCleanup(stream.close)
        self.assertEqual(stream.next_event(deadline), {
            **message("日本語"), "processed_at": "2026-12-09T00:00:00Z",
        })
        self.assertEqual(stream.next_event(deadline), idle("done"))
        with self.assertRaisesRegex(CMAError, "disconnected"):
            stream.next_event(deadline)
        self.assertTrue(closed.wait(0.5))
        self.assertEqual(len(self.requests), 1)
        self.assert_request(self.requests[0], "GET", "sessions/session_a/events/stream")
        self.assertEqual(self.requests[0].headers["accept"], "text/event-stream")
        self.assertIn("accept", self.requests[0].headers["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";"))

    def test_sdk_stream_partial_frame_does_not_emit_an_event(self):
        client = self.client(lambda request: httpx2.Response(
            200, headers={"content-type": "text/event-stream"},
            content=b'event: agent.message\ndata: {"id":"incomplete"}\n',
        ))
        deadline = time.monotonic() + 5
        stream = client.stream("session_a", deadline=deadline)
        self.addCleanup(stream.close)
        with self.assertRaisesRegex(CMAError, "disconnected"):
            stream.next_event(deadline)
        self.assertEqual(len(self.requests), 1)

    def test_sdk_stream_error_does_not_expose_response_body(self):
        for wire in [
            'event: error\ndata: {"type":"error","error":{"type":"api_error","message":"PRIVATE_PROMPT"}}\n\n',
            'event: agent.message\ndata: PRIVATE_PROMPT\n\n',
        ]:
            with self.subTest(wire=wire):
                client = self.client(lambda request: httpx2.Response(
                    200, headers={"content-type": "text/event-stream"}, content=wire,
                ))
                deadline = time.monotonic() + 5
                stream = client.stream("session_a", deadline=deadline)
                self.addCleanup(stream.close)
                with self.assertRaisesRegex(CMAError, "SSE read failed") as error:
                    stream.next_event(deadline)
                self.assertNotIn("PRIVATE_PROMPT", str(error.exception))

    def test_run_turn_uses_sdk_stream_and_sends_once(self):
        events = [
            {**message("old"), "id": "old-answer"}, idle("old-idle"),
            event("accepted", "user.message"), message(), idle("done"),
        ]
        wire = "".join(f"event: {item['type']}\ndata: {json.dumps(item)}\n\n" for item in events)

        def handle(request):
            if request.method == "GET":
                return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=wire)
            return httpx2.Response(200, json={"data": [event("accepted", "user.message")]})

        client = self.client(handle)
        result = run_turn(client, "session_a", "new request")
        self.assertEqual(result.text, '{"ok":true}')
        self.assertEqual(result.stop, "end_turn")
        self.assertEqual(result.accepted_ids, ["accepted"])
        self.assertEqual([item["id"] for item in result.events], ["accepted", "answer", "done"])
        self.assertEqual([item.method for item in self.requests], ["GET", "POST"])
        self.assertEqual(json.loads(self.requests[1].content), {
            "events": [{"type": "user.message", "content": [{"type": "text", "text": "new request"}]}],
        })

    def test_post_http_failure_is_never_retried_or_echoed(self):
        for status in (400, 403, 409, 429, 500, 503):
            with self.subTest(status=status):
                self.requests.clear()
                client = self.client(lambda request: httpx2.Response(
                    status, headers={"x-should-retry": "true", "retry-after": "0"},
                    json={"error": {"type": "api_error", "message": "PRIVATE_PROMPT"}},
                ))
                with self.assertRaises(CMAHTTPError) as error:
                    client.call("POST", "agents", self.agent_body)
                self.assertEqual(error.exception.status, status)
                self.assertNotIn("PRIVATE_PROMPT", str(error.exception))
                self.assertEqual(len(self.requests), 1)

    def test_post_transport_error_is_never_retried_or_echoed(self):
        for error_type in (httpx2.ConnectError, httpx2.ReadTimeout):
            with self.subTest(error_type=error_type):
                self.requests.clear()

                def fail(request):
                    raise error_type("PRIVATE_PROMPT", request=request)

                client = self.client(fail)
                with self.assertRaisesRegex(CMAError, "not retried") as error:
                    client.call("POST", "agents", self.agent_body)
                self.assertNotIn("PRIVATE_PROMPT", str(error.exception))
                self.assertEqual(len(self.requests), 1)

    def test_redirect_is_not_followed(self):
        for status in (302, 307, 308):
            with self.subTest(status=status):
                self.requests.clear()
                client = self.client(lambda request: httpx2.Response(
                    status, headers={"location": "https://redirect.invalid/PRIVATE_PROMPT"}, content="PRIVATE_PROMPT",
                ))
                with self.assertRaises(CMAHTTPError) as error:
                    client.call("POST", "agents", self.agent_body)
                self.assertEqual(error.exception.status, status)
                self.assertNotIn("PRIVATE_PROMPT", str(error.exception))
                self.assertEqual(len(self.requests), 1)
                self.assert_request(self.requests[0], "POST", "agents")

    def test_redirect_enabled_transport_is_rejected(self):
        handler = Mock()
        with httpx2.Client(transport=httpx2.MockTransport(handler), follow_redirects=True) as transport:
            with self.assertRaisesRegex(ValueError, "redirect"):
                CMAClient(self.aws, "us-west-2", http_client=transport)
        handler.assert_not_called()

    def test_role_credentials_refresh_for_calls_and_streams(self):
        credentials = [
            ReadOnlyCredentials(f"TEST_KEY_{index}", f"TEST_SECRET_{index}", f"TEST_TOKEN_{index}")
            for index in range(3)
        ]
        frozen = self.aws.get_credentials.return_value.get_frozen_credentials
        frozen.side_effect = credentials

        def handle(request):
            if request.url.path.endswith("/stream"):
                return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content="")
            return httpx2.Response(200, json={"id": "session_a", "type": "session"})

        client = self.client(handle)
        client.call("GET", "sessions/session_a")
        client.call("GET", "sessions/session_a")
        stream = client.stream("session_a", deadline=time.monotonic() + 5)
        self.addCleanup(stream.close)
        self.assertEqual(self.aws.get_credentials.call_count, 3)
        self.assertEqual(frozen.call_count, 3)
        for index, request in enumerate(self.requests):
            path = "sessions/session_a/events/stream" if index == 2 else "sessions/session_a"
            self.assert_request(request, "GET", path, f"TEST_KEY_{index}", f"TEST_TOKEN_{index}")
        self.assertEqual(len(self.requests), 3)
        self.assertFalse(client.http_client.is_closed)

    def test_missing_role_credentials_and_session_token_are_rejected(self):
        for credentials in (None, ReadOnlyCredentials("key", "secret", None), ReadOnlyCredentials("key", "secret", "")):
            for streaming in (False, True):
                with self.subTest(credentials=credentials, streaming=streaming):
                    self.aws.get_credentials.return_value = None if credentials is None else Mock()
                    if credentials is not None:
                        self.aws.get_credentials.return_value.get_frozen_credentials.return_value = credentials
                    client = self.client(lambda request: httpx2.Response(200, json={}))
                    with self.assertRaisesRegex(CMAError, "credentials"):
                        if streaming:
                            client.stream("session_a", deadline=time.monotonic() + 5)
                        else:
                            client.call("GET", "sessions/session_a")
        self.assertEqual(self.requests, [])

    def test_bedrock_bearer_token_is_rejected_before_sending(self):
        client = self.client(lambda request: httpx2.Response(200, json={}))
        with patch.dict(os.environ, {"AWS_BEARER_TOKEN_BEDROCK": "PRIVATE_TOKEN"}):
            with self.assertRaisesRegex(CMAError, "AWS_BEARER_TOKEN_BEDROCK") as error:
                client.call("GET", "sessions/session_a")
        self.assertNotIn("PRIVATE_TOKEN", str(error.exception))
        self.assertEqual(self.requests, [])

    def test_sdk_timeout_is_bounded_by_request_timeout_and_deadline(self):
        client = self.client(lambda request: httpx2.Response(200, json={"id": "session_a"}), request_timeout=2)
        client.call("GET", "sessions/session_a", deadline=time.monotonic() + 10)
        client.call("GET", "sessions/session_a", deadline=time.monotonic() + 1)
        for request, maximum in zip(self.requests, (2, 1)):
            for timeout in request.extensions["timeout"].values():
                self.assertGreater(timeout, 0)
                self.assertLessEqual(timeout, maximum)
        count = len(self.requests)
        with self.assertRaises(DeadlineExceeded):
            client.call("GET", "sessions/session_a", deadline=time.monotonic() - 1)
        self.assertEqual(len(self.requests), count)
