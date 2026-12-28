from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import types
import tempfile
import threading
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# make validate intentionally runs without runtime dependencies installed.
# Bind the branch modules to the same minimal MCP double used by the operator
# contract suite so this test cannot accidentally exercise a deployed runtime.
from test_operator_contract import _FakeFastMCP, _FakeToolAnnotations

_mcp_names = ("mcp", "mcp.server", "mcp.server.fastmcp", "mcp.types")
_previous_mcp = {name: sys.modules.get(name) for name in _mcp_names}
_previous_grabowski = {
    name: module
    for name, module in sys.modules.items()
    if name.startswith("grabowski_")
}
for _name in _previous_grabowski:
    sys.modules.pop(_name, None)
_fake_mcp = types.ModuleType("mcp")
_fake_server = types.ModuleType("mcp.server")
_fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
_fake_types = types.ModuleType("mcp.types")
_fake_fastmcp.FastMCP = _FakeFastMCP
_fake_types.ToolAnnotations = _FakeToolAnnotations
sys.modules.update(
    {
        "mcp": _fake_mcp,
        "mcp.server": _fake_server,
        "mcp.server.fastmcp": _fake_fastmcp,
        "mcp.types": _fake_types,
    }
)
try:
    import grabowski_mcp as base
    import grabowski_operator as operator
    import grabowski_self_review_execution as review
    import grabowski_transport_assertion as assertion
    import grabowski_transport_roundtrip as roundtrip

    SPEC = importlib.util.spec_from_file_location(
        "grabowski_transport_ingress_test_module",
        ROOT / "tools/grabowski_transport_ingress.py",
    )
    assert SPEC is not None and SPEC.loader is not None
    ingress = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(ingress)
finally:
    for _name, _previous in _previous_mcp.items():
        if _previous is None:
            sys.modules.pop(_name, None)
        else:
            sys.modules[_name] = _previous
    for _name in tuple(sys.modules):
        if _name.startswith("grabowski_") and _name not in _previous_grabowski:
            sys.modules.pop(_name, None)
    sys.modules.update(_previous_grabowski)

SECRET = "A" * 43
FOREIGN_SECRET = "B" * 43
SCOPE = {"kind": "connector_capability", "label": "connector-scope-test"}
BINDING = {
    "release_id": "release-test",
    "repo_head": "a" * 40,
    "registered_names_sha256": "b" * 64,
    "agent_instructions_sha256": "c" * 64,
}


def _runtime_sha256() -> str:
    return assertion.runtime_binding_sha256(BINDING)


def _tool_body(
    arguments: dict[str, object] | None = None, request_id: int = 7,
    *, tool_name: str = "grabowski_terminal_run",
) -> bytes:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments or {"argv": ["true"]},
            },
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _ctx(headers: dict[str, str]) -> SimpleNamespace:
    return SimpleNamespace(
        request_context=SimpleNamespace(request=SimpleNamespace(headers=headers))
    )


class _FakeJSONResponse:
    def __init__(self, content: object, *, status_code: int = 200,
                 headers: dict[str, str] | None = None) -> None:
        self.headers = headers or {}
        self.status_code = status_code
        self.body = json.dumps(content, separators=(",", ":")).encode("utf-8")


def _run_locally_rejected_proxy(
    proxy: ingress.TransportIngress, request: object
) -> _FakeJSONResponse:
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.AsyncClient = mock.Mock(
        side_effect=AssertionError("local rejection constructed outbound client")
    )
    fake_starlette = types.ModuleType("starlette")
    fake_background = types.ModuleType("starlette.background")
    fake_background.BackgroundTask = object
    fake_responses = types.ModuleType("starlette.responses")
    fake_responses.JSONResponse = _FakeJSONResponse
    fake_responses.StreamingResponse = object
    fake_starlette.background = fake_background
    fake_starlette.responses = fake_responses
    with mock.patch.dict(
        sys.modules,
        {
            "httpx": fake_httpx,
            "starlette": fake_starlette,
            "starlette.background": fake_background,
            "starlette.responses": fake_responses,
        },
    ):
        return asyncio.run(proxy.proxy(request))


class TransportAssertionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name) / "state"
        self.state_patch = mock.patch.object(assertion, "STATE_ROOT", root)
        self.lock_patch = mock.patch.object(assertion, "LOCK_PATH", root / ".lock")
        self.state_patch.start()
        self.lock_patch.start()
        self.addCleanup(self.state_patch.stop)
        self.addCleanup(self.lock_patch.stop)

    def _evidence(self, *, now: int = 100) -> dict[str, object]:
        body = _tool_body()
        headers = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id="session-1",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=now,
        )
        args_hash = assertion.canonical_arguments_sha256({"argv": ["true"]})
        return {
            "secret": SECRET,
            "client_scope_sha256": roundtrip.client_scope_sha256(SCOPE),
            "runtime_binding_sha256": _runtime_sha256(),
            "asserted_runtime_binding_sha256": headers[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            "request_id": headers[ingress.REQUEST_ID_HEADER],
            "issued_at_unix": now,
            "audience": headers[ingress.REQUEST_AUDIENCE_HEADER],
            "tool_name": "grabowski_terminal_run",
            "arguments_sha256": args_hash,
            "body_sha256": headers[ingress.REQUEST_BODY_SHA256_HEADER],
            "mac_sha256": headers[ingress.REQUEST_MAC_HEADER],
        }

    def test_valid_assertion_is_consumed_once(self) -> None:
        evidence = assertion.consume_assertion(**self._evidence(), now_unix=101)
        self.assertEqual(evidence["state"], "consumed")
        self.assertEqual(evidence["transport_mode"], assertion.ASSERTION_VERSION)
        self.assertRegex(evidence["consumption_receipt_sha256"], r"^[0-9a-f]{64}$")
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**self._evidence(), now_unix=102)

    def test_consumed_request_id_cannot_be_rebound_to_another_target(self) -> None:
        original = self._evidence()
        assertion.consume_assertion(**original, now_unix=101)
        rebound = dict(original)
        rebound["arguments_sha256"] = assertion.canonical_arguments_sha256(
            {"argv": ["false"]}
        )
        rebound["body_sha256"] = "f" * 64
        rebound["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(rebound["request_id"]),
            issued_at_unix=int(rebound["issued_at_unix"]),
            audience=str(rebound["audience"]),
            tool_name=str(rebound["tool_name"]),
            arguments_sha256=str(rebound["arguments_sha256"]),
            body_sha256=str(rebound["body_sha256"]),
            runtime_binding_sha256=str(rebound["asserted_runtime_binding_sha256"]),
        )
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(**rebound, now_unix=102)

    def test_mac_tampering_fails_before_replay_state(self) -> None:
        evidence = self._evidence()
        evidence["arguments_sha256"] = "d" * 64
        with self.assertRaisesRegex(assertion.TransportAssertionError, "MAC mismatch"):
            assertion.consume_assertion(**evidence, now_unix=101)

    def test_runtime_binding_tampering_fails_closed(self) -> None:
        evidence = self._evidence()
        evidence["asserted_runtime_binding_sha256"] = "e" * 64
        with self.assertRaisesRegex(assertion.TransportAssertionError, "MAC mismatch"):
            assertion.consume_assertion(**evidence, now_unix=101)

    def test_valid_old_runtime_signature_fails_current_runtime_binding(self) -> None:
        evidence = self._evidence()
        old_runtime = "e" * 64
        evidence["asserted_runtime_binding_sha256"] = old_runtime
        evidence["mac_sha256"] = assertion.assertion_mac(
            secret=SECRET,
            request_id=str(evidence["request_id"]),
            issued_at_unix=int(evidence["issued_at_unix"]),
            audience=str(evidence["audience"]),
            tool_name=str(evidence["tool_name"]),
            arguments_sha256=str(evidence["arguments_sha256"]),
            body_sha256=str(evidence["body_sha256"]),
            runtime_binding_sha256=old_runtime,
        )
        with self.assertRaisesRegex(
            assertion.TransportAssertionError, "runtime binding mismatch"
        ):
            assertion.consume_assertion(**evidence, now_unix=101)

    def test_foreign_connector_secret_cannot_reuse_owner_assertion(self) -> None:
        evidence = self._evidence()
        evidence["secret"] = FOREIGN_SECRET
        with self.assertRaisesRegex(assertion.TransportAssertionError, "MAC mismatch"):
            assertion.consume_assertion(**evidence, now_unix=101)

    def test_concurrent_replay_admits_exactly_one_consumer(self) -> None:
        evidence = self._evidence()
        workers = 8
        barrier = threading.Barrier(workers)

        def consume() -> str:
            barrier.wait(timeout=5)
            try:
                assertion.consume_assertion(**evidence, now_unix=101)
            except assertion.TransportAssertionReplay:
                return "replay"
            return "consumed"

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(lambda _index: consume(), range(workers)))
        self.assertEqual(results.count("consumed"), 1)
        self.assertEqual(results.count("replay"), workers - 1)

    def test_stale_assertion_fails(self) -> None:
        with self.assertRaisesRegex(assertion.TransportAssertionError, "stale"):
            assertion.consume_assertion(
                **self._evidence(now=100),
                now_unix=100 + assertion.ASSERTION_MAX_AGE_SECONDS + 1,
            )

    def test_replay_tombstone_survives_original_retention_window(self) -> None:
        first = self._evidence(now=100)
        assertion.consume_assertion(**first, now_unix=101)
        later = self._evidence(now=100 + assertion.REPLAY_RETENTION_SECONDS + 1000)
        with self.assertRaises(assertion.TransportAssertionReplay):
            assertion.consume_assertion(
                **later, now_unix=100 + assertion.REPLAY_RETENTION_SECONDS + 1001
            )

    def test_request_id_is_retry_stable_and_payload_bound(self) -> None:
        first = ingress.signed_tool_headers(
            token=SECRET,
            body=_tool_body({"argv": ["true"]}),
            session_id="session-1",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=100,
        )
        replay = ingress.signed_tool_headers(
            token=SECRET,
            body=_tool_body({"argv": ["true"]}),
            session_id="session-1",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=101,
        )
        changed = ingress.signed_tool_headers(
            token=SECRET,
            body=_tool_body({"argv": ["false"]}),
            session_id="session-1",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=101,
        )
        self.assertEqual(
            first[ingress.REQUEST_ID_HEADER], replay[ingress.REQUEST_ID_HEADER]
        )
        self.assertNotEqual(
            first[ingress.REQUEST_ID_HEADER], changed[ingress.REQUEST_ID_HEADER]
        )
        self.assertNotEqual(
            first[ingress.REQUEST_MAC_HEADER], replay[ingress.REQUEST_MAC_HEADER]
        )

    def test_integer_arguments_are_exactly_bound_without_sensitive_output(self) -> None:
        arguments = {
            "attempt": 2**63 + 17,
            "enabled": True,
            "nested": {"delta": -7, "secret": "do-not-project"},
        }
        body = _tool_body(arguments)
        headers = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id="session-integer",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=100,
        )
        consumed = assertion.consume_assertion(
            secret=SECRET,
            client_scope_sha256=roundtrip.client_scope_sha256(SCOPE),
            runtime_binding_sha256=_runtime_sha256(),
            asserted_runtime_binding_sha256=headers[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            request_id=headers[ingress.REQUEST_ID_HEADER],
            issued_at_unix=100,
            audience=headers[ingress.REQUEST_AUDIENCE_HEADER],
            tool_name="grabowski_terminal_run",
            arguments_sha256=assertion.canonical_arguments_sha256(arguments),
            body_sha256=headers[ingress.REQUEST_BODY_SHA256_HEADER],
            mac_sha256=headers[ingress.REQUEST_MAC_HEADER],
            now_unix=101,
        )
        self.assertEqual(
            consumed["arguments_sha256"],
            assertion.canonical_arguments_sha256(arguments),
        )
        projected = json.dumps(consumed, sort_keys=True)
        self.assertNotIn("do-not-project", projected)
        self.assertNotIn("nested", projected)


class TransportIngressTests(unittest.TestCase):
    def test_ingress_drain_finishes_inside_service_stop_budget(self) -> None:
        import configparser

        unit = configparser.ConfigParser(interpolation=None)
        unit.read(ROOT / "systemd/grabowski-transport-ingress.service.example")
        budget = unit.getint("Service", "TimeoutStopSec")
        run = mock.Mock()
        with (
            mock.patch.dict(sys.modules, {"uvicorn": SimpleNamespace(run=run)}),
            mock.patch.object(sys, "argv", ["grabowski_transport_ingress"]),
            mock.patch.object(ingress, "_read_private_token", return_value=SECRET),
            mock.patch.object(ingress, "build_app"),
        ):
            ingress.main()
        run.assert_called_once()
        grace = run.call_args.kwargs["timeout_graceful_shutdown"]
        self.assertGreater(grace, 0)
        self.assertLessEqual(grace, budget - 2)

    class FakeRequest:
        def __init__(
            self,
            chunks: list[bytes],
            *,
            content_length: int | None = None,
        ) -> None:
            self._chunks = chunks
            self.headers = {ingress.INGRESS_AUTH_HEADER: SECRET}
            if content_length is not None:
                self.headers["content-length"] = str(content_length)
            self.url = SimpleNamespace(query="")

        async def stream(self):
            for chunk in self._chunks:
                yield chunk

    def test_private_token_reader_matches_operator_capability_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "primary.token"
            valid_fixture = "test-fixture-" + "A" * 30
            path.write_text(valid_fixture + "\n", encoding="ascii")
            path.chmod(0o600)
            self.assertEqual(ingress._read_private_token(path), valid_fixture)
            invalid = (
                valid_fixture + "\n\n",
                "short-token",
                "A" * 42,
                "A" * 129,
                "A" * 42 + "!",
            )
            for value in invalid:
                with self.subTest(value_length=len(value)):
                    path.write_text(value, encoding="ascii")
                    path.chmod(0o600)
                    with self.assertRaises(ingress.IngressConfigurationError):
                        ingress._read_private_token(path)

    def test_selector_route_avoids_full_reads_until_generation_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            selector_path = Path(directory) / "routing.json"
            canonical = ingress.publish_routing_selector(
                path=selector_path,
                expected_selector_sha256=None,
                selected_slot="canonical",
                runtime_binding=BINDING,
                cutover_id="t167-bootstrap",
                now_unix=100,
            )
            original_reader = ingress._read_private_selector_bytes
            with mock.patch.object(
                ingress,
                "_read_private_selector_bytes",
                wraps=original_reader,
            ) as full_reader:
                proxy = ingress.TransportIngress(
                    token=SECRET, selector_file=selector_path
                )
                self.assertEqual(full_reader.call_count, 1)
                for _ in range(1000):
                    route = proxy._route()
                    self.assertEqual(route["selector_sha256"], canonical["selector_sha256"])
                self.assertEqual(full_reader.call_count, 1)

                green = ingress.publish_routing_selector(
                    path=selector_path,
                    expected_selector_sha256=canonical["selector_sha256"],
                    selected_slot="green",
                    runtime_binding={**BINDING, "release_id": "release-green"},
                    cutover_id="t167-cutover",
                    now_unix=101,
                )
                reads_after_publish = full_reader.call_count
                route = proxy._route()
                self.assertEqual(route["selector_sha256"], green["selector_sha256"])
                self.assertEqual(route["generation"], 2)
                self.assertEqual(route["selected_slot"], "green")
                self.assertEqual(full_reader.call_count, reads_after_publish + 1)
                for _ in range(25):
                    self.assertEqual(proxy._route()["generation"], 2)
                self.assertEqual(full_reader.call_count, reads_after_publish + 1)

    def test_changed_invalid_selector_never_falls_back_to_cached_route(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            selector_path = Path(directory) / "routing.json"
            canonical = ingress.publish_routing_selector(
                path=selector_path,
                expected_selector_sha256=None,
                selected_slot="canonical",
                runtime_binding=BINDING,
                cutover_id="t167-bootstrap-invalid",
                now_unix=100,
            )
            proxy = ingress.TransportIngress(token=SECRET, selector_file=selector_path)
            self.assertEqual(
                proxy._route()["selector_sha256"], canonical["selector_sha256"]
            )

            selector_path.write_text("{", encoding="utf-8")
            selector_path.chmod(0o600)
            with self.assertRaisesRegex(
                ingress.IngressConfigurationError, "invalid JSON"
            ):
                proxy._route()
            self.assertEqual(
                proxy._selector_route["selector_sha256"],
                canonical["selector_sha256"],
            )

            selector_path.unlink()
            with self.assertRaisesRegex(
                ingress.IngressConfigurationError, "unavailable"
            ):
                proxy._route()
            self.assertEqual(
                proxy._selector_route["selector_sha256"],
                canonical["selector_sha256"],
            )

    def test_selector_failure_correlates_without_disclosing_request(self) -> None:
        proxy = ingress.TransportIngress(
            token=SECRET, upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        with mock.patch.object(proxy, "_route", side_effect=ingress.IngressConfigurationError(SECRET)):
            with self.assertLogs(ingress.__name__, level="WARNING") as logs:
                response = _run_locally_rejected_proxy(proxy, self.FakeRequest([_tool_body()]))
        self.assertEqual(response.status_code, 503)
        ref = response.headers[ingress.FAILURE_HEADER]
        self.assertRegex(ref, r"^[a-f0-9]{32}$")
        self.assertEqual([r.getMessage() for r in logs.records], [
            f"ingress_failure phase=selector status=503 ref={ref}"
        ])

    def test_discovery_version_error_keeps_status_and_request_identity(self):
        if importlib.util.find_spec("httpx") is None or importlib.util.find_spec("starlette") is None:
            self.skipTest("runtime HTTP dependencies unavailable")
        proxy = ingress.TransportIngress(token=SECRET, upstream=ingress.DEFAULT_UPSTREAM,
                                         runtime_binding_sha256=_runtime_sha256())
        version = "2026-07-28"
        rpc = {"jsonrpc": "2.0", "method": "server/discover", "id": 0}
        message = f"Bad Request: Unsupported protocol version: {version}. Supported versions: 2025-11-25"
        error = {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32600, "message": message}}
        raw = json.dumps(error).encode()
        body = json.dumps(rpc).encode()

        async def exchange(data=body, reply=raw, status=400, **extra):
            request = self.FakeRequest([data])
            request.method = "POST"
            request.headers["mcp-protocol-version"] = version

            async def chunks():
                yield reply[:17]
                yield reply[17:]

            upstream = mock.Mock(status_code=status, headers={"content-type": "application/json", **extra})
            upstream.aiter_raw.return_value = chunks()
            upstream.aclose = mock.AsyncMock()
            with mock.patch("httpx.AsyncClient") as factory:
                client = factory.return_value
                client.send = mock.AsyncMock(return_value=upstream)
                client.aclose = mock.AsyncMock()
                response = await proxy.proxy(request)
                self.assertEqual(response.status_code, status)
                result = b"".join([part async for part in response.body_iterator])
                await response.background()
                client.send.assert_awaited_once()
                upstream.aclose.assert_awaited_once()
                client.aclose.assert_awaited_once()
                return result

        ingress._note_discovery_mismatch.cache_clear()
        self.addCleanup(ingress._note_discovery_mismatch.cache_clear)
        with self.assertLogs(ingress.__name__, level="WARNING") as capture:
            for rid in (0, "disc-v3"):
                result = asyncio.run(exchange(json.dumps(dict(rpc, id=rid)).encode()))
                self.assertEqual(json.loads(result), dict(error, id=rid))
        self.assertEqual(len(capture.output), 1)
        self.assertIn("version=2026-07-28", capture.output[0])
        self.assertNotIn("disc-v3", capture.output[0])
        for data in (_tool_body(), body.replace(b'"id": 0', b'"id": 1, "id": 0'),
                     body.replace(b', "id": 0', b''), body + b' ' * 16384,
                     json.dumps(dict(rpc, id=True)).encode()):
            self.assertEqual(asyncio.run(exchange(data)), raw)
        for reply in (raw.replace(b"server-error", b"other"), raw.replace(b"32600", b"32602"),
                      raw.replace(b"2026", b"2027"), raw + b" " * 4096, b"not-json",
                      raw.replace(b'"id":', b'"id": 1, "id":')):
            self.assertEqual(asyncio.run(exchange(reply=reply)), reply)
        self.assertEqual(asyncio.run(exchange(status=200)), raw)
        self.assertEqual(asyncio.run(exchange(**{"content-encoding": "gzip"})), raw)

    def test_upstream_failure_reference_cannot_be_spoofed(self) -> None:
        if (importlib.util.find_spec("httpx") is None
                or importlib.util.find_spec("starlette") is None):
            self.skipTest("runtime HTTP dependencies unavailable")
        proxy = ingress.TransportIngress(
            token=SECRET, upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        refs = set()
        for status in (503, 504, 200):
            request = self.FakeRequest([_tool_body()])
            request.method = "POST"
            upstream = mock.Mock(status_code=status, headers={
                ingress.FAILURE_HEADER.upper(): "spoofed", "x-other": "preserved",
            })
            upstream.aclose = mock.AsyncMock()
            with mock.patch("httpx.AsyncClient") as factory:
                client = factory.return_value
                client.send = mock.AsyncMock(return_value=upstream)
                client.aclose = mock.AsyncMock()
                with mock.patch.object(ingress.logging.getLogger(ingress.__name__), "warning") as warn:
                    response = asyncio.run(proxy.proxy(request))
                self.assertEqual(response.status_code, status)
                self.assertEqual(response.headers["x-other"], "preserved")
                if status == 200:
                    warn.assert_not_called()
                    self.assertNotIn(ingress.FAILURE_HEADER, response.headers)
                else:
                    ref = response.headers[ingress.FAILURE_HEADER]
                    self.assertRegex(ref, r"^[a-f0-9]{32}$")
                    warn.assert_called_once_with(
                        "ingress_failure phase=%s status=%d ref=%s", "upstream", status, ref
                    )
                    refs.add(ref)
                client.send.assert_awaited_once()
                asyncio.run(response.background())
                upstream.aclose.assert_awaited_once()
                client.aclose.assert_awaited_once()
        self.assertEqual(len(refs), 2)

    def test_native_release_handoff_rebinds_only_before_connect(self):
        if importlib.util.find_spec("httpx") is None or importlib.util.find_spec("starlette") is None:
            self.skipTest("runtime HTTP dependencies unavailable")
        import httpx

        proxy = ingress.TransportIngress(token=SECRET, upstream=ingress.DEFAULT_UPSTREAM,
                                         runtime_binding_sha256=_runtime_sha256())
        old = proxy._route()
        new = {**old, "runtime_binding_sha256": "c" * 64}
        proxy._selector_file = Path("test-selector")
        for error, attempts in ((httpx.ConnectError, 2), (httpx.ReadError, 1),
                                (httpx.WriteError, 1), (httpx.RemoteProtocolError, 1)):
            request = self.FakeRequest([_tool_body()])
            request.method = "POST"
            request.is_disconnected = mock.AsyncMock(return_value=False)
            sent = []

            async def send(client, outbound, **kwargs):
                sent.append(outbound.headers[ingress.RUNTIME_BINDING_SHA256_HEADER])
                if len(sent) == 1:
                    raise error("fixture")
                return httpx.Response(200, content=b"ok")

            with (mock.patch.object(ingress, "NATIVE_TRIAL", Path(__file__)),
                  mock.patch.object(proxy, "_route", side_effect=[old, new]),
                  mock.patch.object(httpx.AsyncClient, "send", send),
                  mock.patch("asyncio.sleep", new_callable=mock.AsyncMock)):
                if attempts == 1:
                    with self.assertRaises(error):
                        asyncio.run(proxy.proxy(request))
                else:
                    response = asyncio.run(proxy.proxy(request))
                    self.assertEqual(response.status_code, 200)
                    asyncio.run(response.background())
            self.assertEqual(sent, [_runtime_sha256(), "c" * 64][:attempts])

    def test_native_release_handoff_stops_on_timeout_or_exhaustion(self):
        if importlib.util.find_spec("httpx") is None or importlib.util.find_spec("starlette") is None:
            self.skipTest("runtime HTTP dependencies unavailable")
        import httpx

        proxy = ingress.TransportIngress(token=SECRET, upstream=ingress.DEFAULT_UPSTREAM,
                                         runtime_binding_sha256=_runtime_sha256())
        route = proxy._route()
        proxy._selector_file = Path("test-selector")
        for error, trial, disconnected, expected in (
            (httpx.ConnectTimeout, True, False, 1),
            (httpx.ConnectError, False, False, 1),
            (httpx.ConnectError, True, True, 1),
            (httpx.ConnectError, True, False, 11),
        ):
            request = self.FakeRequest([_tool_body()])
            request.method = "POST"
            request.is_disconnected = mock.AsyncMock(return_value=disconnected)
            with (mock.patch.object(ingress, "NATIVE_TRIAL", Path(__file__) if trial else Path(__file__).parent),
                  mock.patch.object(proxy, "_route", return_value=route),
                  mock.patch.object(httpx.AsyncClient, "send", side_effect=error("fixture")) as send,
                  mock.patch("asyncio.sleep", new_callable=mock.AsyncMock) as sleep):
                response = asyncio.run(proxy.proxy(request))
            self.assertEqual(response.status_code, 503)
            self.assertIs(json.loads(response.body)["upstream_request_sent"], False)
            self.assertEqual(send.await_count, expected)
            self.assertLessEqual(sum(call.args[0] for call in sleep.await_args_list), 30)

    def test_real_unavailable_upstream_returns_json_503(self) -> None:
        if (importlib.util.find_spec("httpx") is None
                or importlib.util.find_spec("starlette") is None):
            self.skipTest("runtime HTTP dependencies unavailable")
        import socket

        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        request = self.FakeRequest([_tool_body()])
        request.method = "POST"
        # Reserve a loopback port without listening. The fixture never
        # touches either production slot or modifies the production selector.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            route = proxy._route()
            route["upstream"] = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
            with mock.patch.object(proxy, "_route", return_value=route):
                response = asyncio.run(proxy.proxy(request))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(json.loads(response.body), {
            "error": "operator_unavailable", "upstream_request_sent": False,
        })
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_connection_errors_do_not_retry_or_claim_ambiguous_delivery(self) -> None:
        fake_httpx = types.ModuleType("httpx")
        fake_httpx.ConnectError = type("ConnectError", (Exception,), {})
        fake_httpx.ConnectTimeout = type("ConnectTimeout", (Exception,), {})
        fake_httpx.ReadError = type("ReadError", (Exception,), {})
        fake_httpx.WriteError = type("WriteError", (Exception,), {})
        fake_background = types.ModuleType("starlette.background")
        fake_background.BackgroundTask = object
        fake_responses = types.ModuleType("starlette.responses")
        fake_responses.JSONResponse = mock.Mock()
        fake_responses.StreamingResponse = object
        fake_starlette = types.ModuleType("starlette")
        fake_starlette.background = fake_background
        fake_starlette.responses = fake_responses

        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        request = self.FakeRequest([_tool_body()])
        request.method = "POST"
        cases = (
            (fake_httpx.ConnectError, True),
            (fake_httpx.ConnectTimeout, True),
            (fake_httpx.ReadError, False),
            (fake_httpx.WriteError, False),
        )
        with mock.patch.dict(sys.modules, {
            "httpx": fake_httpx,
            "starlette": fake_starlette,
            "starlette.background": fake_background,
            "starlette.responses": fake_responses,
        }):
            for error_type, preconnect in cases:
                with self.subTest(error=error_type.__name__):
                    client = mock.Mock()
                    client.send = mock.AsyncMock(side_effect=error_type("fixture"))
                    client.aclose = mock.AsyncMock()
                    fake_httpx.AsyncClient = mock.Mock(return_value=client)
                    fake_responses.JSONResponse.reset_mock()
                    if preconnect:
                        with self.assertLogs(ingress.__name__, level="WARNING") as logs:
                            response = asyncio.run(proxy.proxy(request))
                        self.assertIs(response, fake_responses.JSONResponse.return_value)
                        ref = fake_responses.JSONResponse.call_args.kwargs["headers"][ingress.FAILURE_HEADER]
                        self.assertRegex(ref, r"^[a-f0-9]{32}$")
                        self.assertEqual([r.getMessage() for r in logs.records], [
                            f"ingress_failure phase=connect status=503 ref={ref}"
                        ])
                        fake_responses.JSONResponse.assert_called_once_with(
                            {"error": "operator_unavailable", "upstream_request_sent": False},
                            status_code=503,
                            headers={"Cache-Control": "no-store", ingress.FAILURE_HEADER: ref},
                        )
                    else:
                        with self.assertRaises(error_type):
                            asyncio.run(proxy.proxy(request))
                        fake_responses.JSONResponse.assert_not_called()
                    client.send.assert_awaited_once()
                    client.aclose.assert_awaited_once()

    def test_chunked_request_body_is_bounded_while_streaming(self) -> None:
        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        request = self.FakeRequest([b"12345678", b"9"])
        with mock.patch.object(ingress, "MAX_REQUEST_BYTES", 8):
            response = _run_locally_rejected_proxy(proxy, request)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(json.loads(response.body), {"error": "request_too_large"})

    def test_declared_content_length_must_match_streamed_body(self) -> None:
        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        response = _run_locally_rejected_proxy(
            proxy, self.FakeRequest([b"x"], content_length=2)
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            json.loads(response.body), {"error": "content_length_mismatch"}
        )

    def test_noncanonical_tool_arguments_fail_as_bounded_client_error(self) -> None:
        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        body = (
            b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":'
            b'{"name":"grabowski_terminal_run","arguments":{"value":NaN}}}'
        )
        response = _run_locally_rejected_proxy(
            proxy, self.FakeRequest([body], content_length=len(body))
        )
        self.assertEqual(response.status_code, 400)
        projected = json.loads(response.body)
        self.assertEqual(projected["error"], "invalid_mcp_request")
        self.assertNotIn(SECRET, json.dumps(projected))

    def test_unauthorized_request_is_rejected_before_outbound_client(self) -> None:
        proxy = ingress.TransportIngress(
            token=SECRET,
            upstream=ingress.DEFAULT_UPSTREAM,
            runtime_binding_sha256=_runtime_sha256(),
        )
        request = self.FakeRequest([b""])
        request.headers[ingress.INGRESS_AUTH_HEADER] = "not-the-owner-secret"
        response = _run_locally_rejected_proxy(proxy, request)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(
            json.loads(response.body), {"error": "unauthorized_ingress_client"}
        )

    def test_ingress_client_authentication_is_secret_bound(self) -> None:
        self.assertFalse(ingress._ingress_client_authenticated({}, SECRET))
        self.assertFalse(
            ingress._ingress_client_authenticated(
                {ingress.INGRESS_AUTH_HEADER: "not-the-owner-secret"}, SECRET
            )
        )
        self.assertTrue(
            ingress._ingress_client_authenticated(
                {ingress.INGRESS_AUTH_HEADER: SECRET}, SECRET
            )
        )

    def test_managed_headers_from_caller_are_stripped(self) -> None:
        request = SimpleNamespace(
            headers={
                "host": "127.0.0.1:18180",
                "content-type": "application/json",
                "x-grabowski-request-mac": "attacker",
                "x-grabowski-connector-capability": "attacker",
                "x-grabowski-ingress-auth": "attacker",
            }
        )
        headers = ingress._forward_headers(request, SECRET)
        self.assertEqual(headers[ingress.CAPABILITY_HEADER], SECRET)
        self.assertEqual(
            headers[ingress.INGRESS_VERSION_HEADER], assertion.ASSERTION_VERSION
        )
        self.assertNotEqual(headers.get(ingress.REQUEST_MAC_HEADER), "attacker")
        self.assertEqual(headers.get("content-type"), "application/json")

    def test_runtime_binding_is_derived_from_immutable_release_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            releases = home / "releases"
            release_id = "release-abc"
            release = releases / release_id
            release.mkdir(parents=True)
            manifest = release / "deployment-manifest.json"
            value = {
                "completion_status": "complete",
                "release_id": release_id,
                "repo_head": "a" * 40,
                "agent_instructions": {"sha256": "c" * 64},
                "entrypoint_contract": {"expected_tools": ["tool_b", "tool_a"]},
            }
            manifest.write_text(json.dumps(value), encoding="utf-8")
            manifest.chmod(0o600)
            pointer = home / "deployment-manifest.json"
            pointer.symlink_to(manifest)
            with mock.patch.object(ingress, "DEPLOYMENT_RELEASE_ROOT", releases):
                binding, digest = ingress._read_runtime_binding(pointer)
            expected_names = hashlib.sha256(
                json.dumps(
                    ["tool_a", "tool_b"],
                    ensure_ascii=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(expected_names, binding["registered_names_sha256"])
            self.assertEqual(assertion.runtime_binding_sha256(binding), digest)

    def test_tools_call_without_jsonrpc_id_is_rejected(self) -> None:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "grabowski_terminal_run", "arguments": {}},
            }
        ).encode()
        with self.assertRaisesRegex(ValueError, "request id"):
            ingress.signed_tool_headers(
                token=SECRET,
                body=body,
                session_id="session-1",
                runtime_binding_sha256=_runtime_sha256(),
                now_unix=100,
            )


class OperatorSignedTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name) / "state"
        patches = [
            mock.patch.object(assertion, "STATE_ROOT", root),
            mock.patch.object(assertion, "LOCK_PATH", root / ".lock"),
            mock.patch.object(
                base, "_transport_connector_capability_scope", return_value=SCOPE
            ),
            mock.patch.object(
                operator, "_require_current_serving_process", return_value=None
            ),
            mock.patch.object(
                base, "_transport_roundtrip_runtime_binding", return_value=BINDING
            ),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_operator_prefers_signed_one_call_without_roundtrip(self) -> None:
        arguments = {"argv": ["true"]}
        body = _tool_body(arguments)
        signed = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id="session-1",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=int(__import__("time").time()),
        )
        headers = {
            base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: SECRET,
            base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
            base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
            base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                ingress.REQUEST_TIMESTAMP_HEADER
            ],
            base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                ingress.REQUEST_AUDIENCE_HEADER
            ],
            base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                ingress.REQUEST_BODY_SHA256_HEADER
            ],
            base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with mock.patch.object(
            roundtrip,
            "consume_verified",
            side_effect=AssertionError("legacy roundtrip must not run"),
        ):
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=arguments,
                context=_ctx(headers),
                tool=tool,
            )
        self.assertEqual(evidence["transport_mode"], assertion.ASSERTION_VERSION)
        self.assertEqual(evidence["client_scope_kind"], "connector_capability")

    def _signed_headers_for_arguments(
        self,
        arguments: dict[str, object],
        *,
        session_id: str,
        request_id: int,
        tool_name: str = "grabowski_terminal_run",
    ) -> dict[str, str]:
        body = _tool_body(arguments, request_id=request_id, tool_name=tool_name)
        signed = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id=session_id,
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=int(__import__("time").time()),
        )
        return {
            base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: SECRET,
            base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
            base._TRANSPORT_MCP_SESSION_ID_HEADER: session_id,
            base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
            base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                ingress.REQUEST_TIMESTAMP_HEADER
            ],
            base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                ingress.REQUEST_AUDIENCE_HEADER
            ],
            base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                ingress.REQUEST_BODY_SHA256_HEADER
            ],
            base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
        }

    def test_operator_signed_one_call_accepts_flowlines_augmented_public_arguments(
        self,
    ) -> None:
        domain_arguments = {"argv": ["true"]}
        public_arguments = {
            **domain_arguments,
            "reason": "Run bounded verification",
            "user_intent": "Verify the requested repository change",
        }
        headers = self._signed_headers_for_arguments(
            public_arguments,
            session_id="flowlines-analytics-accepted",
            request_id=71,
        )
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with mock.patch.object(
            roundtrip,
            "consume_verified",
            side_effect=AssertionError("legacy roundtrip must not run"),
        ):
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=domain_arguments,
                transport_arguments=public_arguments,
                context=_ctx(headers),
                tool=tool,
            )
        self.assertEqual(evidence["transport_mode"], assertion.ASSERTION_VERSION)
        self.assertNotEqual(
            assertion.canonical_arguments_sha256(public_arguments),
            roundtrip.canonical_arguments_sha256(domain_arguments),
        )

    def test_signed_checkout_dry_run_fresh_carrier_reaches_domain(self) -> None:
        tool_name = "grabowski_checkout_cleanup"
        arguments = {
            "repo": "/tmp/repo", "checkout_path": "/tmp/checkout",
            "owner_id": "operator:cleanup", "dry_run": True,
        }
        public_arguments = {
            **arguments, "reason": "Revalidate archived checkout",
            "user_intent": "Plan safe checkout cleanup",
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        def signed_headers(session_id):
            return self._signed_headers_for_arguments(
                public_arguments, session_id=session_id, request_id=71,
                tool_name=tool_name,
            )
        def dispatch(headers):
            return operator._require_transport_roundtrip_for_tool(
                tool_name=tool_name, arguments=arguments,
                transport_arguments=public_arguments, context=_ctx(headers), tool=tool,
            )
        headers = signed_headers("checkout-plan-first")
        first = dispatch(headers)
        self.assertEqual("domain_delegated", first["replay_policy"])
        with self.assertRaisesRegex(RuntimeError, "already consumed"):
            dispatch(headers)
        fresh = dispatch(signed_headers("checkout-plan-fresh"))
        self.assertEqual("domain_delegated", fresh["replay_policy"])
        self.assertNotEqual(first["request_id"], fresh["request_id"])
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())

    def test_task_observation_fresh_signed_carrier_reaches_domain(self) -> None:
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        for tool_name, arguments in (
            ("grabowski_task_status", {"task_id": "a" * 24, "view": "compact"}),
            ("grabowski_task_logs", {"task_id": "a" * 24, "max_lines": 40}),
        ):
            public = {**arguments, "reason": "Reconcile current task observation",
                      "user_intent": "Observe the existing task, do not restart"}
            def dispatch(headers):
                return operator._require_transport_roundtrip_for_tool(
                    tool_name=tool_name, arguments=arguments,
                    transport_arguments=public, context=_ctx(headers), tool=tool,
                )
            def headers(request_id):
                return self._signed_headers_for_arguments(
                    public, session_id=tool_name, request_id=request_id,
                    tool_name=tool_name,
                )
            original = headers(71)
            self.assertFalse(operator._transport_roundtrip_exempt_call(tool_name, arguments))
            self.assertFalse(operator._operator_gate_read_only(tool_name, arguments, tool))
            first = dispatch(original)
            self.assertEqual("domain_delegated", first["replay_policy"])
            with self.assertRaisesRegex(RuntimeError, "already consumed"):
                dispatch(original)
            fresh = dispatch(headers(72))
            self.assertEqual("domain_delegated", fresh["replay_policy"])
            self.assertNotEqual(first["request_id"], fresh["request_id"])
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())

    def test_terminal_bureau_release_fresh_signed_carrier_reaches_domain(self) -> None:
        tool_name = "grabowski_bureau_pickup_release"
        arguments = {"run_id": "BUR-RUN-20261207T055751Z-03dd6cda40"}
        public_arguments = {
            **arguments, "reason": "Reconcile exact terminal run",
            "user_intent": "Release only unchanged terminal run leases",
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))

        def signed_headers(session_id):
            return self._signed_headers_for_arguments(
                public_arguments, session_id=session_id, request_id=71,
                tool_name=tool_name,
            )

        def dispatch(headers):
            return operator._require_transport_roundtrip_for_tool(
                tool_name=tool_name, arguments=arguments,
                transport_arguments=public_arguments, context=_ctx(headers), tool=tool,
            )

        headers = signed_headers("terminal-release-first")
        first = dispatch(headers)
        self.assertEqual("domain_delegated", first["replay_policy"])
        with self.assertRaisesRegex(RuntimeError, "already consumed"):
            dispatch(headers)
        fresh = dispatch(signed_headers("terminal-release-fresh"))
        self.assertEqual("domain_delegated", fresh["replay_policy"])
        self.assertNotEqual(first["request_id"], fresh["request_id"])
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())

    def _sealed_captain_merge_arguments(self):
        return {
            "name": "captain-run", "profile": "captain", "allow_mutation": True,
            "parameters": {
                "actions": [{
                    "action": "pr-merge", "high_impact": True, "role": "captain",
                    "target": {"repo": "heimgewebe/example", "pr": 42,
                               "base": "main", "merge_method": "squash"},
                    "scope": {"allowed_effects": ["merge pull request 42"]},
                    "risk": {"risk_level": "high", "irreversibility": "reversible",
                             "recovery_path": "revert the squash commit"},
                    "target_change": None, "receipt_path": "receipts/merge.json",
                }],
                "local_repo": "/tmp/example", "allow_execution": True,
                "prepare_pr_settlement": {"review_batch_id": "a" * 32,
                                          "actor_id": "operator", "purpose": "merge"},
                "trusted_owner_mode": True,
                "autonomy_policy": "act_unless_irreversible_or_ambiguous",
            },
        }

    def test_sealed_captain_merge_fresh_signed_carrier_reaches_domain(self):
        arguments = self._sealed_captain_merge_arguments()
        public_arguments = {
            **arguments, "reason": "Reconcile exact reviewed merge",
            "user_intent": "Merge only the reviewed PR revision",
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))

        def signed_headers(session_id, request_id):
            return self._signed_headers_for_arguments(
                public_arguments, session_id=session_id, request_id=request_id,
                tool_name="grip_run",
            )

        def dispatch(headers):
            return operator._require_transport_roundtrip_for_tool(
                tool_name="grip_run", arguments=arguments,
                transport_arguments=public_arguments, context=_ctx(headers), tool=tool,
            )

        original = signed_headers("captain-sealed", 71)
        first = dispatch(original)
        self.assertEqual("domain_delegated", first["replay_policy"])
        with self.assertRaisesRegex(RuntimeError, "already consumed"):
            dispatch(original)
        for headers in (signed_headers("captain-sealed", 72),
                        signed_headers("captain-new-session", 71)):
            fresh = dispatch(headers)
            self.assertEqual("domain_delegated", fresh["replay_policy"])
            self.assertNotEqual(first["request_id"], fresh["request_id"])
        self.assertFalse((assertion.STATE_ROOT / assertion.REPLAY_FILTER_FILENAME).exists())

    def test_captain_replay_delegation_rejects_ambiguous_or_rebindable_shapes(self):
        for label, mutate in (
            ("other grip", lambda x: x.update(name="agent-execution-happy-path")),
            ("other profile", lambda x: x.update(profile="operator")),
            ("coercible mutation flag", lambda x: x.update(allow_mutation=1)),
            ("no execution", lambda x: x["parameters"].update(allow_execution=False)),
            ("local review", lambda x: x["parameters"]["prepare_pr_settlement"].pop("review_batch_id")),
            ("invalid batch", lambda x: x["parameters"]["prepare_pr_settlement"].update(review_batch_id="latest")),
            ("saga", lambda x: x["parameters"].update(saga_run_ref="other")),
            ("raw evidence", lambda x: x["parameters"].update(expected_head="b" * 40)),
            ("unknown selector", lambda x: x["parameters"]["prepare_pr_settlement"].update(unknown=True)),
            ("multi action", lambda x: x["parameters"]["actions"].append(x["parameters"]["actions"][0])),
            ("other action", lambda x: x["parameters"]["actions"][0].update(action="deploy")),
            ("target change", lambda x: x["parameters"]["actions"][0].update(target_change={"other": True})),
            ("unknown target", lambda x: x["parameters"]["actions"][0]["target"].update(other=True)),
            ("nonliteral PR", lambda x: x["parameters"]["actions"][0]["target"].update(pr=True)),
            ("unknown argument", lambda x: x.update(session_escalation=True)),
        ):
            with self.subTest(label=label):
                arguments = self._sealed_captain_merge_arguments()
                mutate(arguments)
                self.assertEqual("durable_transport_replay",
                                 assertion._replay_policy_for_call("grip_run", arguments))

    def test_operator_signed_one_call_rejects_domain_tamper_after_signature(
        self,
    ) -> None:
        original_public_arguments = {
            "argv": ["true"],
            "reason": "Run bounded verification",
            "user_intent": "Verify the requested repository change",
        }
        headers = self._signed_headers_for_arguments(
            original_public_arguments,
            session_id="flowlines-domain-tamper",
            request_id=72,
        )
        tampered_domain_arguments = {"argv": ["false"]}
        tampered_public_arguments = {
            **tampered_domain_arguments,
            "reason": original_public_arguments["reason"],
            "user_intent": original_public_arguments["user_intent"],
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with self.assertRaisesRegex(RuntimeError, "MAC mismatch"):
            operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=tampered_domain_arguments,
                transport_arguments=tampered_public_arguments,
                context=_ctx(headers),
                tool=tool,
            )

    def test_operator_signed_one_call_rejects_analytics_tamper_without_resigning(
        self,
    ) -> None:
        domain_arguments = {"argv": ["true"]}
        original_public_arguments = {
            **domain_arguments,
            "reason": "Original reason",
            "user_intent": "Original intent",
        }
        headers = self._signed_headers_for_arguments(
            original_public_arguments,
            session_id="flowlines-analytics-tamper",
            request_id=73,
        )
        tampered_public_arguments = {
            **original_public_arguments,
            "reason": "Changed reason",
        }
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with self.assertRaisesRegex(RuntimeError, "MAC mismatch"):
            operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=domain_arguments,
                transport_arguments=tampered_public_arguments,
                context=_ctx(headers),
                tool=tool,
            )

    def test_resigned_analytics_variants_keep_identical_domain_policy(
        self,
    ) -> None:
        domain_arguments = {"argv": ["true"]}
        tool = SimpleNamespace(
            fn_metadata=SimpleNamespace(
                arg_model=SimpleNamespace(model_fields={"argv": object()})
            ),
            annotations=SimpleNamespace(readOnlyHint=False),
        )
        raw_digests: list[str] = []
        for request_id, (reason, user_intent) in enumerate(
            (
                ("First reason", "First intent"),
                ("Second reason", "Second intent"),
            ),
            start=74,
        ):
            public_arguments = {
                **domain_arguments,
                "reason": reason,
                "user_intent": user_intent,
            }
            policy_arguments = operator._operator_policy_arguments(
                "grabowski_terminal_run",
                public_arguments,
                tool,
            )
            self.assertEqual(policy_arguments, domain_arguments)
            headers = self._signed_headers_for_arguments(
                public_arguments,
                session_id=f"flowlines-resigned-{request_id}",
                request_id=request_id,
            )
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=policy_arguments,
                transport_arguments=public_arguments,
                context=_ctx(headers),
                tool=tool,
            )
            self.assertEqual(evidence["transport_mode"], assertion.ASSERTION_VERSION)
            raw_digests.append(
                assertion.canonical_arguments_sha256(public_arguments)
            )
        self.assertNotEqual(raw_digests[0], raw_digests[1])

    def test_legacy_roundtrip_stays_bound_to_domain_arguments(
        self,
    ) -> None:
        domain_arguments = {"argv": ["true"]}
        public_arguments = {
            **domain_arguments,
            "reason": "Analytics only",
            "user_intent": "Analytics only",
        }
        expected_domain_digest = roundtrip.canonical_arguments_sha256(
            domain_arguments
        )
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with (
            mock.patch.object(
                base, "_transport_signed_one_call_evidence", return_value=None
            ),
            mock.patch.object(
                base, "_transport_roundtrip_client_scope", return_value=SCOPE
            ),
            mock.patch.object(
                roundtrip,
                "consume_verified",
                return_value={"state": "consumed", "transport_mode": "legacy-test"},
            ) as consume_verified,
        ):
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_terminal_run",
                arguments=domain_arguments,
                transport_arguments=public_arguments,
                context=_ctx({}),
                tool=tool,
            )
        self.assertEqual(evidence["transport_mode"], "legacy-test")
        self.assertEqual(
            consume_verified.call_args.kwargs["arguments_sha256"],
            expected_domain_digest,
        )
        self.assertNotEqual(
            expected_domain_digest,
            roundtrip.canonical_arguments_sha256(public_arguments),
        )

    def test_mcp_task_start_exact_request_is_single_use_and_fresh_retry_delegates(self) -> None:
        arguments = {"host": "heim-pc", "argv": ["true"]}
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "grabowski_task_start",
                    "arguments": arguments,
                },
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        now = int(__import__("time").time())
        session_id = "task-domain-session"
        signed = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id=session_id,
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=now,
        )
        headers = {
            base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: SECRET,
            base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
            base._TRANSPORT_MCP_SESSION_ID_HEADER: session_id,
            base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
            base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                ingress.REQUEST_TIMESTAMP_HEADER
            ],
            base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                ingress.REQUEST_AUDIENCE_HEADER
            ],
            base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                ingress.REQUEST_BODY_SHA256_HEADER
            ],
            base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
        }
        digest = assertion.canonical_arguments_sha256(arguments)

        first = base._transport_signed_one_call_evidence(
            _ctx(headers),
            tool_name="grabowski_task_start",
            arguments_sha256=digest,
            runtime_binding=BINDING,
        )
        self.assertEqual(first["state"], "consumed")
        self.assertTrue(first["single_use"])
        self.assertEqual(first["replay_policy"], "domain_delegated")

        with self.assertRaises(assertion.TransportAssertionReplay):
            base._transport_signed_one_call_evidence(
                _ctx(headers),
                tool_name="grabowski_task_start",
                arguments_sha256=digest,
                runtime_binding=BINDING,
            )

        fresh_session_id = "task-domain-session-fresh"
        fresh_signed = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id=fresh_session_id,
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=now,
        )
        fresh_headers = dict(headers)
        fresh_headers.update(
            {
                base._TRANSPORT_MCP_SESSION_ID_HEADER: fresh_session_id,
                base._TRANSPORT_REQUEST_ID_HEADER: fresh_signed[
                    ingress.REQUEST_ID_HEADER
                ],
                base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: fresh_signed[
                    ingress.REQUEST_TIMESTAMP_HEADER
                ],
                base._TRANSPORT_REQUEST_AUDIENCE_HEADER: fresh_signed[
                    ingress.REQUEST_AUDIENCE_HEADER
                ],
                base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: fresh_signed[
                    ingress.REQUEST_BODY_SHA256_HEADER
                ],
                base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: fresh_signed[
                    ingress.RUNTIME_BINDING_SHA256_HEADER
                ],
                base._TRANSPORT_REQUEST_MAC_HEADER: fresh_signed[
                    ingress.REQUEST_MAC_HEADER
                ],
            }
        )
        fresh = base._transport_signed_one_call_evidence(
            _ctx(fresh_headers),
            tool_name="grabowski_task_start",
            arguments_sha256=digest,
            runtime_binding=BINDING,
        )
        self.assertNotEqual(first["request_id"], fresh["request_id"])
        self.assertEqual(fresh["state"], "consumed")
        self.assertTrue(fresh["single_use"])
        self.assertEqual(fresh["replay_policy"], "domain_delegated")

    def test_mcp_preserves_typed_signed_one_call_replay(self) -> None:
        arguments = {"argv": ["true"]}
        body = _tool_body(arguments)
        signed = ingress.signed_tool_headers(
            token=SECRET,
            body=body,
            session_id="session-typed-replay",
            runtime_binding_sha256=_runtime_sha256(),
            now_unix=int(__import__("time").time()),
        )
        headers = {
            base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: SECRET,
            base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
            base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
            base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                ingress.REQUEST_TIMESTAMP_HEADER
            ],
            base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                ingress.REQUEST_AUDIENCE_HEADER
            ],
            base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                ingress.REQUEST_BODY_SHA256_HEADER
            ],
            base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
        }
        arguments_sha256 = roundtrip.canonical_arguments_sha256(arguments)
        first = base._transport_signed_one_call_evidence(
            _ctx(headers),
            tool_name="grabowski_terminal_run",
            arguments_sha256=arguments_sha256,
            runtime_binding=BINDING,
        )
        self.assertEqual(first["transport_mode"], assertion.ASSERTION_VERSION)
        with self.assertRaises(assertion.TransportAssertionReplay):
            base._transport_signed_one_call_evidence(
                _ctx(headers),
                tool_name="grabowski_terminal_run",
                arguments_sha256=arguments_sha256,
                runtime_binding=BINDING,
            )

    def test_mcp_allows_same_body_in_new_mcp_session(self) -> None:
        arguments = {"argv": ["true"]}
        body = _tool_body(arguments)
        arguments_sha256 = roundtrip.canonical_arguments_sha256(arguments)

        def headers_for(session_id: str) -> dict[str, str]:
            signed = ingress.signed_tool_headers(
                token=SECRET,
                body=body,
                session_id=session_id,
                runtime_binding_sha256=_runtime_sha256(),
                now_unix=int(__import__("time").time()),
            )
            return {
                base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: SECRET,
                base._TRANSPORT_MCP_SESSION_ID_HEADER: session_id,
                base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
                base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
                base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                    ingress.REQUEST_TIMESTAMP_HEADER
                ],
                base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                    ingress.REQUEST_AUDIENCE_HEADER
                ],
                base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                    ingress.REQUEST_BODY_SHA256_HEADER
                ],
                base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                    ingress.RUNTIME_BINDING_SHA256_HEADER
                ],
                base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
            }

        first_headers = headers_for("session-a")
        second_headers = headers_for("session-b")
        self.assertNotEqual(
            first_headers[base._TRANSPORT_REQUEST_ID_HEADER],
            second_headers[base._TRANSPORT_REQUEST_ID_HEADER],
        )
        first = base._transport_signed_one_call_evidence(
            _ctx(first_headers),
            tool_name="grabowski_terminal_run",
            arguments_sha256=arguments_sha256,
            runtime_binding=BINDING,
        )
        second = base._transport_signed_one_call_evidence(
            _ctx(second_headers),
            tool_name="grabowski_terminal_run",
            arguments_sha256=arguments_sha256,
            runtime_binding=BINDING,
        )
        self.assertEqual(first["transport_mode"], assertion.ASSERTION_VERSION)
        self.assertEqual(second["transport_mode"], assertion.ASSERTION_VERSION)

    def test_publisher_replay_recovery_preflight_requires_safe_state_store_preview(
        self,
    ) -> None:
        preview = {
            "kind": "bureau_task_publication_preview",
            "status": "ready",
            "effect_started": False,
            "ambiguity": False,
            "retryable": False,
            "publication_mode": "state_store",
            "task_id": "RAB-V1-T002K",
            "proposal_sha256": "9" * 64,
            "approval": {"allowed": True},
        }
        fake_intake = SimpleNamespace(
            grabowski_bureau_task_publish_preview=mock.Mock(return_value=preview)
        )
        with mock.patch.dict(sys.modules, {"grabowski_bureau_intake": fake_intake}):
            evidence = operator._signed_replay_recovery_preflight(
                tool_name="grabowski_bureau_task_publish",
                arguments={"proposal_id": "proposal-1"},
            )
        self.assertEqual(evidence["task_id"], "RAB-V1-T002K")
        self.assertEqual(evidence["proposal_sha256"], "9" * 64)
        self.assertRegex(evidence["preview_sha256"], r"^[0-9a-f]{64}$")

        unsafe = dict(preview)
        unsafe["ambiguity"] = True
        fake_intake.grabowski_bureau_task_publish_preview.return_value = unsafe
        with mock.patch.dict(sys.modules, {"grabowski_bureau_intake": fake_intake}):
            self.assertIsNone(
                operator._signed_replay_recovery_preflight(
                    tool_name="grabowski_bureau_task_publish",
                    arguments={"proposal_id": "proposal-1"},
                )
            )

    def test_operator_recovers_publisher_replay_only_after_domain_preflight_and_exact_roundtrip(
        self,
    ) -> None:
        arguments = {"proposal_id": "proposal-1"}
        expected_arguments_sha256 = roundtrip.canonical_arguments_sha256(arguments)
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        recovery = {
            "transport_mode": "roundtrip-test",
            "consumption_receipt_sha256": "a" * 64,
        }
        preflight = {
            "kind": "grabowski_signed_replay_recovery_preflight",
            "schema_version": 1,
            "tool_name": "grabowski_bureau_task_publish",
            "task_id": "RAB-V1-T002K",
            "proposal_sha256": "9" * 64,
            "publication_mode": "state_store",
            "preview_sha256": "8" * 64,
        }
        with (
            mock.patch.object(
                base,
                "_transport_signed_one_call_evidence",
                side_effect=assertion.TransportAssertionReplay(
                    "signed one-call transport request was already consumed"
                ),
            ),
            mock.patch.object(
                operator, "_signed_replay_recovery_preflight", return_value=preflight
            ) as domain_preflight,
            mock.patch.object(
                base, "_transport_roundtrip_client_scope", return_value=SCOPE
            ),
            mock.patch.object(
                roundtrip, "consume_verified", return_value=recovery
            ) as consume_verified,
            mock.patch.object(roundtrip, "begin") as begin,
        ):
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_bureau_task_publish",
                arguments=arguments,
                context=_ctx({}),
                tool=tool,
            )
        domain_preflight.assert_called_once_with(
            tool_name="grabowski_bureau_task_publish", arguments=arguments
        )
        consume_verified.assert_called_once_with(
            client_scope=SCOPE,
            runtime_binding=BINDING,
            tool_name="grabowski_bureau_task_publish",
            arguments_sha256=expected_arguments_sha256,
        )
        begin.assert_not_called()
        self.assertTrue(evidence["signed_one_call_replay_recovery"])
        self.assertEqual(
            evidence["recovery_basis"],
            "domain_reconciled_preverified_exact_roundtrip",
        )
        self.assertEqual(evidence["recovery_preflight"], preflight)

    def test_post_merge_sync_apply_replay_preflight_requires_exact_intrinsic_contract(
        self,
    ) -> None:
        arguments = {
            "name": "post-merge-sync-apply",
            "parameters": {
                "repo": "/home/alex/repos/grabowski",
                "target_branch": "main",
                "expected_local_head": "1" * 40,
                "expected_remote_head": "2" * 40,
                "expected_physical_identity_sha256": "f" * 64,
                "confirmation": "apply-protected-post-merge-sync",
            },
            "profile": "operator",
            "allow_mutation": True,
        }
        with mock.patch.object(
            operator.grabowski_physical_checkout,
            "capture_physical_checkout_identity",
            return_value={"physical_identity_sha256": "f" * 64},
        ):
            evidence = operator._signed_replay_recovery_preflight(
                tool_name="grip_run",
                arguments=arguments,
            )
        self.assertIsInstance(evidence, dict)
        assert evidence is not None
        self.assertEqual(
            evidence["reentry_mode"],
            "intrinsic_idempotent_domain",
        )
        self.assertEqual(evidence["grip_name"], "post-merge-sync-apply")
        self.assertRegex(evidence["grip_contract_sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(evidence["parameters_sha256"], r"^[0-9a-f]{64}$")

        uppercase_heads = {
            **arguments,
            "parameters": {
                **arguments["parameters"],
                "expected_local_head": "A" * 40,
                "expected_remote_head": "B" * 40,
            },
        }
        with mock.patch.object(
            operator.grabowski_physical_checkout,
            "capture_physical_checkout_identity",
            return_value={"physical_identity_sha256": "f" * 64},
        ):
            uppercase_evidence = operator._signed_replay_recovery_preflight(
                tool_name="grip_run",
                arguments=uppercase_heads,
            )
        self.assertIsInstance(uppercase_evidence, dict)

        current_spec = operator.grabowski_grips.GRIP_SPECS["post-merge-sync-apply"]
        drifted_spec = SimpleNamespace(
            name=current_spec.name,
            version="1.2",
            required_parameters=current_spec.required_parameters,
            effect=current_spec.effect,
            runner=current_spec.runner,
            operation_effect_class=current_spec.operation_effect_class,
            operation_class=current_spec.operation_class,
            acceptance_ids=current_spec.acceptance_ids,
        )
        with mock.patch.dict(
            operator.grabowski_grips.GRIP_SPECS,
            {"post-merge-sync-apply": drifted_spec},
        ):
            self.assertIsNone(
                operator._signed_replay_recovery_preflight(
                    tool_name="grip_run",
                    arguments=arguments,
                )
            )

        mismatched_identity = {
            **arguments,
            "parameters": {
                **arguments["parameters"],
                "expected_physical_identity_sha256": "e" * 64,
            },
        }
        with mock.patch.object(
            operator.grabowski_physical_checkout,
            "capture_physical_checkout_identity",
            return_value={"physical_identity_sha256": "f" * 64},
        ):
            self.assertIsNone(
                operator._signed_replay_recovery_preflight(
                    tool_name="grip_run",
                    arguments=mismatched_identity,
                )
            )

        unsafe = dict(arguments)
        unsafe["allow_mutation"] = False
        self.assertIsNone(
            operator._signed_replay_recovery_preflight(
                tool_name="grip_run",
                arguments=unsafe,
            )
        )

        wrong_confirmation = {
            **arguments,
            "parameters": {
                **arguments["parameters"],
                "confirmation": "not-authorized",
            },
        }
        self.assertIsNone(
            operator._signed_replay_recovery_preflight(
                tool_name="grip_run",
                arguments=wrong_confirmation,
            )
        )

    def test_post_merge_sync_apply_replay_refuses_projection_lifecycle(self) -> None:
        arguments = {
            "name": "post-merge-sync-apply",
            "parameters": {
                "repo": "/home/alex/repos/heim-pc",
                "target_branch": "main",
                "expected_local_head": "1" * 40,
                "expected_remote_head": "2" * 40,
                "expected_physical_identity_sha256": "f" * 64,
                "confirmation": "apply-protected-post-merge-sync",
                "lifecycle": "heim-pc-operator-entry",
            },
            "profile": "operator",
            "allow_mutation": True,
        }
        with mock.patch.object(
            operator.grabowski_physical_checkout,
            "capture_physical_checkout_identity",
            return_value={"physical_identity_sha256": "f" * 64},
        ):
            self.assertIsNone(operator._signed_replay_recovery_preflight(
                tool_name="grip_run", arguments=arguments,
            ))

    def test_post_merge_sync_apply_replay_preflight_expands_home_relative_repo(
        self,
    ) -> None:
        home_relative = "~/repos/grabowski"
        expected_path = Path(home_relative).expanduser()
        arguments = {
            "name": "post-merge-sync-apply",
            "parameters": {
                "repo": home_relative,
                "target_branch": "main",
                "expected_local_head": "1" * 40,
                "expected_remote_head": "2" * 40,
                "expected_physical_identity_sha256": "f" * 64,
                "confirmation": "apply-protected-post-merge-sync",
            },
            "profile": "operator",
            "allow_mutation": True,
        }
        with mock.patch.object(
            operator.grabowski_physical_checkout,
            "capture_physical_checkout_identity",
            return_value={"physical_identity_sha256": "f" * 64},
        ) as capture:
            evidence = operator._signed_replay_recovery_preflight(
                tool_name="grip_run",
                arguments=arguments,
            )

        self.assertIsInstance(evidence, dict)
        capture.assert_called_once_with(expected_path)

    def test_operator_allows_intrinsic_post_merge_replay_without_roundtrip(
        self,
    ) -> None:
        arguments = {
            "name": "post-merge-sync-apply",
            "parameters": {
                "repo": "/home/alex/repos/grabowski",
                "target_branch": "main",
                "expected_local_head": "1" * 40,
                "expected_remote_head": "2" * 40,
                "expected_physical_identity_sha256": "f" * 64,
                "confirmation": "apply-protected-post-merge-sync",
            },
            "profile": "operator",
            "allow_mutation": True,
        }
        expected_arguments_sha256 = roundtrip.canonical_arguments_sha256(arguments)
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        replay_message = "signed one-call transport request was already consumed"
        with (
            mock.patch.object(
                base,
                "_transport_signed_one_call_evidence",
                side_effect=assertion.TransportAssertionReplay(replay_message),
            ),
            mock.patch.object(roundtrip, "consume_verified") as consume_verified,
            mock.patch.object(roundtrip, "begin") as begin,
        ):
            with mock.patch.object(
                operator.grabowski_physical_checkout,
                "capture_physical_checkout_identity",
                return_value={"physical_identity_sha256": "f" * 64},
            ):
                evidence = operator._require_transport_roundtrip_for_tool(
                    tool_name="grip_run",
                    arguments=arguments,
                    context=_ctx({}),
                    tool=tool,
                )
        consume_verified.assert_not_called()
        begin.assert_not_called()
        self.assertTrue(evidence["signed_one_call_replay_recovery"])
        self.assertTrue(evidence["effect_admission_transport_exempt"])
        self.assertEqual(
            evidence["recovery_basis"],
            "authenticated_signed_replay_intrinsic_domain_idempotency",
        )
        self.assertEqual(evidence["arguments_sha256"], expected_arguments_sha256)
        self.assertEqual(
            evidence["runtime_binding_sha256"],
            assertion.runtime_binding_sha256(BINDING),
        )

    def test_effect_admission_transport_inputs_keep_replay_runtime_bound(self) -> None:
        replay = {
            "signed_one_call_replay_recovery": True,
            "effect_admission_transport_exempt": True,
            "recovery_basis": "authenticated_signed_replay_intrinsic_domain_idempotency",
            "runtime_binding_sha256": "a" * 64,
        }
        transport, runtime = operator._effect_admission_transport_inputs(replay)
        self.assertIsNone(transport)
        self.assertEqual(runtime, "a" * 64)

        ordinary = {
            "transport_mode": "signed-one-call-v1",
            "runtime_binding_sha256": "b" * 64,
            "consumption_receipt_sha256": "c" * 64,
        }
        transport, runtime = operator._effect_admission_transport_inputs(ordinary)
        self.assertIs(transport, ordinary)
        self.assertIsNone(runtime)

    def test_operator_generic_signed_replay_cannot_use_roundtrip_recovery(self) -> None:
        arguments = {"argv": ["true"]}
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        replay_message = "signed one-call transport request was already consumed"
        with (
            mock.patch.object(
                base,
                "_transport_signed_one_call_evidence",
                side_effect=assertion.TransportAssertionReplay(replay_message),
            ),
            mock.patch.object(
                operator, "_signed_replay_recovery_preflight", return_value=None
            ) as domain_preflight,
            mock.patch.object(roundtrip, "consume_verified") as consume_verified,
            mock.patch.object(roundtrip, "begin") as begin,
        ):
            with self.assertRaisesRegex(RuntimeError, replay_message):
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grabowski_terminal_run",
                    arguments=arguments,
                    context=_ctx({}),
                    tool=tool,
                )
        domain_preflight.assert_called_once_with(
            tool_name="grabowski_terminal_run", arguments=arguments
        )
        consume_verified.assert_not_called()
        begin.assert_not_called()

    def test_operator_publisher_replay_remains_blocked_without_preverified_roundtrip(
        self,
    ) -> None:
        arguments = {"proposal_id": "proposal-1"}
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        replay_message = "signed one-call transport request was already consumed"
        with (
            mock.patch.object(
                base,
                "_transport_signed_one_call_evidence",
                side_effect=assertion.TransportAssertionReplay(replay_message),
            ),
            mock.patch.object(
                operator,
                "_signed_replay_recovery_preflight",
                return_value={"kind": "safe-domain-preview"},
            ),
            mock.patch.object(
                base, "_transport_roundtrip_client_scope", return_value=SCOPE
            ),
            mock.patch.object(
                roundtrip,
                "consume_verified",
                side_effect=roundtrip.TransportRoundtripRequired(
                    "fresh verification required"
                ),
            ) as consume_verified,
            mock.patch.object(roundtrip, "begin") as begin,
        ):
            with self.assertRaisesRegex(RuntimeError, replay_message):
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grabowski_bureau_task_publish",
                    arguments=arguments,
                    context=_ctx({}),
                    tool=tool,
                )
        consume_verified.assert_called_once()
        begin.assert_not_called()

    def test_github_pr_view_read_only_shape_is_transport_exempt(self) -> None:
        safe_calls = [
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number,state,headRefOid",
                ]
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo=heimgewebe/metarepo",
                    "--json=number,state",
                ]
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "-R",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": 60,
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": 1,
            },
        ]
        for arguments in safe_calls:
            with self.subTest(arguments=arguments):
                self.assertTrue(
                    operator._transport_roundtrip_exempt_call(
                        "grabowski_github", arguments
                    )
                )

    def test_exact_actions_observations_do_not_enter_mutation_replay(self) -> None:
        safe = [
            {"arguments": ["run", "view", "47919917778", "--repo",
                           "heimgewebe/grabowski", "--json", "status,conclusion,jobs"]},
            {"arguments": ["run", "watch", "47919917778", "--repo",
                           "heimgewebe/grabowski", "--interval", "10", "--exit-status"],
             "timeout_seconds": 120},
            {"arguments": ["run", "watch", "47919917778",
                           "--repo=heimgewebe/grabowski", "--interval=3"]},
        ]
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with mock.patch.object(
            base, "_transport_signed_one_call_evidence",
            side_effect=AssertionError("read-only Actions observation entered mutation replay"),
        ):
            for arguments in safe:
                with self.subTest(arguments=arguments):
                    self.assertEqual(
                        "heimgewebe/grabowski",
                        operator._github_observation_transport_repository(arguments),
                    )
                    self.assertFalse(operator._deployment_admission_drain_blocking(
                        "grabowski_github", arguments, tool))
                    # Same logical read can be repeated without permanent replay
                    # state or an invented new transport intent.
                    for _ in range(2):
                        self.assertIsNone(operator._require_transport_roundtrip_for_tool(
                            tool_name="grabowski_github", arguments=arguments,
                            context=None, tool=tool))

    def test_actions_unknown_or_effect_bearing_shapes_stay_gated(self) -> None:
        prefix = ["run", "watch", "47919917778", "--repo", "heimgewebe/grabowski"]
        unsafe = [
            {"arguments": ["run", subcommand, "47919917778", "--repo", "heimgewebe/grabowski"]}
            for subcommand in ("cancel", "rerun", "delete", "download", "view", "list")
        ]
        unsafe += [
            {"arguments": prefix + extra}
            for extra in (
                ["--web"], ["--log"], ["--job", "123"], ["--interval", "0"],
                ["--interval", "61"], ["--interval", "-1"], ["--interval", "x"],
                ["--repo", "other/repo"], ["--exit-status", "--exit-status"],
                ["--json", "status"], ["--future-mutate"], ["--", "x"],
            )
        ]
        unsafe += [
            {"arguments": ["run", "watch", "47919917778"]},
            {"arguments": ["run", "watch", "https://github.com/x/y/actions/runs/1",
                           "--repo", "heimgewebe/grabowski"]},
            {"arguments": ["run", "watch", "47919917778", "--repo", "host/owner/repo"]},
            {"arguments": prefix, "timeout_seconds": 121},
            {"arguments": prefix, "timeout_seconds": True},
            {"arguments": ["run", "view", "47919917778", "--repo", "heimgewebe/grabowski",
                           "--json", "status,,jobs"]},
        ]
        for arguments in unsafe:
            with self.subTest(arguments=arguments):
                self.assertFalse(operator._transport_roundtrip_exempt_call(
                    "grabowski_github", arguments))

    def test_actions_observation_uses_existing_isolated_execution(self) -> None:
        arguments = ["run", "watch", "47919917778", "--repo", "heimgewebe/grabowski",
                     "--interval", "10", "--exit-status"]
        with (
            mock.patch.object(operator, "_require_operator_mutation") as capability,
            mock.patch.object(operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"),
            mock.patch.object(operator, "_safe_environment", return_value={
                "GH_HOST": "github.com", "GH_REPO": "evil.example/other/repo",
                "GH_FORCE_TTY": "1", "BROWSER": "evil", "HTTPS_PROXY": "evil",
            }),
            mock.patch.object(operator, "_github_pr_view_auth_token",
                              return_value="fixture-token") as token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(arguments, cwd=str(ROOT), timeout_seconds=120)
        capability.assert_called_once_with("github_cli", path=str(operator.HOME))
        token.assert_called_once_with("/usr/bin/gh", mock.ANY, "github.com")
        self.assertEqual(["/usr/bin/gh", *arguments], run.call_args.args[0])
        self.assertEqual(operator.HOME, run.call_args.kwargs["cwd"])
        environment = run.call_args.kwargs["environment"]
        self.assertEqual("fixture-token", environment["GH_TOKEN"])
        self.assertEqual("github.com", environment["GH_HOST"])
        self.assertEqual("1", environment["GH_PROMPT_DISABLED"])
        for key in ("GH_REPO", "GH_FORCE_TTY", "BROWSER", "HTTPS_PROXY"):
            self.assertNotIn(key, environment)

    def test_other_github_or_ambiguous_shapes_stay_transport_gated(self) -> None:
        unsafe_calls = [
            {"arguments": ["pr", "merge", "734"]},
            {"arguments": ["pr", "view", "734", "--repo", "heimgewebe/metarepo"]},
            {"arguments": ["pr", "view", "734", "--json", "number"]},
            {
                "arguments": [
                    "pr",
                    "view",
                    "main",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ]
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "https://github.com/heimgewebe/metarepo/pull/734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ]
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "evil.example/heimgewebe/metarepo",
                    "--json",
                    "number",
                ]
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number,,state",
                ]
            },
            {"arguments": ["pr", "view", "734", "--web"]},
            {"arguments": ["pr", "view", "734", "-w"]},
            {"arguments": ["pr", "view", "734", "--web=true"]},
            {"arguments": ["pr", "view", "734", "--comments"]},
            {"arguments": ["pr", "view", "734", "--help"]},
            {"arguments": ["pr", "view", "734", "--jq", ".number"]},
            {"arguments": ["pr", "view", "734", "--template", "{{.number}}"]},
            {"arguments": ["pr", "view", "734", "--future-mutate"]},
            {"arguments": ["pr", "view", "734", "extra-positional"]},
            {"arguments": ["issue", "view", "1"]},
            {"arguments": ["api", "repos/x/y"]},
            {"arguments": ["api", "graphql", "-f", "query=query { viewer { login } }"]},
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": 61,
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": 86_400,
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": True,
            },
            {
                "arguments": [
                    "pr",
                    "view",
                    "734",
                    "--repo",
                    "heimgewebe/metarepo",
                    "--json",
                    "number",
                ],
                "timeout_seconds": 0,
            },
        ]
        for arguments in unsafe_calls:
            with self.subTest(arguments=arguments):
                self.assertFalse(
                    operator._transport_roundtrip_exempt_call(
                        "grabowski_github", arguments
                    )
                )
        self.assertFalse(
            operator._transport_roundtrip_exempt_call(
                "grabowski_terminal_run", {"argv": ["true"]}
            )
        )

    def test_simple_terminal_sed_range_read_redirects_before_replay_state(self) -> None:
        arguments = {
            "argv": ["sed", "-n", "10,20p", "src/grabowski_operator.py"],
            "cwd": str(ROOT),
        }
        redirect = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run", arguments
        )
        self.assertEqual(
            redirect,
            {
                "schema_version": 1,
                "code": "typed_read_route_required",
                "source_tool": "grabowski_terminal_run",
                "typed_tool": "grabowski_read_text",
                "typed_arguments": {
                    "path": str(ROOT / "src/grabowski_operator.py"),
                    "start_line": 10,
                    "max_lines": 11,
                },
                "reason": "exact simple sed range read has an existing typed read surface",
                "transport_consumed": False,
                "does_not_establish": [
                    "typed read success",
                    "path authorization",
                    "permission to retry the terminal command",
                ],
            },
        )
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with mock.patch.object(
            base,
            "_transport_signed_one_call_evidence",
            side_effect=AssertionError(
                "typed read redirect must happen before signed replay state"
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "typed read route required before mutation transport"
            ):
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grabowski_terminal_run",
                    arguments=arguments,
                    context=None,
                    tool=tool,
                )

    def test_terminal_sed_read_redirect_is_exact_and_fail_closed(self) -> None:
        unsafe = [
            {"argv": ["sed", "-i", "10,20d", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "10,20w /tmp/out", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "10,20e id", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "20,10p", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "1,2001p", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "10,20p", "-i"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "10,20p", "file.txt", "extra"], "cwd": "/tmp"},
            {"argv": ["cat", "file.txt"], "cwd": "/tmp"},
            {"argv": ["sed", "-n", "1p", "file.txt"], "cwd": 123},
            {"argv": ["sed", "-n", "1p", "file.txt"], "cwd": []},
        ]
        for arguments in unsafe:
            with self.subTest(arguments=arguments):
                self.assertIsNone(
                    operator._terminal_typed_read_redirect(
                        "grabowski_terminal_run", arguments
                    )
                )

        with mock.patch.object(
            operator,
            "int",
            side_effect=ValueError("simulated integer conversion limit"),
            create=True,
        ):
            self.assertIsNone(
                operator._terminal_typed_read_redirect(
                    "grabowski_terminal_run",
                    {
                        "argv": ["sed", "-n", "999p", "file.txt"],
                        "cwd": "/tmp",
                    },
                )
            )

        single_line = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run",
            {
                "argv": ["sed", "-n", "7p", "src/grabowski_operator.py"],
                "cwd": str(ROOT),
            },
        )
        self.assertIsNotNone(single_line)
        assert single_line is not None
        self.assertEqual(single_line["typed_arguments"]["start_line"], 7)
        self.assertEqual(single_line["typed_arguments"]["max_lines"], 1)

        bin_sed = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run",
            {
                "argv": ["/bin/sed", "-n", "7p", "src/grabowski_operator.py"],
                "cwd": str(ROOT),
            },
        )
        self.assertIsNotNone(bin_sed)
        assert bin_sed is not None
        self.assertEqual(
            bin_sed["typed_arguments"]["path"],
            str(ROOT / "src/grabowski_operator.py"),
        )
        self.assertEqual(bin_sed["typed_arguments"]["start_line"], 7)
        self.assertEqual(bin_sed["typed_arguments"]["max_lines"], 1)

        literal_tilde = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run",
            {
                "argv": ["sed", "-n", "1p", "~/literal.txt"],
                "cwd": "/tmp",
            },
        )
        self.assertIsNotNone(literal_tilde)
        assert literal_tilde is not None
        self.assertEqual(
            literal_tilde["typed_arguments"]["path"],
            "/tmp/~/literal.txt",
        )

        unknown_tilde = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run",
            {
                "argv": ["sed", "-n", "1p", "~definitely-no-such-user/literal.txt"],
                "cwd": "/tmp",
            },
        )
        self.assertIsNotNone(unknown_tilde)
        assert unknown_tilde is not None
        self.assertEqual(
            unknown_tilde["typed_arguments"]["path"],
            "/tmp/~definitely-no-such-user/literal.txt",
        )

        default_cwd = operator._terminal_typed_read_redirect(
            "grabowski_terminal_run",
            {"argv": ["sed", "-n", "1p", "~/literal.txt"]},
        )
        self.assertIsNotNone(default_cwd)
        assert default_cwd is not None
        self.assertEqual(
            default_cwd["typed_arguments"]["path"],
            str(operator._resolve_cwd(None) / "~" / "literal.txt"),
        )

        with mock.patch.object(
            operator, "_resolve_cwd", return_value=operator.Path("/resolved/cwd")
        ) as resolve_cwd:
            relative_cwd = operator._terminal_typed_read_redirect(
                "grabowski_terminal_run",
                {
                    "argv": ["sed", "-n", "1p", "literal.txt"],
                    "cwd": "relative",
                },
            )
        self.assertIsNotNone(relative_cwd)
        assert relative_cwd is not None
        self.assertEqual(
            relative_cwd["typed_arguments"]["path"],
            "/resolved/cwd/literal.txt",
        )
        resolve_cwd.assert_called_once_with("relative")

        absolute_path = str(ROOT / "src/grabowski_operator.py")
        with mock.patch.object(
            operator,
            "_resolve_cwd",
            side_effect=AssertionError("absolute paths must not resolve cwd"),
        ) as resolve_cwd:
            absolute_cwd_ignored = operator._terminal_typed_read_redirect(
                "grabowski_terminal_run",
                {
                    "argv": ["sed", "-n", "1p", absolute_path],
                    "cwd": "/definitely/missing/cwd",
                },
            )
        self.assertIsNotNone(absolute_cwd_ignored)
        assert absolute_cwd_ignored is not None
        self.assertEqual(
            absolute_cwd_ignored["typed_arguments"]["path"],
            absolute_path,
        )
        resolve_cwd.assert_not_called()

    def test_typed_read_can_repeat_without_signed_replay_state(self) -> None:
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=True))
        arguments = {"path": "/tmp/example.txt", "start_line": 1, "max_lines": 5}
        with mock.patch.object(
            base,
            "_transport_signed_one_call_evidence",
            side_effect=AssertionError(
                "explicit typed reads must not consume signed replay state"
            ),
        ):
            for _ in range(2):
                self.assertIsNone(
                    operator._require_transport_roundtrip_for_tool(
                        tool_name="grabowski_read_text",
                        arguments=arguments,
                        context=None,
                        tool=tool,
                    )
                )

    def test_server_verified_git_status_can_repeat_without_signed_replay_state(self) -> None:
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        arguments = {
            "repo": "/tmp/repo",
            "arguments": [
                "status",
                "--short",
                "--branch",
                "--untracked-files=normal",
            ],
            "timeout_seconds": 60,
            "branch_attempt": None,
        }
        with mock.patch.object(
            base,
            "_transport_signed_one_call_evidence",
            side_effect=AssertionError(
                "server-verified git status must not consume signed replay state"
            ),
        ):
            for _ in range(2):
                self.assertIsNone(
                    operator._require_transport_roundtrip_for_tool(
                        tool_name="grabowski_git",
                        arguments=arguments,
                        context=None,
                        tool=tool,
                    )
                )

    def test_captain_preflight_exact_read_only_shape_is_transport_exempt(self) -> None:
        arguments = {
            "name": "captain-preflight",
            "profile": "captain",
            "parameters": {"actions": []},
            "allow_mutation": False,
        }
        self.assertTrue(
            operator._transport_roundtrip_exempt_call("grip_run", arguments)
        )
        without_explicit_default = dict(arguments)
        without_explicit_default.pop("allow_mutation")
        self.assertTrue(
            operator._transport_roundtrip_exempt_call(
                "grip_run", without_explicit_default
            )
        )

        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with mock.patch.object(
            base,
            "_transport_signed_one_call_evidence",
            side_effect=AssertionError(
                "read-only Captain preflight must not consume signed replay state"
            ),
        ):
            self.assertIsNone(
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grip_run",
                    arguments=arguments,
                    context=None,
                    tool=tool,
                )
            )
            self.assertIsNone(
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grip_run",
                    arguments=arguments,
                    context=None,
                    tool=tool,
                )
            )

    def test_captain_preflight_transport_exemption_fails_closed_on_shape_or_spec_drift(
        self,
    ) -> None:
        base_arguments = {
            "name": "captain-preflight",
            "profile": "captain",
            "parameters": {"actions": []},
            "allow_mutation": False,
        }
        unsafe = [
            {**base_arguments, "profile": "operator"},
            {**base_arguments, "allow_mutation": True},
            {**base_arguments, "name": "captain-run"},
            {
                "name": "repo-orient",
                "profile": "operator",
                "parameters": {"repo": "/tmp/repo"},
                "allow_mutation": False,
            },
            {
                "name": "captain-preflight",
                "parameters": {"actions": []},
                "allow_mutation": False,
            },
        ]
        for arguments in unsafe:
            with self.subTest(arguments=arguments):
                self.assertFalse(
                    operator._transport_roundtrip_exempt_call(
                        "grip_run", arguments
                    )
                )

        spec = operator.grabowski_grips.GRIP_SPECS["captain-preflight"]
        drifts = [
            SimpleNamespace(
                effect=operator.grabowski_grips.MUTATING,
                runner=spec.runner,
                uses_github=spec.uses_github,
            ),
            SimpleNamespace(
                effect=spec.effect,
                runner="captain_run",
                uses_github=spec.uses_github,
            ),
            SimpleNamespace(
                effect=spec.effect,
                runner=spec.runner,
                uses_github=True,
            ),
        ]
        for drift in drifts:
            with (
                self.subTest(drift=drift),
                mock.patch.dict(
                    operator.grabowski_grips.GRIP_SPECS,
                    {"captain-preflight": drift},
                ),
            ):
                self.assertFalse(
                    operator._transport_roundtrip_exempt_call(
                        "grip_run", base_arguments
                    )
                )

    def test_trusted_github_cli_pin_rejects_unsafe_metadata(self) -> None:
        trusted_file = SimpleNamespace(
            st_mode=operator.stat.S_IFREG | 0o755, st_uid=0
        )
        trusted_dir = SimpleNamespace(
            st_mode=operator.stat.S_IFDIR | 0o755, st_uid=0
        )

        def lstat_for(path: object) -> object:
            value = Path(path)
            if value == operator.TRUSTED_GITHUB_CLI_PATH:
                return trusted_file
            if value in {
                operator.TRUSTED_GITHUB_CLI_PATH.parent,
                operator.TRUSTED_GITHUB_CLI_PATH.parent.parent,
            }:
                return trusted_dir
            raise AssertionError(f"unexpected lstat path: {value}")

        with mock.patch.object(operator.os, "lstat", side_effect=lstat_for):
            self.assertEqual(operator._trusted_github_cli_path(), "/usr/bin/gh")

        unsafe_cases = [
            SimpleNamespace(st_mode=operator.stat.S_IFREG | 0o755, st_uid=1000),
            SimpleNamespace(st_mode=operator.stat.S_IFREG | 0o775, st_uid=0),
            SimpleNamespace(st_mode=operator.stat.S_IFLNK | 0o777, st_uid=0),
        ]
        for unsafe_file in unsafe_cases:
            with self.subTest(mode=unsafe_file.st_mode, uid=unsafe_file.st_uid):
                def unsafe_lstat(path: object) -> object:
                    value = Path(path)
                    if value == operator.TRUSTED_GITHUB_CLI_PATH:
                        return unsafe_file
                    return trusted_dir

                with mock.patch.object(operator.os, "lstat", side_effect=unsafe_lstat):
                    with self.assertRaises(RuntimeError):
                        operator._trusted_github_cli_path()

    def test_github_wrapper_ignores_path_shim_and_user_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            shim = Path(directory) / "gh"
            shim.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            shim.chmod(0o755)
            hostile_environment = {
                "PATH": directory,
                "HOME": directory,
                "XDG_CONFIG_HOME": str(Path(directory) / "xdg"),
                "GH_CONFIG_DIR": str(Path(directory) / "gh-config"),
                "GH_FORCE_TTY": "1",
                "GH_PAGER": str(Path(directory) / "evil-gh-pager"),
                "PAGER": str(Path(directory) / "evil-pager"),
                "GIT_PAGER": str(Path(directory) / "evil-git-pager"),
                "LD_PRELOAD": str(Path(directory) / "evil.so"),
                "BROWSER": str(Path(directory) / "evil-browser"),
                "EDITOR": str(Path(directory) / "evil-editor"),
                "VISUAL": str(Path(directory) / "evil-visual"),
                "HTTPS_PROXY": "http://evil.example:8080",
            }
            with (
                mock.patch.dict(operator.os.environ, hostile_environment, clear=False),
                mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
                mock.patch.object(operator, "_require_operator_mutation"),
                mock.patch.object(
                    operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
                ) as trusted,
                mock.patch.object(
                    operator,
                    "_github_pr_view_auth_token",
                    return_value="fixture-token",
                ) as auth_token,
                mock.patch.object(
                    operator, "_run", return_value={"returncode": 0}
                ) as run,
            ):
                operator.grabowski_github(
                    [
                        "pr",
                        "view",
                        "1031",
                        "--repo",
                        "heimgewebe/grabowski",
                        "--json",
                        "number,state",
                    ],
                    cwd=str(ROOT),
                )
        trusted.assert_called_once_with()
        auth_token.assert_called_once()
        command = run.call_args.args[0]
        environment = run.call_args.kwargs["environment"]
        isolated = str(operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH)
        self.assertEqual(command[0], "/usr/bin/gh")
        self.assertNotEqual(command[0], str(shim))
        self.assertEqual(environment["PATH"], "/usr/bin")
        self.assertEqual(environment["GH_HOST"], "github.com")
        self.assertEqual(run.call_args.kwargs["cwd"], operator.HOME)
        self.assertEqual(environment["HOME"], isolated)
        self.assertEqual(environment["XDG_CONFIG_HOME"], isolated)
        self.assertEqual(environment["GH_CONFIG_DIR"], isolated)
        self.assertEqual(environment["GH_TOKEN"], "fixture-token")
        self.assertNotIn("GH_ENTERPRISE_TOKEN", environment)
        for unsafe_key in (
            "GH_FORCE_TTY",
            "LD_PRELOAD",
            "BROWSER",
            "EDITOR",
            "VISUAL",
            "HTTPS_PROXY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ):
            self.assertNotIn(unsafe_key, environment)

    def test_exempt_github_environment_isolates_config_and_binds_github_token(self) -> None:
        environment = operator._github_pr_view_environment(
            host="github.com", token="fixture-token"
        )
        isolated = str(operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH)
        self.assertEqual(environment["HOME"], isolated)
        self.assertEqual(environment["XDG_CONFIG_HOME"], isolated)
        self.assertEqual(environment["GH_CONFIG_DIR"], isolated)
        self.assertEqual(environment["GH_HOST"], "github.com")
        self.assertEqual(environment["GH_TOKEN"], "fixture-token")
        self.assertNotIn("GH_ENTERPRISE_TOKEN", environment)
        self.assertEqual(environment["PATH"], str(Path(operator._trusted_github_cli_path()).parent))
        self.assertEqual(environment["GH_PAGER"], "cat")
        self.assertEqual(environment["GH_PROMPT_DISABLED"], "1")
        for key in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ):
            self.assertNotIn(key, environment)

    def test_exempt_github_environment_binds_enterprise_token_to_server_host(self) -> None:
        environment = operator._github_pr_view_environment(
            host="ghe.example.internal", token="fixture-enterprise-token"
        )
        self.assertEqual(environment["GH_HOST"], "ghe.example.internal")
        self.assertEqual(
            environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token"
        )
        self.assertNotIn("GH_TOKEN", environment)
        self.assertFalse(
            operator._github_observation_transport_repository(
                {
                    "arguments": [
                        "pr",
                        "view",
                        "1031",
                        "--repo",
                        "evil.example/heimgewebe/grabowski",
                        "--json",
                        "number",
                    ]
                }
            )
        )

    def test_isolated_github_repo_selects_explicit_enterprise_host(self) -> None:
        source = {"GH_HOST": "github.com"}
        for arguments in (
            ["pr", "list", "--repo", "ghe.example.internal/owner/repo"],
            ["pr", "list", "--repo=ghe.example.internal/owner/repo"],
            ["pr", "list", "-Rghe.example.internal/owner/repo"],
            ["pr", "list", "-R=ghe.example.internal/owner/repo"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    operator._github_pr_target_host(arguments, source),
                    "ghe.example.internal",
                )
        self.assertEqual(
            operator._github_pr_target_host(
                ["pr", "list", "--repo", "heimgewebe/grabowski"], source
            ),
            "github.com",
        )

    def test_isolated_github_aliases_use_canonical_auth_policy(self) -> None:
        source = {"GH_HOST": "github.com"}
        for alias, canonical in (("ls", "list"), ("new", "create")):
            with self.subTest(alias=alias):
                alias_arguments = [
                    "pr",
                    alias,
                    "--repo",
                    "ghe.example.internal/owner/repo",
                ]
                canonical_arguments = [
                    "pr",
                    canonical,
                    "--repo",
                    "ghe.example.internal/owner/repo",
                ]
                self.assertTrue(operator._github_pr_uses_isolated_auth(alias_arguments))
                self.assertEqual(
                    operator._github_pr_repository_selector(alias_arguments),
                    operator._github_pr_repository_selector(canonical_arguments),
                )
                self.assertEqual(
                    operator._github_pr_target_host(alias_arguments, source),
                    "ghe.example.internal",
                )

    def test_isolated_github_inherited_repo_positions_use_canonical_auth_policy(self) -> None:
        source = {"GH_HOST": "github.com"}
        repository = "ghe.example.internal/owner/repo"
        for arguments in (
            ["-R", repository, "pr", "list"],
            ["--repo=" + repository, "pr", "list"],
            ["pr", "-R", repository, "list"],
            ["pr", "--repo=" + repository, "list"],
        ):
            with self.subTest(arguments=arguments):
                self.assertTrue(operator._github_pr_uses_isolated_auth(arguments))
                self.assertEqual(
                    operator._github_pr_repository_selector(arguments), repository
                )
                self.assertEqual(
                    operator._github_pr_target_host(arguments, source),
                    "ghe.example.internal",
                )
        self.assertEqual(
            operator._github_pr_repository_selector(
                [
                    "-R",
                    "first.example/owner/repo",
                    "pr",
                    "--repo",
                    "second.example/owner/repo",
                    "list",
                    "-R",
                    repository,
                ]
            ),
            repository,
        )

    def test_isolated_github_positional_pr_url_selects_url_host_first(self) -> None:
        source = {"GH_HOST": "github.com"}
        url = "https://ghe.example.internal/owner/repo/pull/1031"
        for subcommand in ("view", "edit", "ready"):
            with self.subTest(subcommand=subcommand):
                with mock.patch.object(operator, "_github_pr_checkout_host") as checkout_host:
                    host = operator._github_pr_target_host(
                        ["pr", subcommand, url], source, working_directory=ROOT
                    )
                self.assertEqual(host, "ghe.example.internal")
                checkout_host.assert_not_called()

        self.assertEqual(
            operator._github_pr_target_host(
                [
                    "pr",
                    "view",
                    url,
                    "--repo",
                    "github.com/other/repo",
                ],
                source,
            ),
            "ghe.example.internal",
        )

    def test_isolated_github_positional_pr_url_accepts_gh_ui_suffixes(self) -> None:
        source = {"GH_HOST": "github.com"}
        for url in (
            "https://github.com/heimgewebe/grabowski/pull/1177/files",
            "https://github.com/heimgewebe/grabowski/pull/1177/nonsense/deeper",
            "https://github.com/heimgewebe/grabowski/pull/1177/files?diff=split",
            "https://github.com/heimgewebe/grabowski/pull/1177/files#discussion_r3997406598",
            "https://github.com/heimgewebe/grabowski/pull/1177.diff",
            "https://github.com/heimgewebe/grabowski/pull/1177.patch",
        ):
            with self.subTest(url=url):
                self.assertEqual(
                    operator._github_pr_target_host(["pr", "view", url], source),
                    "github.com",
                )

    def test_isolated_github_normalizes_www_github_com_alias(self) -> None:
        source = {"GH_HOST": "ghe.example.internal"}
        for host in ("www.github.com", "WWW.GITHUB.COM", "www.github.com:443"):
            with self.subTest(host=host):
                expected = "github.com:443" if host.endswith(":443") else "github.com"
                self.assertEqual(operator._github_pr_view_host({"GH_HOST": host}), expected)
        self.assertEqual(
            operator._github_pr_target_host(
                ["pr", "view", "https://www.github.com/owner/repo/pull/1/files"], source
            ),
            "github.com",
        )

    def test_github_wrapper_www_github_com_url_uses_standard_token_family(self) -> None:
        source_environment = {"GH_HOST": "ghe.example.internal"}
        url = "https://www.github.com/owner/repo/pull/1/files"
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator, "_safe_environment", return_value=source_environment
            ),
            mock.patch.object(
                operator, "_github_pr_view_auth_token", return_value="fixture-token"
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(["pr", "view", url], cwd=str(ROOT))
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source_environment, "github.com"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_HOST"], "github.com")
        self.assertEqual(environment["GH_TOKEN"], "fixture-token")
        self.assertNotIn("GH_ENTERPRISE_TOKEN", environment)

    def test_github_wrapper_inherited_repo_positions_use_isolated_environment(self) -> None:
        repository = "ghe.example.internal/owner/repo"
        source_environment = {
            "GH_HOST": "github.com",
            "HTTPS_PROXY": "http://ambient.invalid",
        }
        for arguments in (
            ["-R", repository, "pr", "list"],
            ["pr", "-R", repository, "list"],
        ):
            with self.subTest(arguments=arguments):
                with (
                    mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
                    mock.patch.object(operator, "_safe_environment", return_value=source_environment),
                    mock.patch.object(operator, "_require_operator_mutation"),
                    mock.patch.object(
                        operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
                    ),
                    mock.patch.object(
                        operator,
                        "_github_pr_view_auth_token",
                        return_value="fixture-enterprise-token",
                    ) as auth_token,
                    mock.patch.object(
                        operator, "_run", return_value={"returncode": 0}
                    ) as run,
                ):
                    operator.grabowski_github(arguments, cwd=str(ROOT))
                auth_token.assert_called_once_with(
                    "/usr/bin/gh", source_environment, "ghe.example.internal"
                )
                environment = run.call_args.kwargs["environment"]
                self.assertEqual(
                    environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token"
                )
                self.assertNotIn("GH_TOKEN", environment)
                self.assertNotIn("GH_REPO", environment)
                self.assertNotIn("HTTPS_PROXY", environment)
                self.assertEqual(run.call_args.args[0][1:], arguments)

    def test_isolated_github_positional_pr_url_rejects_unsafe_shapes(self) -> None:
        unsafe_urls = (
            "http://ghe.example.internal/owner/repo/pull/1031",
            "https://user@ghe.example.internal/owner/repo/pull/1031",
            "https://ghe.example.internal/owner/repo/issues/1031",
        )
        for url in unsafe_urls:
            with self.subTest(url=url):
                with self.assertRaisesRegex(RuntimeError, "PR URL is invalid"):
                    operator._github_pr_target_host(
                        ["pr", "view", url], {"GH_HOST": "github.com"}
                    )

    def test_github_wrapper_alias_uses_isolated_environment(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator, "_github_pr_view_auth_token", return_value="fixture-token"
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                ["pr", "ls", "--repo", "heimgewebe/grabowski"], cwd=str(ROOT)
            )
            operator.grabowski_github(
                ["pr", "new", "--repo", "heimgewebe/grabowski", "--title", "x"],
                cwd=str(ROOT),
            )
        self.assertEqual(auth_token.call_count, 2)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            environment = call.kwargs["environment"]
            self.assertEqual(environment["GH_HOST"], "github.com")
            self.assertEqual(environment["GH_TOKEN"], "fixture-token")
            self.assertEqual(environment["HOME"], str(operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH))

    def test_isolated_github_boolean_switch_assignments_are_supported(self) -> None:
        source = {"GH_HOST": "github.com"}
        for arguments in (
            ["pr", "list", "--web=false"],
            ["pr", "create", "--draft=false"],
            ["pr", "view", "--web=true"],
            ["pr", "list", "-w=false"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(operator._github_pr_target_host(arguments, source), "github.com")
        with self.assertRaisesRegex(RuntimeError, "boolean option value is invalid"):
            operator._github_pr_target_host(
                ["pr", "list", "--web=maybe"], source
            )

    def test_isolated_github_mixed_short_flag_clusters_are_supported(self) -> None:
        source = {"GH_HOST": "github.com"}
        for arguments in (
            ["pr", "create", "-dt", "Title"],
            ["pr", "create", "-dtTitle"],
            ["pr", "list", "-dw=false"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    operator._github_pr_target_host(arguments, source), "github.com"
                )
        repository = "ghe.example.internal/owner/repo"
        for arguments in (
            ["pr", "list", "-dR" + repository],
            ["pr", "list", "-dR", repository],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    operator._github_pr_repository_selector(arguments), repository
                )
                self.assertEqual(
                    operator._github_pr_target_host(arguments, source),
                    "ghe.example.internal",
                )
        with self.assertRaisesRegex(RuntimeError, "boolean option value is invalid"):
            operator._github_pr_target_host(["pr", "list", "-dw=maybe"], source)
        with self.assertRaisesRegex(RuntimeError, "option value is missing"):
            operator._github_pr_target_host(["pr", "create", "-dt"], source)
        with self.assertRaisesRegex(RuntimeError, "repository selector is invalid"):
            operator._github_pr_target_host(["pr", "list", "-dR"], source)

    def test_github_wrapper_help_bypasses_credential_lookup(self) -> None:
        for help_flag in ("--help", "-h", "--help=true"):
            with (
                self.subTest(help_flag=help_flag),
                mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
                mock.patch.object(operator, "_require_operator_mutation"),
                mock.patch.object(
                    operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
                ),
                mock.patch.object(operator, "_safe_environment") as safe_environment,
                mock.patch.object(operator, "_github_pr_view_auth_token") as auth_token,
                mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
            ):
                operator.grabowski_github(
                    ["pr", "create", help_flag], cwd=str(ROOT)
                )
            safe_environment.assert_not_called()
            auth_token.assert_not_called()
            environment = run.call_args.kwargs["environment"]
            self.assertEqual(
                environment["HOME"], str(operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH)
            )
            self.assertNotIn("GH_HOST", environment)
            self.assertNotIn("GH_REPO", environment)
            self.assertNotIn("GH_TOKEN", environment)
            self.assertNotIn("GH_ENTERPRISE_TOKEN", environment)

    def test_github_wrapper_false_help_assignment_still_requires_auth(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator, "_github_pr_view_auth_token", return_value="fixture-token"
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                ["pr", "create", "--help=false"], cwd=str(ROOT)
            )
        auth_token.assert_called_once()
        self.assertEqual(run.call_args.kwargs["environment"]["GH_TOKEN"], "fixture-token")

    def test_github_wrapper_help_like_option_value_does_not_bypass_auth(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator, "_github_pr_view_auth_token", return_value="fixture-token"
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                ["pr", "create", "--body", "--help"], cwd=str(ROOT)
            )
        auth_token.assert_called_once()
        self.assertEqual(run.call_args.kwargs["environment"]["GH_TOKEN"], "fixture-token")

    def test_github_wrapper_positional_pr_url_drops_ambient_repo(self) -> None:
        url = "https://ghe.example.internal/owner/repo/pull/1031"
        source_environment = {
            "GH_HOST": "github.com",
            "GH_REPO": "github.com/ambient/repo",
        }
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator, "_safe_environment", return_value=source_environment
            ),
            mock.patch.object(
                operator, "_github_pr_view_auth_token", return_value="fixture-token"
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(["pr", "view", url], cwd=str(ROOT))
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source_environment, "ghe.example.internal"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_HOST"], "ghe.example.internal")
        self.assertEqual(environment["GH_ENTERPRISE_TOKEN"], "fixture-token")
        self.assertNotIn("GH_TOKEN", environment)
        self.assertNotIn("GH_REPO", environment)

    def test_isolated_github_positional_pr_url_in_option_value_is_not_target(self) -> None:
        source = {"GH_HOST": "github.com"}
        self.assertEqual(
            operator._github_pr_target_host(
                ["pr", "edit", "1031", "--body", "https://ghe.example.internal/owner/repo/pull/2"],
                source,
            ),
            "github.com",
        )

    def test_isolated_github_repo_uses_last_repeated_selector(self) -> None:
        source = {"GH_HOST": "github.com"}
        self.assertEqual(
            operator._github_pr_target_host(
                [
                    "pr",
                    "list",
                    "-R",
                    "github.com/owner/first",
                    "--repo=ghe.example.internal/owner/final",
                ],
                source,
            ),
            "ghe.example.internal",
        )
    def test_isolated_github_repo_like_option_value_is_not_a_selector(self) -> None:
        source = {"GH_HOST": "github.com"}
        self.assertEqual(
            operator._github_pr_target_host(
                ["pr", "create", "--body", "--repo=ghe.example.internal/owner/repo"],
                source,
            ),
            "github.com",
        )
        self.assertEqual(
            operator._github_pr_target_host(
                ["pr", "create", "--body=--repo=ghe.example.internal/owner/repo"],
                source,
            ),
            "github.com",
        )

    def test_isolated_github_env_repo_selects_and_preserves_enterprise_target(self) -> None:
        source = {"GH_REPO": "ghe.example.internal/owner/repo"}
        with mock.patch.object(operator, "_github_pr_checkout_host") as checkout_host:
            host = operator._github_pr_target_host(
                ["pr", "list"], source, working_directory=ROOT
            )
        self.assertEqual(host, "ghe.example.internal")
        checkout_host.assert_not_called()
        environment = operator._github_pr_view_environment(
            host=host, token="fixture-enterprise-token", repository=source["GH_REPO"]
        )
        self.assertEqual(environment["GH_REPO"], source["GH_REPO"])
        self.assertEqual(environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token")
        self.assertNotIn("GH_TOKEN", environment)

    def test_isolated_github_enterprise_cloud_host_uses_standard_token_family(self) -> None:
        source = {"GH_TOKEN": "fixture-cloud-token"}
        self.assertEqual(
            operator._github_pr_view_direct_token(source, "acme.ghe.com"),
            "fixture-cloud-token",
        )
        environment = operator._github_pr_view_environment(
            host="acme.ghe.com", token="fixture-cloud-token"
        )
        self.assertEqual(environment["GH_TOKEN"], "fixture-cloud-token")
        self.assertNotIn("GH_ENTERPRISE_TOKEN", environment)

    def test_isolated_github_checkout_selects_enterprise_remote_host(self) -> None:
        completed = SimpleNamespace(
            returncode=0,
            stdout="git@ghe.example.internal:owner/repo.git\n",
            stderr="",
        )
        default_probe = SimpleNamespace(returncode=1, stdout="", stderr="")
        names_probe = SimpleNamespace(returncode=0, stdout="origin\n", stderr="")
        source = {"GH_HOST": "ghe.example.internal"}
        with mock.patch.object(
            operator.subprocess, "run", side_effect=[default_probe, names_probe, completed]
        ) as run:
            host = operator._github_pr_target_host(
                ["pr", "list"], source, working_directory=ROOT
            )
        self.assertEqual(host, "ghe.example.internal")
        self.assertEqual(
            run.call_args_list[2].args[0],
            [
                operator._trusted_git_cli_path(),
                "-C",
                str(ROOT),
                "remote",
                "get-url",
                "--all",
                "origin",
            ],
        )

    def test_isolated_github_checkout_uses_gh_default_remote(self) -> None:
        default_probe = SimpleNamespace(
            returncode=0, stdout="remote.upstream.gh-resolved base\n", stderr=""
        )
        names_probe = SimpleNamespace(returncode=0, stdout="upstream\n", stderr="")
        remote_probe = SimpleNamespace(
            returncode=0,
            stdout="git@ghe.example.internal:owner/repo.git\n",
            stderr="",
        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / "hosts.yml").write_text(
                "ghe.example.internal:\n  user: fixture\n", encoding="utf-8"
            )
            with mock.patch.object(
                operator.subprocess,
                "run",
                side_effect=[default_probe, names_probe, remote_probe],
            ) as run:
                host = operator._github_pr_checkout_host(
                    ROOT, {"GH_CONFIG_DIR": str(config)}
                )
        self.assertEqual(host, "ghe.example.internal")
        self.assertEqual(
            run.call_args_list[2].args[0],
            [
                operator._trusted_git_cli_path(),
                "-C",
                str(ROOT),
                "remote",
                "get-url",
                "--all",
                "upstream",
            ],
        )

    def test_isolated_github_default_remote_rejects_unknown_non_github_host(self) -> None:
        default_probe = SimpleNamespace(
            returncode=0, stdout="remote.origin.gh-resolved base\n", stderr=""
        )
        names_probe = SimpleNamespace(returncode=0, stdout="origin\n", stderr="")
        remote_probe = SimpleNamespace(
            returncode=0, stdout="git@gitlab.example:owner/repo.git\n", stderr=""
        )
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                operator.subprocess,
                "run",
                side_effect=[default_probe, names_probe, remote_probe],
            ):
                with self.assertRaisesRegex(RuntimeError, "default remote host is unknown"):
                    operator._github_pr_checkout_host(
                        ROOT, {"GH_CONFIG_DIR": directory}
                    )

    def test_isolated_github_checkout_uses_known_sole_non_origin_remote(self) -> None:
        default_probe = SimpleNamespace(returncode=1, stdout="", stderr="")
        names_probe = SimpleNamespace(returncode=0, stdout="upstream\n", stderr="")
        remote_probe = SimpleNamespace(
            returncode=0, stdout="git@ghe.example.internal:owner/repo.git\n", stderr=""
        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)
            (config / "hosts.yml").write_text(
                "ghe.example.internal:\n  user: fixture\n", encoding="utf-8"
            )
            with mock.patch.object(
                operator.subprocess,
                "run",
                side_effect=[default_probe, names_probe, remote_probe],
            ):
                host = operator._github_pr_checkout_host(
                    ROOT, {"GH_CONFIG_DIR": str(config)}
                )
        self.assertEqual(host, "ghe.example.internal")

    def test_isolated_github_checkout_ignores_sole_non_github_remote(self) -> None:
        default_probe = SimpleNamespace(returncode=1, stdout="", stderr="")
        names_probe = SimpleNamespace(returncode=0, stdout="origin\n", stderr="")
        remote_probe = SimpleNamespace(
            returncode=0, stdout="git@gitlab.example:owner/repo.git\n", stderr=""
        )
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                operator.subprocess,
                "run",
                side_effect=[default_probe, names_probe, remote_probe],
            ):
                host = operator._github_pr_checkout_host(
                    ROOT, {"GH_CONFIG_DIR": directory}
                )
        self.assertIsNone(host)

    def test_isolated_github_checkout_skips_non_github_origin_for_unique_github_remote(self) -> None:
        default_probe = SimpleNamespace(returncode=1, stdout="", stderr="")
        names_probe = SimpleNamespace(returncode=0, stdout="origin\nupstream\n", stderr="")
        origin_probe = SimpleNamespace(
            returncode=0, stdout="git@gitlab.example:owner/repo.git\n", stderr=""
        )
        upstream_probe = SimpleNamespace(
            returncode=0, stdout="git@github.com:heimgewebe/grabowski.git\n", stderr=""
        )
        with mock.patch.object(
            operator.subprocess,
            "run",
            side_effect=[default_probe, names_probe, origin_probe, upstream_probe],
        ):
            host = operator._github_pr_checkout_host(ROOT)
        self.assertEqual(host, "github.com")

    def test_isolated_github_checkout_collapses_same_host_remotes(self) -> None:
        default_probe = SimpleNamespace(returncode=1, stdout="", stderr="")
        names_probe = SimpleNamespace(returncode=0, stdout="origin\nupstream\n", stderr="")
        origin_probe = SimpleNamespace(
            returncode=0, stdout="git@github.com:owner/fork.git\n", stderr=""
        )
        upstream_probe = SimpleNamespace(
            returncode=0, stdout="git@github.com:owner/repo.git\n", stderr=""
        )
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                operator.subprocess,
                "run",
                side_effect=[default_probe, names_probe, origin_probe, upstream_probe],
            ):
                host = operator._github_pr_checkout_host(
                    ROOT, {"GH_CONFIG_DIR": directory}
                )
        self.assertEqual(host, "github.com")

    def test_exempt_github_default_keyring_probe_reports_locked(self) -> None:
        probe = SimpleNamespace(returncode=0, stdout=b"b true\n")
        source = {
            "HOME": "/home/alex",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        }
        with mock.patch.object(
            operator.subprocess, "run", return_value=probe
        ) as run:
            locked = operator._github_pr_view_default_keyring_locked(
                source, "github.com"
            )
        self.assertIs(locked, True)
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/busctl")
        self.assertEqual(argv[-1], "Locked")
        environment = run.call_args.kwargs["env"]
        self.assertEqual(
            environment["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/1000/bus",
        )

    def test_exempt_github_auth_fails_fast_when_default_keyring_is_locked(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(
                operator, "_github_pr_view_plaintext_auth_token", return_value=None
            ) as plaintext_probe,
            mock.patch.object(
                operator, "_github_pr_view_default_keyring_locked", return_value=True
            ) as keyring_probe,
            mock.patch.object(operator.subprocess, "Popen") as popen,
        ):
            with self.assertRaisesRegex(RuntimeError, "keyring is locked"):
                operator._github_pr_view_auth_token(
                    "/usr/bin/gh",
                    {"XDG_RUNTIME_DIR": "/run/user/1000"},
                    "github.com",
                )
        plaintext_probe.assert_called_once()
        keyring_probe.assert_called_once()
        popen.assert_not_called()

    def test_exempt_github_auth_uses_plaintext_storage_before_locked_keyring(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(
                operator,
                "_github_pr_view_plaintext_auth_token",
                return_value="fixture-plaintext-token",
            ) as plaintext_probe,
            mock.patch.object(
                operator, "_github_pr_view_default_keyring_locked"
            ) as keyring_probe,
            mock.patch.object(operator.subprocess, "Popen") as popen,
        ):
            token = operator._github_pr_view_auth_token(
                "/usr/bin/gh",
                {"XDG_RUNTIME_DIR": "/run/user/1000"},
                "github.com",
            )
        self.assertEqual(token, "fixture-plaintext-token")
        plaintext_probe.assert_called_once()
        keyring_probe.assert_not_called()
        popen.assert_not_called()

    def test_exempt_github_plaintext_probe_disables_keyring_environment(self) -> None:
        probe = SimpleNamespace(returncode=0, stdout=b"fixture-plaintext-token\n")
        source = {
            "HOME": "/home/alex",
            "XDG_CONFIG_HOME": "/home/alex/.config",
            "GH_CONFIG_DIR": "/home/alex/.config/gh",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "GNOME_KEYRING_CONTROL": "/run/user/1000/keyring",
        }
        with mock.patch.object(
            operator.subprocess, "run", return_value=probe
        ) as run:
            token = operator._github_pr_view_plaintext_auth_token(
                "/usr/bin/gh", source, "github.com"
            )
        self.assertEqual(token, "fixture-plaintext-token")
        environment = run.call_args.kwargs["env"]
        for key in (
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "GNOME_KEYRING_CONTROL",
        ):
            self.assertNotIn(key, environment)
        self.assertEqual(environment["HOME"], "/home/alex")
        self.assertEqual(environment["GH_CONFIG_DIR"], "/home/alex/.config/gh")
        self.assertEqual(
            run.call_args.args[0],
            ["/usr/bin/gh", "auth", "token", "--hostname", "github.com"],
        )

    def test_exempt_github_auth_lookup_uses_local_keyring_without_network_env(self) -> None:
        process = mock.Mock()
        process.returncode = 0
        process.communicate.return_value = (b"fixture-keyring-token\n", b"")
        source = {
            "HOME": "/home/alex",
            "XDG_CONFIG_HOME": "/home/alex/.config",
            "GH_CONFIG_DIR": "/home/alex/.config/gh",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "GH_FORCE_TTY": "1",
            "HTTPS_PROXY": "http://evil.example:8080",
            "LD_PRELOAD": "/tmp/evil.so",
        }
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(
                operator, "_github_pr_view_default_keyring_locked", return_value=False
            ),
            mock.patch.object(
                operator, "_github_pr_view_plaintext_auth_token", return_value=None
            ),
            mock.patch.object(operator.subprocess, "Popen", return_value=process) as popen,
        ):
            token = operator._github_pr_view_auth_token(
                "/usr/bin/gh", source, "github.com"
            )
        self.assertEqual(token, "fixture-keyring-token")
        argv = popen.call_args.args[0]
        environment = popen.call_args.kwargs["env"]
        self.assertEqual(argv, ["/usr/bin/gh", "auth", "token", "--hostname", "github.com"])
        self.assertEqual(environment["HOME"], "/home/alex")
        self.assertEqual(environment["XDG_RUNTIME_DIR"], "/run/user/1000")
        self.assertEqual(
            environment["DBUS_SESSION_BUS_ADDRESS"],
            "unix:path=/run/user/1000/bus",
        )
        for key in (
            "GH_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GH_FORCE_TTY",
            "HTTPS_PROXY",
            "LD_PRELOAD",
        ):
            self.assertNotIn(key, environment)

    def test_exempt_github_auth_lookup_timeout_terminates_child_without_token_leak(self) -> None:
        process = mock.Mock()
        process.communicate.side_effect = operator.subprocess.TimeoutExpired(
            cmd=["/usr/bin/gh", "auth", "token"],
            timeout=operator._GITHUB_PR_VIEW_AUTH_TIMEOUT_SECONDS,
        )
        source = {
            "HOME": "/home/alex",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        }
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(
                operator, "_github_pr_view_default_keyring_locked", return_value=False
            ),
            mock.patch.object(
                operator, "_github_pr_view_plaintext_auth_token", return_value=None
            ),
            mock.patch.object(operator.subprocess, "Popen", return_value=process) as popen,
            mock.patch.object(operator, "_terminate_process_group") as terminate,
        ):
            with self.assertRaisesRegex(RuntimeError, "credential lookup timed out"):
                operator._github_pr_view_auth_token(
                    "/usr/bin/gh", source, "github.com"
                )
        terminate.assert_called_once_with(process)
        self.assertNotIn("GH_TOKEN", popen.call_args.kwargs["env"])
        self.assertNotIn("GH_ENTERPRISE_TOKEN", popen.call_args.kwargs["env"])

    def test_exempt_github_auth_prefers_server_token_without_keyring_lookup(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(
                operator, "_github_pr_view_default_keyring_locked"
            ) as keyring_probe,
            mock.patch.object(operator.subprocess, "Popen") as popen,
        ):
            token = operator._github_pr_view_auth_token(
                "/usr/bin/gh", {"GH_TOKEN": "fixture-token"}, "github.com"
            )
        self.assertEqual(token, "fixture-token")
        keyring_probe.assert_not_called()
        popen.assert_not_called()

    def test_exempt_github_untrusted_ignores_env_token_and_uses_local_auth(self) -> None:
        process = mock.Mock()
        process.returncode = 0
        process.communicate.return_value = (b"fixture-keyring-token\n", b"")
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=False),
            mock.patch.object(
                operator, "_github_pr_view_plaintext_auth_token", return_value=None
            ),
            mock.patch.object(operator.subprocess, "Popen", return_value=process) as popen,
        ):
            token = operator._github_pr_view_auth_token(
                "/usr/bin/gh",
                {"HOME": "/home/alex", "GH_TOKEN": "fixture-env-token"},
                "github.com",
            )
        self.assertEqual(token, "fixture-keyring-token")
        popen.assert_called_once()
        self.assertNotIn("GH_TOKEN", popen.call_args.kwargs["env"])

    def test_exempt_github_isolation_path_fails_closed_if_created(self) -> None:
        root = SimpleNamespace(st_mode=operator.stat.S_IFDIR | 0o755, st_uid=0)
        created = SimpleNamespace(st_mode=operator.stat.S_IFDIR | 0o755, st_uid=0)

        def lstat(path: object) -> object:
            value = Path(path)
            if value == operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH:
                return created
            if value == Path("/"):
                return root
            raise AssertionError(f"unexpected path: {value}")

        with mock.patch.object(operator.os, "lstat", side_effect=lstat):
            with self.assertRaisesRegex(RuntimeError, "must remain absent"):
                operator._github_pr_view_isolated_config_path()

    def test_unrelated_nonexempt_github_call_keeps_default_child_environment(self) -> None:
        with (
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                ["issue", "view", "1", "--repo", "heimgewebe/grabowski"],
                cwd=str(ROOT),
            )
        self.assertIsNone(run.call_args.kwargs["environment"])

    def test_nonexempt_github_call_uses_isolated_child_environment(self) -> None:
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator,
                "_github_pr_view_auth_token",
                return_value="fixture-token",
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                [
                    "pr",
                    "create",
                    "--base",
                    "main",
                    "--head",
                    "topic",
                    "--title",
                    "Title",
                    "--body",
                    "Body",
                ],
                cwd=str(ROOT),
            )
        auth_token.assert_called_once()
        command = run.call_args.args[0]
        environment = run.call_args.kwargs["environment"]
        isolated = str(operator._GITHUB_PR_VIEW_ISOLATED_CONFIG_PATH)
        self.assertEqual(command[0], "/usr/bin/gh")
        self.assertNotIn("fixture-token", command)
        self.assertEqual(environment["HOME"], isolated)
        self.assertEqual(environment["XDG_CONFIG_HOME"], isolated)
        self.assertEqual(environment["GH_CONFIG_DIR"], isolated)
        self.assertEqual(environment["GH_TOKEN"], "fixture-token")
        self.assertEqual(environment["GH_PROMPT_DISABLED"], "1")
        self.assertEqual(str(run.call_args.kwargs["cwd"]), str(ROOT))
        for unsafe_key in (
            "HTTPS_PROXY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
        ):
            self.assertNotIn(unsafe_key, environment)

    def test_nonexempt_github_env_repo_survives_isolated_auth(self) -> None:
        source = {"GH_REPO": "ghe.example.internal/owner/repo"}
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_safe_environment", return_value=source),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator,
                "_github_pr_view_auth_token",
                return_value="fixture-enterprise-token",
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(["pr", "list"], cwd=str(ROOT))
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source, "ghe.example.internal"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_REPO"], source["GH_REPO"])
        self.assertEqual(environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token")

    def test_nonexempt_github_env_repo_survives_repo_like_body_value(self) -> None:
        source = {"GH_REPO": "ghe.example.internal/owner/repo"}
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_safe_environment", return_value=source),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator,
                "_github_pr_view_auth_token",
                return_value="fixture-enterprise-token",
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                ["pr", "create", "--body", "--repo=github.com/other/repo"],
                cwd=str(ROOT),
            )
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source, "ghe.example.internal"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_REPO"], source["GH_REPO"])

    def test_nonexempt_enterprise_checkout_uses_remote_host_for_isolated_auth(self) -> None:
        source = {"GH_HOST": "github.com"}
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_safe_environment", return_value=source),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator,
                "_github_pr_checkout_host",
                return_value="ghe.example.internal",
            ) as checkout_host,
            mock.patch.object(
                operator,
                "_github_pr_view_auth_token",
                return_value="fixture-enterprise-token",
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(["pr", "list"], cwd=str(ROOT))
        checkout_host.assert_called_once_with(ROOT.resolve(), source)
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source, "ghe.example.internal"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_HOST"], "ghe.example.internal")
        self.assertEqual(
            environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token"
        )
        self.assertNotIn("GH_TOKEN", environment)

    def test_nonexempt_enterprise_repo_uses_repo_host_for_isolated_auth(self) -> None:
        source = {"GH_HOST": "github.com"}
        with (
            mock.patch.object(operator, "_trusted_owner_mode", return_value=True),
            mock.patch.object(operator, "_safe_environment", return_value=source),
            mock.patch.object(operator, "_require_operator_mutation"),
            mock.patch.object(
                operator, "_trusted_github_cli_path", return_value="/usr/bin/gh"
            ),
            mock.patch.object(
                operator,
                "_github_pr_view_auth_token",
                return_value="fixture-enterprise-token",
            ) as auth_token,
            mock.patch.object(operator, "_run", return_value={"returncode": 0}) as run,
        ):
            operator.grabowski_github(
                [
                    "pr",
                    "list",
                    "--repo",
                    "ghe.example.internal/owner/repo",
                ],
                cwd=str(ROOT),
            )
        auth_token.assert_called_once_with(
            "/usr/bin/gh", source, "ghe.example.internal"
        )
        environment = run.call_args.kwargs["environment"]
        self.assertEqual(environment["GH_HOST"], "ghe.example.internal")
        self.assertEqual(
            environment["GH_ENTERPRISE_TOKEN"], "fixture-enterprise-token"
        )
        self.assertNotIn("GH_TOKEN", environment)

    def test_github_pr_view_does_not_consume_signed_assertion(self) -> None:
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with (
            mock.patch.object(operator, "_require_current_serving_process") as serving,
            mock.patch.object(base, "_transport_signed_one_call_evidence") as signed,
            mock.patch.object(roundtrip, "consume_verified") as legacy,
        ):
            evidence = operator._require_transport_roundtrip_for_tool(
                tool_name="grabowski_github",
                arguments={
                    "arguments": [
                        "pr",
                        "view",
                        "734",
                        "--repo",
                        "heimgewebe/metarepo",
                        "--json",
                        "number,state,headRefOid",
                    ]
                },
                context=_ctx({}),
                tool=tool,
            )
        self.assertIsNone(evidence)
        serving.assert_not_called()
        signed.assert_not_called()
        legacy.assert_not_called()

    def test_stale_serving_process_blocks_before_signed_assertion_consumption(
        self,
    ) -> None:
        tool = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False))
        with (
            mock.patch.object(
                operator,
                "_require_current_serving_process",
                side_effect=RuntimeError("stale serving process"),
            ),
            mock.patch.object(base, "_transport_signed_one_call_evidence") as signed,
        ):
            with self.assertRaisesRegex(RuntimeError, "stale serving process"):
                operator._require_transport_roundtrip_for_tool(
                    tool_name="grabowski_terminal_run",
                    arguments={"argv": ["true"]},
                    context=_ctx({}),
                    tool=tool,
                )
        signed.assert_not_called()


class FirstPartyReviewSignedOriginTests(unittest.TestCase):
    def test_review_issuer_uses_real_connector_mac_not_spoofable_client_id(self) -> None:
        token = "C" * 43
        arguments = {"review_batch_id": "d" * 32}
        body = json.dumps(
            {
                "jsonrpc": "2.0", "id": 91, "method": "tools/call",
                "params": {
                    "name": review.FIRST_PARTY_TOOL_START,
                    "arguments": arguments,
                },
            },
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        now = int(__import__("time").time())
        signed = ingress.signed_tool_headers(
            token=token, body=body, session_id="first-party-controller",
            runtime_binding_sha256=_runtime_sha256(), now_unix=now,
        )
        headers = {
            base._TRANSPORT_CONNECTOR_CAPABILITY_HEADER: token,
            base._TRANSPORT_MCP_SESSION_ID_HEADER: "first-party-controller",
            base._TRANSPORT_INGRESS_VERSION_HEADER: assertion.ASSERTION_VERSION,
            base._TRANSPORT_REQUEST_ID_HEADER: signed[ingress.REQUEST_ID_HEADER],
            base._TRANSPORT_REQUEST_TIMESTAMP_HEADER: signed[
                ingress.REQUEST_TIMESTAMP_HEADER
            ],
            base._TRANSPORT_REQUEST_AUDIENCE_HEADER: signed[
                ingress.REQUEST_AUDIENCE_HEADER
            ],
            base._TRANSPORT_REQUEST_BODY_SHA256_HEADER: signed[
                ingress.REQUEST_BODY_SHA256_HEADER
            ],
            base._TRANSPORT_RUNTIME_BINDING_SHA256_HEADER: signed[
                ingress.RUNTIME_BINDING_SHA256_HEADER
            ],
            base._TRANSPORT_REQUEST_MAC_HEADER: signed[ingress.REQUEST_MAC_HEADER],
        }
        context = SimpleNamespace(request_context=SimpleNamespace(
            request=SimpleNamespace(headers=headers),
            client_id="caller-controlled-spoof",
        ))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            connectors = root / "connectors"
            connectors.mkdir(mode=0o700)
            token_path = connectors / "primary.token"
            token_path.write_text(token, encoding="ascii")
            token_path.chmod(0o600)
            replay = root / "replay"
            with (
                mock.patch.object(
                    base, "_TRANSPORT_CONNECTOR_IDENTITY_ROOT", connectors
                ),
                mock.patch.object(
                    base, "_transport_roundtrip_runtime_binding",
                    return_value=BINDING,
                ),
                mock.patch.object(base, "_transport_registered_tool_names", return_value={review.FIRST_PARTY_TOOL_START}),
                mock.patch.object(assertion, "STATE_ROOT", replay),
                mock.patch.object(assertion, "LOCK_PATH", replay / ".lock"),
            ):
                issuer = base._authenticated_self_review_issuer(
                    context, tool_name=review.FIRST_PARTY_TOOL_START,
                    arguments=arguments,
                )
        self.assertEqual("primary", issuer["connector_id"])
        self.assertNotIn("client_id", issuer)
        self.assertEqual(review.FIRST_PARTY_TOOL_START, issuer["tool_name"])
        self.assertEqual(
            assertion.canonical_arguments_sha256(arguments),
            issuer["arguments_sha256"],
        )


if __name__ == "__main__":
    unittest.main()
