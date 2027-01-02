"""Offline contract checks for the single, primary Dot webhook."""
import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "src"))
SPEC = importlib.util.spec_from_file_location("dot_ingress", ROOT / "tools/grabowski_transport_ingress.py")
ing = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ing)
URL = "https://example.chatgpt.com/hook?test=1"
KEY = "whsec_" + base64.b64encode(b"X" * 32).decode()
RUN = "BUR-RUN-20250101T000000Z-aaaaaaaaaa"


HTTP = unittest.skipUnless(importlib.util.find_spec("starlette") and importlib.util.find_spec("httpx"),
                           "real HTTP runtime required")


class Dot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name).resolve() / "subscription"
        def directory(run_id, *, create):
            self.assertFalse(create)
            folder = self.file.parent / run_id
            folder.mkdir(exist_ok=True)
            return folder, os.open(folder, os.O_DIRECTORY)

        def publish(path, value):
            with path.open("x") as stream:
                json.dump(value, stream)

        from types import SimpleNamespace
        pickup = SimpleNamespace(_open_run_directory=directory, _write_bound_json=publish)
        module = patch.dict(sys.modules, {"grabowski_bureau_pickup": pickup})
        module.start()
        self.addCleanup(module.stop)
        setting = patch.object(ing, "_DOT_FILE", self.file)
        setting.start()
        self.addCleanup(setting.stop)
        handler = patch.object(ing, "_dot_post", side_effect=self.reply)
        self.post = handler.start()
        self.addCleanup(handler.stop)
        self.params = {"name": ing._DOT, "arguments": {}, "ttlMs": 60000,
                       "delivery": {"mode": "webhook", "url": URL, "secret": KEY}}

    @staticmethod
    def reply(sub, mid, payload):
        return json.dumps({"challenge": payload.get("challenge")}).encode()

    def change(self, method="events/subscribe", params=None):
        return ing._dot_locked(ing._dot_change, method, self.params if params is None else params)

    def test_subscription(self):
        sub = self.change()
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(KEY, str(sub))
        self.assertEqual(self.post.call_args.args[2]["type"], "verification")
        self.assertEqual(sub["id"], self.change()["id"])
        with patch.object(ing, "_dot_status", return_value=self.binding()):
            self.assertEqual(ing._dot_wake(RUN, 1, "b" * 64), "delivered")
        _, mid, packet = self.post.call_args.args
        self.assertEqual(mid, packet["eventId"])
        self.assertEqual(packet["data"], {"run_id": RUN, "attempt": 1, "envelope_sha256": "b" * 64})
        self.assertNotIn(KEY, str(packet))
        self.assertNotIn(URL, str(packet))

    def test_replacement_and_unsubscribe(self):
        self.change()
        old = self.file.read_bytes()
        self.params["delivery"]["url"] = URL + "2"
        with self.assertRaises(ValueError):
            self.change()
        self.change("events/unsubscribe", {"delivery": {"url": URL + "2"}})
        self.assertEqual(old, self.file.read_bytes())
        for _ in range(2):
            self.change("events/unsubscribe", {"delivery": {"url": URL}})
        self.assertFalse(self.file.exists())

    def test_bad_challenge_preserves_previous(self):
        self.change()
        original = self.file.read_bytes()
        self.post.side_effect = None
        self.post.return_value = b'{"challenge":"wrong"}'
        with self.assertRaises(ValueError):
            self.change()
        self.assertEqual(original, self.file.read_bytes())

    def test_read_only_unit_no_advertisement_or_callback(self):
        data = b'{"jsonrpc":"2.0","id":9,"result":{"capabilities":{"tools":{}}}}'
        with patch.object(ing.os, "statvfs", return_value=Mock(f_flag=os.ST_RDONLY)):
            self.assertEqual(ing._with_events(data, 9), data)
            with self.assertRaises(ValueError):
                self.change()
        with patch.object(ing.os, "access", return_value=False):
            self.assertFalse(ing._dot_storage_ready())
        self.post.assert_not_called()
        self.assertFalse(self.file.exists())

    def test_expired_unavailable(self):
        self.change()
        with patch.object(ing.time, "time", return_value=ing._dot_load()["expires"]):
            self.assertEqual(ing._dot_locked(ing._dot_notify, RUN, 1, "b" * 64), "unavailable")
        self.post.assert_called_once()

    def test_invalid_inputs(self):
        for ttl in (True, -3, 0, "60000", 0.1, None):
            with self.assertRaises(ValueError):
                self.change(params=dict(self.params, ttlMs=ttl))
        for url in ("http://example.chatgpt.com/", "https://127.0.0.1/", "https://chatgpt.com:8090/",
                    "https://user@chatgpt.com/", "https://chatgpt.com.evil.test/",
                    "https://example.chatgpt.com/\n", "https://example.chatgpt.com/#leak"):
            with self.assertRaises(ValueError):
                ing._dot_url(url)
        self.post.assert_not_called()
        self.assertFalse(self.file.exists())

    def test_signature(self):
        with patch.object(ing.time, "time", return_value=777):
            headers = ing._dot_headers({"id": "sub", "secret": KEY}, "test", b"body")
        expected = hmac.new(b"X"*32, b"test.777.body", hashlib.sha256).digest()
        self.assertEqual(headers["webhook-signature"], "v1," + base64.b64encode(expected).decode())

    @HTTP
    def test_dns_blocked(self):
        original = self.post.side_effect
        self.assertIsNotNone(original)
        with patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("127.0.0.1", 443))]), \
                patch("socket.create_connection") as connect, self.assertRaises(ValueError):
            REAL_POST({"url": URL, "expires": ing.time.time()+10}, "test", {})
        connect.assert_not_called()

    def test_unsafe_storage(self):
        self.file.symlink_to(self.file.parent / "missing")
        with self.assertRaises(OSError):
            self.change()
        self.file.unlink()
        self.change()
        os.chmod(self.file, 0o644)
        with self.assertRaises(ValueError):
            self.change()

    @HTTP
    def test_rpc_redaction(self):
        self.post.side_effect = ValueError(URL + KEY)
        rpc = dict(jsonrpc="2.0", id=17, method="events/subscribe", params=self.params)
        result = json.loads(asyncio.run(ing._dot_rpc(rpc)).body)
        self.assertEqual(result["id"], 17)
        self.assertIn("error", result)
        self.assertNotIn(KEY, str(result))
        self.assertNotIn(URL, str(result))

    def test_init(self):
        data = b'{"jsonrpc":"2.0","id":9,"result":{"capabilities":{"tools":{}}}}'
        self.assertEqual(ing._with_events(data, 10), data)
        self.assertEqual(json.loads(ing._with_events(data, 9))["result"]["capabilities"],
                         {"tools": {}, "events": {}})

    @HTTP
    def test_authentication(self):
        obj = ing.TransportIngress(token="private", upstream=ing.DEFAULT_UPSTREAM,
                                   runtime_binding_sha256="b" * 64)
        self.assertFalse(obj._primary_events)
        obj._primary_events = True
        req = Mock(headers={}, method="POST")
        self.assertEqual(asyncio.run(obj.proxy(req)).status_code, 401)
        self.post.assert_not_called()


    @HTTP
    def test_other_listener_without_capability(self):
        app = ing.build_app(token="test", upstream=ing.DEFAULT_UPSTREAM,
                            runtime_binding_sha256="b"*64, primary_events=True)
        endpoint = next(r.endpoint for r in app.routes if r.path == "/mcp")
        self.assertFalse(endpoint.__self__._primary_events)

    def test_fragmented_init(self):
        class Upstream:
            headers = {"content-type": "text/event-stream; charset=utf-8"}

            async def aiter_raw(self):
                yield b'event: message\r\nda'
                yield b'ta: {"jsonrpc":"2.0","id":9,"result":{"capabilities":{}}}\r'
                yield b'\n\r\n'

        async def collect():
            return b"".join([x async for x in ing._dot_initialize(Upstream(), {"id": 9})])

        result = asyncio.run(collect())
        self.assertIn(b'"events":{}', result)
        self.assertTrue(result.endswith(b"\r\n\r\n"))

    @HTTP
    def test_primary_authenticated_list(self):
        obj = ing.TransportIngress(token="private", upstream=ing.DEFAULT_UPSTREAM,
                                   runtime_binding_sha256="b" * 64)
        obj._primary_events = True

        async def stream():
            yield b'{"jsonrpc":"2.0","id":5,"method":"events/list"}'

        req = Mock(headers={ing.INGRESS_AUTH_HEADER: "private"}, method="POST", stream=stream)
        response = asyncio.run(obj.proxy(req))
        self.assertEqual(json.loads(response.body)["result"]["events"], [ing._DOT_SCHEMA])

    @staticmethod
    def binding():
        snapshot = [{"expires_at_unix": int(ing.time.time()) + 600}]
        return {"run_id": RUN, "journal_available": True, "root_binding_source": "journal-bound",
                "coordination": {"status": "coordinated", "blocking": False,
                    "run": {"run_id": RUN, "attempt": 1, "task_id": "T", "error": None,
                            "envelope_sha256": "b"*64, "worker_id": "grabowski-moneypenny-dot",
                            "reservations": ["repo"], "state": "assigned",
                            "external_system": None, "external_id": None},
                    "stored_lease_binding": {"owner_id": "bureau-run:" + RUN, "task_id": "T",
                                             "lease_snapshots": snapshot},
                    "lease": {"status": "active-bound", "binding": {"lease_snapshots": snapshot}}}}

    def test_only_exact_live_assignment(self):
        for key, wrong in (("worker_id", "other"), ("state", "orphaned"), ("external_id", "x"),
                           ("reservations", []), ("attempt", 2), ("envelope_sha256", "d"*64)):
            data = self.binding()
            data["coordination"]["run"][key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                ing._dot_assignment(data, RUN, 1, "b"*64)
        data = self.binding()
        data["coordination"]["lease"]["binding"]["lease_snapshots"] = []
        with self.assertRaises(ValueError):
            ing._dot_assignment(data, RUN, 1, "b"*64)
        self.post.assert_not_called()

    def test_no_retry_after_unknown_delivery(self):
        self.change()
        self.post.side_effect = TimeoutError
        with patch.object(ing, "_dot_status", return_value=self.binding()):
            with self.assertRaises(TimeoutError):
                ing._dot_wake(RUN, 1, "b"*64)
            self.assertEqual(ing._dot_wake(RUN, 1, "b"*64), "reconcile")
        self.assertEqual(self.post.call_count, 2)


    def test_interleaved_timeout_and_unsubscribe(self):
        self.change()
        second = RUN[:-1] + "c"

        def status(rid):
            value = self.binding()
            value["run_id"] = value["coordination"]["run"]["run_id"] = rid
            value["coordination"]["run"]["envelope_sha256"] = ("c" if rid == second else "b") * 64
            value["coordination"]["stored_lease_binding"]["owner_id"] = "bureau-run:" + rid
            return value

        with patch.object(ing, "_dot_status", side_effect=status):
            self.post.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                ing._dot_wake(RUN, 1, "b"*64)
            self.post.side_effect = self.reply
            self.assertEqual(ing._dot_wake(second, 1, "c"*64), "delivered")
            self.assertEqual(ing._dot_wake(RUN, 1, "b"*64), "reconcile")
            self.change("events/unsubscribe", {"delivery": {"url": URL}})
            self.change()
            self.assertEqual(ing._dot_wake(RUN, 1, "b"*64), "reconcile")
            self.assertEqual(self.post.call_count, 4)

    @HTTP
    def test_total_deadline_releases_lock(self):
        async def drip(*args):
            while True:
                await asyncio.sleep(.005)

        with patch.object(ing, "_dot_post", REAL_POST), \
                patch.object(ing, "_dot_exchange", side_effect=drip), \
                patch.object(ing, "_DOT_DEADLINE", .04):
            with self.assertRaises(asyncio.TimeoutError):
                self.change()
        self.assertFalse(self.file.exists())
        self.assertIn("id", self.change())

    @HTTP
    def test_bounded_pinned_https(self):
        import httpcore
        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def stream(pool, method, url, **kw):
            self.assertEqual(url, "https://1.1.1.1/hook?test=1")
            self.assertEqual(kw["extensions"]["sni_hostname"], "example.chatgpt.com")
            self.assertEqual(kw["headers"]["Host"], "example.chatgpt.com")
            yield httpcore.Response(200, content=body())

        async def body():
            yield b"{}"

        with patch("socket.getaddrinfo", return_value=[(0, 0, 0, "", ("1.1.1.1", 443))]), \
                patch.object(httpcore.AsyncConnectionPool, "stream", stream):
            payload = {"type": "verification"}
            result = REAL_POST(dict(self.params["delivery"], expires=ing.time.time()+10,
                                    id="sub"), "test", payload)
            self.assertEqual(result, b"{}")

    @HTTP
    def test_proxy_json_initialize_length(self):
        import httpx

        class Upstream:
            status_code = 200
            headers = {"Content-Type": "application/json", "Content-Length": "3"}

            async def aiter_raw(self):
                yield b'{"jsonrpc":"2.0","id":9,"result":{"capabilities":{}}}'

            async def aclose(self):
                pass

        async def stream():
            yield b'{"jsonrpc":"2.0","id":9,"method":"initialize","params":{}}'

        async def send(*args, **kwargs):
            result = Upstream()
            result.headers = httpx.Headers(result.headers)
            return result

        async def check():
            obj = ing.TransportIngress(token="private", upstream=ing.DEFAULT_UPSTREAM,
                                       runtime_binding_sha256="b" * 64)
            obj._primary_events = True
            req = Mock(headers={ing.INGRESS_AUTH_HEADER: "private"}, method="POST",
                       stream=stream, url=Mock(query=""))
            response = await obj.proxy(req)
            content = b"".join([part async for part in response.body_iterator])
            await response.background()
            self.assertNotIn("content-length", response.headers)
            self.assertEqual(json.loads(content)["result"]["capabilities"], {"events": {}})

        with patch.object(httpx.AsyncClient, "send", send):
            asyncio.run(check())

REAL_POST = ing._dot_post
