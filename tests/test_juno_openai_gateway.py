from __future__ import annotations

from http import HTTPStatus
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
import urllib.error
import urllib.request

try:
    import pytest
except ModuleNotFoundError:  # unittest discovery environment intentionally omits pytest
    class _PytestFallback:
        @staticmethod
        def fixture(function):
            return function

    pytest = _PytestFallback()  # type: ignore[assignment]

import grabowski_juno_openai_gateway as gateway


_INSTALLER_PATH = (
    Path(__file__).resolve().parents[1] / "tools" / "install_juno_openai_gateway.py"
)
_INSTALLER_SPEC = importlib.util.spec_from_file_location(
    "install_juno_openai_gateway_tested", _INSTALLER_PATH
)
assert _INSTALLER_SPEC is not None and _INSTALLER_SPEC.loader is not None
installer = importlib.util.module_from_spec(_INSTALLER_SPEC)
_INSTALLER_SPEC.loader.exec_module(installer)

_LAUNCHER_PATH = (
    Path(__file__).resolve().parents[1] / "tools/grabowski_juno_runtime_launcher.py"
)
_LAUNCHER_SPEC = importlib.util.spec_from_file_location(
    "grabowski_juno_runtime_launcher_tested", _LAUNCHER_PATH
)
assert _LAUNCHER_SPEC is not None and _LAUNCHER_SPEC.loader is not None
launcher = importlib.util.module_from_spec(_LAUNCHER_SPEC)
_LAUNCHER_SPEC.loader.exec_module(launcher)


def _contract() -> dict[str, object]:
    return {
        "route_id": "codex-spark-low",
        "authority": "advisory_only",
        "automatic_patch_apply": False,
        "harness": "codex",
        "harness_binary": "codex",
        "paid_only": False,
        "argv_prefix": ["codex", "--model", "gpt-test"],
        "route_contract_sha256": "a" * 64,
        "catalog_sha256": "b" * 64,
    }


def _request_payload(**extra):
    payload = {
        "model": gateway.MODEL_ID,
        "messages": [{"role": "user", "content": "hello"}],
    }
    payload.update(extra)
    return payload


def test_token_loader_accepts_private_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text("x" * 48, encoding="ascii")
    path.chmod(0o600)
    assert gateway.load_bearer_token(path) == "x" * 48


def test_token_loader_rejects_broad_permissions(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text("x" * 48, encoding="ascii")
    path.chmod(0o644)
    with pytest.raises(RuntimeError, match="permissions"):
        gateway.load_bearer_token(path)


def test_token_loader_rejects_symlink(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.write_text("x" * 48, encoding="ascii")
    target.chmod(0o600)
    link = tmp_path / "token"
    link.symlink_to(target)
    with pytest.raises(RuntimeError, match="cannot open"):
        gateway.load_bearer_token(link)


def test_request_validation_accepts_text_and_stream() -> None:
    messages, stream = gateway.validate_chat_request(
        _request_payload(
            stream=True,
            temperature=0.2,
            messages=[
                {"role": "system", "content": "brief"},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "hello"},
                        {"type": "input_text", "text": "world"},
                    ],
                },
            ],
        )
    )
    assert stream is True
    assert messages[-1]["content"] == "hello\nworld"


def test_request_validation_rejects_tools_and_wrong_model() -> None:
    with pytest.raises(gateway.GatewayError) as tools:
        gateway.validate_chat_request(_request_payload(tools=[]))
    assert tools.value.status == HTTPStatus.BAD_REQUEST
    with pytest.raises(gateway.GatewayError) as model:
        gateway.validate_chat_request({**_request_payload(), "model": "other"})
    assert model.value.code == "model_not_found"


def test_request_validation_enforces_message_limit() -> None:
    oversized = "x" * (gateway.MAX_MESSAGE_BYTES + 1)
    with pytest.raises(gateway.GatewayError) as exc:
        gateway.validate_chat_request(
            {
                "model": gateway.MODEL_ID,
                "messages": [{"role": "user", "content": oversized}],
            }
        )
    assert exc.value.status == HTTPStatus.REQUEST_ENTITY_TOO_LARGE


def test_route_selection_is_codex_nonpaid_and_revalidated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = {}

    def contract(route_id, *, paid_execution_authorized):
        seen["route_id"] = route_id
        seen["paid"] = paid_execution_authorized
        return _contract()

    router = SimpleNamespace(
        select_contrast_routes=lambda *args, **kwargs: {
            "status": "recommended",
            "routes": [
                {
                    "route": "codex-spark-low",
                    "harness": "codex",
                    "provider_family": "openai",
                    "paid_only": False,
                }
            ],
        },
        advisory_route_execution_contract=contract,
    )
    monkeypatch.setattr(gateway, "_router_module", lambda: router)
    monkeypatch.setattr(gateway, "_codex_advertised_model_ids", lambda: {"gpt-5.3-codex-spark"})
    result = gateway.select_advisory_contract()
    assert result["route_id"] == "codex-spark-low"
    assert seen == {"route_id": "codex-spark-low", "paid": False}



def test_codex_model_cache_reports_account_supported_models(tmp_path: Path) -> None:
    cache = tmp_path / "models_cache.json"
    cache.write_text(json.dumps({
        "models": [{"slug": "gpt-5.6-luna"}, {"slug": "gpt-5.6-sol"}]
    }), encoding="utf-8")
    assert gateway._codex_advertised_model_ids(cache_path=cache) == {
        "gpt-5.6-luna", "gpt-5.6-sol"
    }
    cache.write_text("{not json", encoding="utf-8")
    assert gateway._codex_advertised_model_ids(cache_path=cache) is None


def test_unsupported_codex_spark_falls_back_to_authorized_luna(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, bool]] = []

    def contract(route_id: str, *, paid_execution_authorized: bool) -> dict[str, object]:
        calls.append((route_id, paid_execution_authorized))
        return {
            **_contract(),
            "route_id": route_id,
            "argv_prefix": ["codex", "--model", "gpt-5.6-luna"],
        }

    router = SimpleNamespace(
        select_contrast_routes=lambda *args, **kwargs: {
            "status": "recommended",
            "routes": [{
                "route": "codex-spark-low",
                "harness": "codex",
                "provider_family": "openai",
                "paid_only": False,
            }],
        },
        advisory_route_execution_contract=contract,
    )
    monkeypatch.setattr(gateway, "_router_module", lambda: router)
    monkeypatch.setattr(gateway, "_codex_advertised_model_ids", lambda: {"gpt-5.6-luna"})
    selected = gateway.select_advisory_contract()
    assert selected["route_id"] == "codex-luna-low"
    assert calls == [("codex-luna-low", False)]


def test_route_selection_rejects_paid_openrouter_or_wrong_harness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    routes = (
        {
            "route": "paid",
            "harness": "codex",
            "provider_family": "openai",
            "paid_only": True,
        },
        {
            "route": "opencode-openrouter-ox-alpha-free-preview",
            "harness": "codex",
            "provider_family": "openrouter",
            "paid_only": False,
        },
        {
            "route": "wrong-harness",
            "harness": "claude",
            "provider_family": "anthropic",
            "paid_only": False,
        },
    )
    for route in routes:
        router = SimpleNamespace(
            select_contrast_routes=lambda *args, _route=route, **kwargs: {
                "status": "recommended",
                "routes": [_route],
            }
        )
        monkeypatch.setattr(gateway, "_router_module", lambda _router=router: _router)
        with pytest.raises(gateway.GatewayError) as exc:
            gateway.select_advisory_contract()
        assert exc.value.code == "unsafe_route"


def test_route_selection_fails_closed_when_no_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    router = SimpleNamespace(
        select_contrast_routes=lambda *args, **kwargs: {
            "status": "no-route",
            "routes": [],
        }
    )
    monkeypatch.setattr(gateway, "_router_module", lambda: router)
    with pytest.raises(gateway.GatewayError) as exc:
        gateway.select_advisory_contract()
    assert exc.value.status == HTTPStatus.SERVICE_UNAVAILABLE


def test_codex_command_is_toolless_read_only_ephemeral(tmp_path: Path) -> None:
    argv = gateway.build_codex_argv(
        _contract(),
        tmp_path / "answer",
        supported_features=set(gateway._DISABLED_CODEX_FEATURES),
    )
    assert argv[:3] == ["codex", "--model", "gpt-test"]
    assert "--sandbox" in argv
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert "--ephemeral" in argv
    assert "--skip-git-repo-check" in argv
    assert "--ignore-user-config" in argv
    assert "--ignore-rules" in argv
    assert argv[-1] == "-"
    assert "prompt" not in argv
    assert "workspace-write" not in argv
    assert "--dangerously-bypass-approvals-and-sandbox" not in argv
    disabled = {
        argv[index + 1]
        for index, item in enumerate(argv[:-1])
        if item == "--disable"
    }
    assert {
        "shell_tool",
        "unified_exec",
        "hooks",
        "apps",
        "plugins",
        "in_app_browser",
        "shell_snapshot",
        "skill_search",
        "tool_call_mcp_elicitation",
        "workspace_dependencies",
    } <= disabled


def test_codex_command_omits_unadvertised_feature_flags(tmp_path: Path) -> None:
    argv = gateway.build_codex_argv(
        _contract(),
        tmp_path / "answer",
        supported_features={"shell_tool", "hooks"},
    )
    disabled = [
        argv[index + 1]
        for index, item in enumerate(argv[:-1])
        if item == "--disable"
    ]
    assert disabled == ["shell_tool", "hooks"]
    assert "in_app_chat" not in argv
    assert "skill_search" not in argv


def test_supported_codex_features_ignores_removed_entries() -> None:
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=(
                "shell_tool stable true\n"
                "view_image stable true\n"
                "old_tool removed false\n"
                "code_mode under development false\n"
            ),
            stderr="",
        )

    features = gateway._supported_codex_features("codex", runner=runner)
    assert features == {"shell_tool", "view_image", "code_mode"}


def test_supported_codex_features_fails_closed_on_probe_error() -> None:
    def runner(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="unknown command")

    with pytest.raises(gateway.GatewayError) as exc:
        gateway._supported_codex_features("codex", runner=runner)
    assert exc.value.code == "backend_feature_probe_failed"


def test_backend_environment_uses_minimal_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "secret")
    monkeypatch.setenv("OPENROUTER_API_KEY", "secret2")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret3")
    monkeypatch.setenv("UNRELATED_PRIVATE_VALUE", "secret4")
    monkeypatch.setenv("HOME", "/test-home")
    monkeypatch.setenv("PATH", "/test-bin")
    environment = gateway._scrubbed_environment()
    assert "OPENAI_API_KEY" not in environment
    assert "OPENROUTER_API_KEY" not in environment
    assert "AWS_SECRET_ACCESS_KEY" not in environment
    assert "UNRELATED_PRIVATE_VALUE" not in environment
    assert environment["HOME"] == "/test-home"
    assert environment["PATH"] == "/test-bin"
    assert environment["NO_COLOR"] == "1"


def test_run_advisory_reads_only_final_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gateway, "select_advisory_contract", _contract)
    monkeypatch.setattr(
        gateway,
        "_supported_codex_features",
        lambda _binary: set(gateway._DISABLED_CODEX_FEATURES),
    )
    observed = {}

    def runner(argv, **kwargs):
        observed["argv"] = argv
        observed["cwd"] = kwargs["cwd"]
        observed["input"] = kwargs["input"]
        output = Path(argv[argv.index("--output-last-message") + 1])
        output.write_text("answer\n", encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout="event noise", stderr="")

    text, evidence = gateway.run_advisory(
        [{"role": "user", "content": "hello"}],
        runner=runner,
    )
    assert text == "answer"
    assert evidence["route_id"] == "codex-spark-low"
    assert observed["argv"][-1] == "-"
    assert "hello" in observed["input"]
    assert Path(observed["cwd"]).name.startswith("grabowski-juno-openai-")


def test_openai_payload_and_sse_shape() -> None:
    payload = gateway.chat_completion_payload("hello")
    assert payload["object"] == "chat.completion"
    assert payload["model"] == gateway.MODEL_ID
    assert payload["choices"][0]["message"] == {"role": "assistant", "content": "hello"}
    chunks = gateway.stream_chunks("hello")
    assert chunks[-1] == b"data: [DONE]\n\n"
    first = json.loads(chunks[0][6:].strip())
    assert first["object"] == "chat.completion.chunk"
    assert first["choices"][0]["delta"]["content"] == "hello"


@pytest.fixture
def live_server(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        gateway,
        "run_advisory",
        lambda messages, *, timeout_seconds: (
            "stub reply",
            {
                "route_id": "codex-spark-low",
                "route_contract_sha256": "a" * 64,
                "catalog_sha256": "b" * 64,
            },
        ),
    )
    server = gateway.GatewayServer(
        ("127.0.0.1", 0),
        gateway.GatewayRequestHandler,
        gateway_token="t" * 48,
        backend_timeout_seconds=10,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _urlopen(request: urllib.request.Request):
    return urllib.request.urlopen(request, timeout=3)


def test_http_auth_models_chat_and_stream(live_server: str) -> None:
    with pytest.raises(urllib.error.HTTPError) as unauthorized:
        _urlopen(urllib.request.Request(live_server + "/v1/models"))
    assert unauthorized.value.code == HTTPStatus.UNAUTHORIZED

    headers = {"Authorization": "Bearer " + "t" * 48}
    with _urlopen(
        urllib.request.Request(live_server + "/v1/models", headers=headers)
    ) as response:
        models = json.loads(response.read())
    assert models["data"][0]["id"] == gateway.MODEL_ID

    body = json.dumps(_request_payload()).encode()
    with _urlopen(
        urllib.request.Request(
            live_server + "/v1/chat/completions",
            data=body,
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
    ) as response:
        chat = json.loads(response.read())
    assert chat["choices"][0]["message"]["content"] == "stub reply"

    stream_body = json.dumps(_request_payload(stream=True)).encode()
    with _urlopen(
        urllib.request.Request(
            live_server + "/v1/chat/completions",
            data=stream_body,
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
    ) as response:
        streamed = response.read()
    assert b'"object":"chat.completion.chunk"' in streamed
    assert streamed.endswith(b"data: [DONE]\n\n")


def test_healthz_does_not_require_secret(live_server: str) -> None:
    with _urlopen(urllib.request.Request(live_server + "/healthz")) as response:
        payload = json.loads(response.read())
    assert payload == {
        "status": "ok",
        "service": "grabowski-juno-openai-gateway",
    }


def test_main_rejects_ipv6_and_hostname_loopback() -> None:
    for host in ("::1", "localhost"):
        with pytest.raises(SystemExit, match=r"127\.0\.0\.1"):
            gateway.main(["--host", host])


def test_user_service_hardening_drops_private_namespace_capabilities() -> None:
    unit = installer.TEMPLATE_PATH.read_text(encoding="utf-8")
    assert "NoNewPrivileges=yes" in unit
    assert "PrivateUsers=yes" in unit
    assert "CapabilityBoundingSet=" in unit
    assert unit.index("PrivateUsers=yes") < unit.index("CapabilityBoundingSet=")
    assert "ProtectSystem=strict" in unit
    assert "ProtectHome=tmpfs" in unit


def test_installer_completion_smoke_posts_authenticated_chat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: dict[str, object] = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self) -> bytes:
            return json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": installer.INSTALL_SMOKE_REPLY
                            }
                        }
                    ]
                }
            ).encode("utf-8")

    def fake_urlopen(request, timeout):
        observed["request"] = request
        observed["timeout"] = timeout
        return Response()

    monkeypatch.setattr(installer.urllib.request, "urlopen", fake_urlopen)
    token = "t" * 48
    installer._completion_smoke(token, timeout_seconds=7)
    request = observed["request"]
    assert isinstance(request, urllib.request.Request)
    assert request.full_url.endswith("/v1/chat/completions")
    assert request.get_method() == "POST"
    assert request.get_header("Authorization") == "Bearer " + token
    payload = json.loads(request.data)
    assert payload["model"] == installer.MODEL_ID
    assert installer.INSTALL_SMOKE_REPLY in payload["messages"][0]["content"]
    assert observed["timeout"] == 7


def test_installer_completion_smoke_reports_sanitized_backend_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_urlopen(request, timeout):
        raise urllib.error.HTTPError(
            request.full_url,
            503,
            "Service Unavailable",
            {},
            io.BytesIO(b'{"error":{"code":"backend_unavailable","message":"private details"}}'),
        )

    monkeypatch.setattr(installer.urllib.request, "urlopen", fake_urlopen)
    with pytest.raises(RuntimeError, match=r"HTTP 503, code=backend_unavailable") as exc:
        installer._completion_smoke("x" * 48, timeout_seconds=3)
    assert "private details" not in str(exc.value)


def _configure_installer_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> tuple[Path, Path, Path, Path, Path]:
    source = tmp_path / "source.py"
    template = tmp_path / "service.example"
    gateway_path = tmp_path / "installed" / "gateway.py"
    unit_path = tmp_path / "systemd" / installer.SERVICE_NAME
    token_path = tmp_path / "state" / "token"
    source.write_text("print('new gateway')\n", encoding="utf-8")
    template.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
    monkeypatch.setattr(installer, "GATEWAY_SOURCE_PATH", source)
    monkeypatch.setattr(installer, "TEMPLATE_PATH", template)
    monkeypatch.setattr(installer, "GATEWAY_EXEC_PATH", gateway_path)
    monkeypatch.setattr(installer, "UNIT_PATH", unit_path)
    monkeypatch.setattr(installer, "TOKEN_PATH", token_path)
    launcher_source = tmp_path / "launcher-source.py"
    launcher_source.write_text("print('runtime launcher')\n", encoding="utf-8")
    probe_service_source = tmp_path / "probe.service.example"
    probe_service_source.write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
    probe_timer_source = tmp_path / "probe.timer.example"
    probe_timer_source.write_text("[Timer]\nOnBootSec=1min\n", encoding="utf-8")
    monkeypatch.setattr(installer, "LAUNCHER_SOURCE_PATH", launcher_source)
    monkeypatch.setattr(installer, "LAUNCHER_EXEC_PATH", tmp_path / "installed" / "launcher.py")
    monkeypatch.setattr(installer, "PROBE_SERVICE_TEMPLATE_PATH", probe_service_source)
    monkeypatch.setattr(installer, "PROBE_TIMER_TEMPLATE_PATH", probe_timer_source)
    monkeypatch.setattr(
        installer, "PROBE_SERVICE_PATH", tmp_path / "systemd" / installer.PROBE_SERVICE_NAME
    )
    monkeypatch.setattr(
        installer, "PROBE_TIMER_PATH", tmp_path / "systemd" / installer.PROBE_TIMER_NAME
    )
    return source, template, gateway_path, unit_path, token_path


def test_initial_probe_systemctl_timeout_allows_full_service_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: list[tuple[list[str], int]] = []

    def fake_run(argv, **kwargs):
        observed.append((argv, kwargs["timeout"]))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    installer._systemctl("start", installer.PROBE_SERVICE_NAME)
    installer._systemctl("restart", installer.SERVICE_NAME)
    assert observed == [
        (["systemctl", "--user", "start", installer.PROBE_SERVICE_NAME], 100),
        (["systemctl", "--user", "restart", installer.SERVICE_NAME], 30),
    ]


def test_installer_restarts_after_replacing_active_revision(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _configure_installer_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(
        installer, "_service_state", lambda: {"active": False, "enabled": False}
    )
    monkeypatch.setattr(
        installer, "_probe_timer_state", lambda: {"active": False, "enabled": False}
    )
    calls: list[tuple[str, ...]] = []

    def systemctl(*arguments: str):
        calls.append(arguments)
        stdout = "active\n" if arguments == ("is-active", installer.SERVICE_NAME) else ""
        return subprocess.CompletedProcess(arguments, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(installer, "_systemctl", systemctl)
    monkeypatch.setattr(installer, "_wait_for_smoke", lambda _path: None)
    assert installer.main([]) == 0
    capsys.readouterr()
    assert ("enable", installer.SERVICE_NAME) in calls
    assert ("restart", installer.SERVICE_NAME) in calls
    assert calls.index(("restart", installer.SERVICE_NAME)) > calls.index(
        ("enable", installer.SERVICE_NAME)
    )


def test_installer_rolls_back_artifacts_and_service_state_after_smoke_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _source, _template, gateway_path, unit_path, _token_path = (
        _configure_installer_paths(monkeypatch, tmp_path)
    )
    gateway_path.parent.mkdir(parents=True)
    unit_path.parent.mkdir(parents=True)
    gateway_path.write_text("old gateway\n", encoding="utf-8")
    gateway_path.chmod(0o700)
    unit_path.write_text("old unit\n", encoding="utf-8")
    unit_path.chmod(0o644)
    monkeypatch.setattr(
        installer, "_service_state", lambda: {"active": True, "enabled": True}
    )
    monkeypatch.setattr(
        installer, "_probe_timer_state", lambda: {"active": True, "enabled": True}
    )
    calls: list[tuple[str, ...]] = []

    def systemctl(*arguments: str):
        calls.append(arguments)
        return subprocess.CompletedProcess(arguments, 0, stdout="active\n", stderr="")

    def systemctl_probe(*arguments: str):
        calls.append(("probe", *arguments))
        return subprocess.CompletedProcess(arguments, 0, stdout="", stderr="")

    monkeypatch.setattr(installer, "_systemctl", systemctl)
    monkeypatch.setattr(installer, "_systemctl_probe", systemctl_probe)

    def fail_smoke(_path: Path) -> None:
        raise RuntimeError("synthetic smoke failure")

    monkeypatch.setattr(installer, "_wait_for_smoke", fail_smoke)
    with pytest.raises(RuntimeError, match="synthetic smoke failure"):
        installer.main([])
    assert gateway_path.read_text(encoding="utf-8") == "old gateway\n"
    assert unit_path.read_text(encoding="utf-8") == "old unit\n"
    assert ("restart", installer.SERVICE_NAME) in calls
    assert ("probe", "stop", installer.SERVICE_NAME) in calls
    assert ("probe", "disable", installer.SERVICE_NAME) in calls


def test_https_smoke_attests_current_private_tailscale_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = "https://heim-pc.tail6dbb90.ts.net:9450"
    observed: list[list[str]] = []

    def fake_run(argv, **_kwargs):
        observed.append(argv)
        payload = {
            "Web": {
                "heim-pc.tail6dbb90.ts.net:9450": {
                    "Handlers": {"/": {"Proxy": installer.LOCAL_BASE_URL}}
                }
            },
            "AllowFunnel": {},
        }
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps(payload), stderr=""
        )

    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    assert installer._verified_https_smoke_url(target) == target
    assert observed == [["tailscale", "serve", "status", "--json"]]


def test_https_smoke_rejects_unrelated_proxy_or_public_funnel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "https://heim-pc.tail6dbb90.ts.net:9450"
    for backend, funnel in (
        ("http://127.0.0.1:18082", False),
        (installer.LOCAL_BASE_URL, True),
    ):
        def fake_run(argv, **_kwargs):
            payload = {
                "Web": {
                    "heim-pc.tail6dbb90.ts.net:9450": {
                        "Handlers": {"/": {"Proxy": backend}}
                    }
                },
                "AllowFunnel": {"heim-pc.tail6dbb90.ts.net:9450": funnel},
            }
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps(payload), stderr=""
            )

        monkeypatch.setattr(installer.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError, match="not private Serve"):
            installer._verified_https_smoke_url(base)
    for malformed in (
        "http://heim-pc.tail6dbb90.ts.net:9450",
        "https://example.com",
        "https://heim-pc.tail6dbb90.ts.net:9450/fake",
        "https://heim-pc.tail6dbb90.ts.net:9450?token=x",
    ):
        with pytest.raises(RuntimeError, match="bare HTTPS Tailscale Serve"):
            installer._verified_https_smoke_url(malformed)


def test_https_smoke_only_is_read_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    expected = "https://heim-pc.tail6dbb90.ts.net:9450"
    calls: list[tuple[Path, str]] = []
    monkeypatch.setattr(
        installer, "_verified_https_smoke_url", lambda url: expected
    )
    monkeypatch.setattr(
        installer, "_wait_for_smoke",
        lambda token_path, *, base_url: calls.append((token_path, base_url)),
    )
    monkeypatch.setattr(
        installer, "_service_state",
        lambda: (_ for _ in ()).throw(AssertionError("not read-only")),
    )
    assert installer.main(["--smoke-only", "--smoke-https-origin", expected]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["status"] == "passed"
    assert output["base_url"] == expected
    assert calls == [(installer.TOKEN_PATH, expected)]




class JunoRuntimeLauncherUnittest(unittest.TestCase):
    def test_active_nixos_operator_execstart_binding(self) -> None:
        store = "a" * 32 + "-grabowski-operator-374d7471"
        executable = f"/nix/store/{store}/bin/grabowski-operator"
        value = (
            f"{{ path={executable} ; argv[]={executable} ; "
            "ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 }}"
        )
        self.assertEqual(
            launcher._parse_operator_package(value),
            Path(f"/nix/store/{store}"),
        )

    def test_nixos_operator_binding_rejects_unrelated_binary(self) -> None:
        with self.assertRaises(RuntimeError):
            launcher._parse_operator_package(
                "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 ; status=0 }"
            )

    def test_launcher_uses_same_runtime_for_gateway_and_probe(self) -> None:
        python = Path("/nix/store/example/bin/python3")
        site = Path("/nix/store/example/lib/python3.12/site-packages")
        service, environment = launcher._command(
            "serve", python=python, site=site
        )
        from unittest import mock
        with mock.patch.object(Path, "is_file", return_value=True):
            probe, probe_environment = launcher._command(
                "probe", python=python, site=site
            )
        self.assertEqual(service[0], str(python))
        self.assertEqual(probe, [
            str(python), "-I", "-B",
            str(Path.home() / ".local/libexec/grabowski/coding_agent_probe_scheduler.py"),
            "--overall-timeout-seconds", "75",
        ])
        self.assertEqual(environment["PYTHONPATH"], str(site))
        self.assertEqual(probe_environment["PYTHONPATH"], str(site))
        self.assertIn(".nix-profile/bin", environment["PATH"])
        self.assertIn("--token-file", service)

    def test_gateway_only_probe_preserves_metadata_when_router_install_incomplete(self) -> None:
        from unittest import mock
        for missing in ("coding_agent_probe_scheduler.py", "agent-route",
                        "coding-agent-probe-scheduler-router.sha256"):
            with self.subTest(missing=missing), mock.patch.object(
                Path, "is_file", lambda path: path.name != missing
            ):
                argv, _ = launcher._command("probe", python=Path("/example/python"), site=Path("/example"))
                self.assertEqual(argv, ["/example/python", "-m", "grabowski_coding_agent_router_cli", "probe"])

    def test_router_cli_reports_its_own_runtime_resolution_failure(self) -> None:
        from unittest import mock

        with (
            mock.patch.object(launcher.NIXOS_PYTHON.__class__, "is_file", return_value=True),
            mock.patch.object(launcher, "_runtime_from_nixos", side_effect=RuntimeError("missing runtime")),
        ):
            with self.assertRaisesRegex(SystemExit, "agent-route runtime unavailable:.*missing runtime"):
                launcher.main(["route", "status"])
            with self.assertRaisesRegex(SystemExit, "Juno runtime unavailable:.*missing runtime"):
                launcher.main(["probe"])
        for args in ([], ["serve", "extra"]):
            with self.subTest(args=args), self.assertRaisesRegex(SystemExit, "usage:"):
                launcher.main(args)

    def test_router_cli_follows_current_runtime_and_preserves_args(self) -> None:
        from unittest import mock

        first = (Path("/nix/store/first/bin/python3"), Path("/nix/store/first/site"))
        second = (Path("/nix/store/second/bin/python3"), Path("/nix/store/second/site"))
        with (
            mock.patch.object(launcher.NIXOS_PYTHON.__class__, "is_file", return_value=True),
            mock.patch.object(launcher, "_runtime_from_nixos", side_effect=[first, second]),
            mock.patch.object(launcher.os, "execve") as execute,
        ):
            launcher.main(["route", "status"])
            launcher.main(["route", "recommend", "--task-class", "complex-patch"])
        calls = execute.call_args_list
        self.assertEqual(calls[0].args[1][:4], [str(first[0]), "-I", "-B", "-c"])
        self.assertEqual(calls[0].args[1][5:], [str(first[1]), "status"])
        self.assertEqual(calls[1].args[1][:4], [str(second[0]), "-I", "-B", "-c"])
        self.assertEqual(calls[1].args[1][5:], [
            str(second[1]), "recommend", "--task-class", "complex-patch",
        ])
        self.assertEqual(calls[1].args[2], dict(launcher.os.environ))

    def test_route_preserves_caller_harness_search_path(self) -> None:
        from unittest import mock

        caller_path = "/custom/harness/bin:/home/fixture/bin:/usr/bin"
        caller_pythonpath = "/custom/harness/python"
        with mock.patch.dict(launcher.os.environ, {
            "PATH": caller_path, "PYTHONPATH": caller_pythonpath,
        }):
            for mode in ("route", "probe", "serve"):
                _, environment = launcher._command(
                    mode, python=Path("/nix/store/example/bin/python3"),
                    site=Path("/nix/store/example/site"),
                )
                if mode == "route":
                    self.assertEqual(environment, dict(launcher.os.environ))
                    self.assertEqual(environment["PYTHONPATH"], caller_pythonpath)
                else:
                    self.assertNotEqual(environment["PATH"], caller_path)
                    self.assertIn(".nix-profile/bin", environment["PATH"])
                    self.assertEqual(environment["PYTHONPATH"], "/nix/store/example/site")

    def test_route_imports_resolved_site_not_caller_workspace(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site, cwd = root / "site", root / "cwd"
            site.mkdir()
            cwd.mkdir()
            module = "grabowski_coding_agent_router_cli.py"
            (site / module).write_text(
                "import json,sys;print(json.dumps(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            (cwd / module).write_text(
                "raise SystemExit('unexpected workspace import')\n", encoding="utf-8"
            )
            argv, env = launcher._command(
                "route", python=Path(sys.executable), site=site,
                route_args=("recommend", "--task-class", "complex-patch"),
            )
            env["PYTHONPATH"] = str(cwd)
            result = subprocess.run(
                argv, cwd=cwd, env=env, capture_output=True, text=True,
                timeout=10, check=True,
            )
            self.assertEqual(json.loads(result.stdout), [
                "recommend", "--task-class", "complex-patch",
            ])

    def test_installer_template_uses_dynamic_runtime(self) -> None:
        unit = installer.TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("grabowski_juno_runtime_launcher.py serve", unit)
        self.assertNotIn(".venv/bin/python ", unit)
        probe = installer.PROBE_SERVICE_TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("grabowski_juno_runtime_launcher.py probe", probe)



class JunoOpenAIGatewayUnittestSmoke(unittest.TestCase):
    def test_wrong_model_fails_closed(self) -> None:
        with self.assertRaises(gateway.GatewayError) as caught:
            gateway.validate_chat_request({**_request_payload(), "model": "other"})
        self.assertEqual(caught.exception.code, "model_not_found")

    def test_only_ipv4_loopback_is_accepted(self) -> None:
        for host in ("::1", "localhost", "0.0.0.0"):
            with self.subTest(host=host), self.assertRaises(SystemExit):
                gateway.main(["--host", host])

    def test_private_token_loader_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "token"
            path.write_text("x" * 48, encoding="ascii")
            path.chmod(0o600)
            self.assertEqual(gateway.load_bearer_token(path), "x" * 48)
