"""Run the grip in the module layout that the runtime installs.

The entrypoint contract installs grabowski_runtime.py as grabowski_operator and
grabowski_operator.py as grabowski_operator_core. In a checkout both names lead
to the same module, so only this layout shows an import that would assemble the
running server a second time.
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "config/runtime-entrypoint.json").read_text(encoding="utf-8"))
ENTRYPOINT = CONTRACT["module"]
SESSION = "session_01SQoZkYa9MmmiqQjK81wqDN"

# Both scripts need the real MCP package. Other test modules replace it in
# sys.modules, so each script runs in its own process.
CLIENT = """
import asyncio, os, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
    server = StdioServerParameters(
        command=sys.executable, args=["-m", "grabowski_operator"], env=dict(os.environ),
    )
    async with stdio_client(server) as streams, ClientSession(*streams) as session:
        await session.initialize()
        result = await session.call_tool("grip_run", {
            "name": "agent-session-message", "allow_mutation": True,
            "parameters": {
                "action": "status", "session_id": os.environ["SESSION"], "delivery_id": "d1",
            },
            "reason": "layout test", "user_intent": "layout test",
        })
        print(result.content[0].text)

asyncio.run(asyncio.wait_for(main(), 50))
"""

# Runs the real entrypoint as __main__ and, where it would start serving, drives
# the assembled server instead. The CLI is a local stand-in; nothing is sent.
FLOW = """
import json, os, runpy
from mcp.server.fastmcp import FastMCP

def use(self, transport="stdio"):
    import grabowski_coding_agent_router as router
    import grabowski_grips as grips

    router.claude_message_cost_defect = lambda environment: None

    def run(connector, **request):
        return grips.grip_run(
            "agent-session-message",
            {"session_id": os.environ["SESSION"], **request,
             "_server_connector_id": connector},
            allow_mutation=True,
        )

    results = [
        run("claude-code-cloud", action="bind", authorization="self"),
        run("primary", action="bind", authorization="owner"),
        run("primary", action="send", delivery_id="d1", message="Weiter."),
    ]
    with open(os.environ["POSTED"], encoding="utf-8") as handle:
        confirmation = json.loads(handle.read().split("parameters=", 1)[1])
    results += [
        run("claude-code-cloud", **confirmation),
        run("primary", action="bind", authorization="owner",
            run_id="BUR-RUN-20261226T153255Z-222aeff453", worker_id="w"),
    ]
    print("RESULTS=" + json.dumps([
        item["output"].get("state") or item["output"].get("error") for item in results
    ]))

FastMCP.run = use
runpy.run_module("grabowski_operator", run_name="__main__", alter_sys=True)
"""


class DeployedModuleLayoutTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        library = self.root / "lib"
        library.mkdir()
        for item in (CONTRACT, *CONTRACT["supporting_sources"]):
            shutil.copy(ROOT / item["source"], library / f"{item['module']}.py")
        for item in CONTRACT["runtime_assets"]:
            target = self.root / item["destination"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / item["source"], target)
        access = self.root / "home" / ".config" / "grabowski" / "access.json"
        access.parent.mkdir(parents=True, mode=0o700)
        shutil.copy(ROOT / "config/access.home-wide-operator.example.json", access)
        access.chmod(0o600)
        self.environment = {
            "HOME": str(self.root / "home"),
            "PATH": os.environ["PATH"],
            "PYTHONPATH": str(library),
            "PYTHONDONTWRITEBYTECODE": "1",
        }

    def run_script(self, script: str, **environment: str) -> str:
        completed = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=60,
            check=False, cwd=self.root,
            env={**self.environment, "SESSION": SESSION, **environment},
        )
        self.assertEqual(0, completed.returncode, completed.stderr[-2000:])
        return completed.stdout

    def test_mcp_call_reaches_the_grip(self) -> None:
        # A stdio client has no connector identity, so the grip itself refuses.
        self.assertIn("an authenticated connector is required", self.run_script(CLIENT))

    def test_message_is_delivered_and_confirmed_in_the_assembled_server(self) -> None:
        posted = self.root / "posted"
        claude = self.root / "claude"
        claude.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            f"open({str(posted)!r}, 'w', encoding='utf-8').write(sys.stdin.read())\n"
            "print(json.dumps({'ok': True, 'session_id': sys.argv[3]}))\n",
            encoding="utf-8",
        )
        claude.chmod(0o700)

        output = self.run_script(
            FLOW, POSTED=str(posted), GRABOWSKI_CLAUDE_BIN=str(claude),
        )

        results = json.loads(output.split("RESULTS=", 1)[1])
        self.assertEqual(["bound", "sent", "confirmed"], results[1:4])
        self.assertIn("only an operator connector", results[0])
        self.assertIn("Bureau", results[4])

    def test_modules_import_the_core_before_the_entrypoint(self) -> None:
        unguarded = []
        for path in sorted((ROOT / "src").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            fallback = {
                id(node)
                for handler in ast.walk(tree) if isinstance(handler, ast.ExceptHandler)
                for node in ast.walk(handler)
            }
            for node in ast.walk(tree):
                names = (
                    [alias.name for alias in node.names] if isinstance(node, ast.Import)
                    else [node.module] if isinstance(node, ast.ImportFrom) else []
                )
                if ENTRYPOINT in names and id(node) not in fallback:
                    unguarded.append(f"{path.name}:{node.lineno}")

        self.assertEqual([], unguarded, "import grabowski_operator_core first")


if __name__ == "__main__":
    unittest.main()
