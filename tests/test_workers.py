from __future__ import annotations

from contextlib import closing
import hashlib
import inspect
import json
import os
import shutil
import socket
import sqlite3
import stat
import subprocess
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

class _FakeFastMCP:
    def __init__(self, *args, **kwargs):
        pass
    def tool(self, *args, **kwargs):
        return lambda function: function

class _FakeToolAnnotations:
    def __init__(self, **kwargs):
        self.values = kwargs

if "mcp" not in sys.modules:
    fake_mcp = types.ModuleType("mcp")
    fake_server = types.ModuleType("mcp.server")
    fake_fastmcp = types.ModuleType("mcp.server.fastmcp")
    fake_types = types.ModuleType("mcp.types")
    fake_fastmcp.FastMCP = _FakeFastMCP
    fake_types.ToolAnnotations = _FakeToolAnnotations
    sys.modules["mcp"] = fake_mcp
    sys.modules["mcp.server"] = fake_server
    sys.modules["mcp.server.fastmcp"] = fake_fastmcp
    sys.modules["mcp.types"] = fake_types

import grabowski_workers as workers


def result(returncode: int = 0, stdout: str = "") -> dict[str, object]:
    return {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": "",
        "timed_out": False,
        "stdout_truncated": False,
        "stderr_truncated": False,
    }

def inactive_unit_result() -> dict[str, object]:
    return result(stdout="LoadState=loaded\nActiveState=inactive\nSubState=dead\n")


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state = self.root / "workers"
        self.db = self.state / "workers.sqlite3"
        self.resource_db = self.root / "resources.sqlite3"
        self.patches = [
            patch.object(workers, "WORKER_STATE", self.state),
            patch.object(workers, "WORKER_DB", self.db),
            patch.object(workers.resources, "RESOURCE_DB", self.resource_db),
        ]
        for item in self.patches:
            item.start()

        def coordinated_user_systemd_stub(
            unit: str,
            action: str,
            *,
            mutation_timeout_seconds: int = 120,
            max_output_bytes: int = workers.operator.DEFAULT_OUTPUT_BYTES,
        ):
            return workers.operator._run(
                ["systemctl", "--user", action, unit],
                cwd=workers.operator.HOME,
                timeout_seconds=mutation_timeout_seconds,
                max_output_bytes=max_output_bytes,
            )

        mutation_patch = patch.object(
            workers.operator,
            "_run_mutating_user_systemd_unit",
            side_effect=coordinated_user_systemd_stub,
        )
        self.user_systemd_mutation = mutation_patch.start()
        self.patches.append(mutation_patch)

        self.binary = self.root / "google-chrome"
        self.binary.write_text("#!/bin/sh\nexit 0\n")
        self.binary.chmod(0o755)

    def tearDown(self) -> None:
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def _run_browser_form_node(
        self,
        scenario: str,
        *,
        cleanup_only: bool = True,
        action_mode: str = "readiness",
        allowed_addresses: list[str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required for the browser helper runtime test")
        helper_path = self.root / "stored-form-helper.mjs"
        preload_path = self.root / "fake-cdp.mjs"
        request_path = self.root / "request.json"
        helper_path.write_text(workers.BROWSER_FORM_NODE_SOURCE, encoding="utf-8")
        preload_path.write_text(
            r"""
const scenario = process.env.GRABOWSKI_TEST_SCENARIO;
const expectedOrigin = 'http://device.home.arpa';
const allowedAddress = '192.168.1.10';
const initialLoader = 'loader-before-reload';
const reloadLoader = 'loader-after-reload';
let frameTreeCalls = 0;
let formContractCalls = 0;
let clearFieldsCalls = 0;

function message(target, payload) {
  if (target.onmessage) target.onmessage({data: JSON.stringify(payload)});
}

class FakeWebSocket {
  static OPEN = 1;

  constructor() {
    this.readyState = 0;
    queueMicrotask(() => {
      this.readyState = FakeWebSocket.OPEN;
      if (this.onopen) this.onopen();
    });
  }

  send(raw) {
    const request = JSON.parse(raw);
    const reply = (result = {}) => {
      message(this, {id: request.id, result});
    };
    const fail = () => {
      message(this, {id: request.id, error: {message: 'protocol'}});
    };
    const emit = (method, params = {}) => {
      message(this, {method, params});
    };
    switch (request.method) {
      case 'Runtime.enable':
      case 'Page.enable':
      case 'Page.setLifecycleEventsEnabled':
      case 'Network.enable':
      case 'Network.setCacheDisabled':
      case 'Input.dispatchMouseEvent':
      case 'Input.dispatchKeyEvent':
        reply();
        return;
      case 'Page.getFrameTree': {
        frameTreeCalls += 1;
        const finalOrigin = scenario === 'wrong-final-origin'
          ? 'http://other.home.arpa' : expectedOrigin;
        reply({
          frameTree: {
            frame: {
              id: 'main',
              loaderId: frameTreeCalls === 1 ? initialLoader : reloadLoader,
              url: (frameTreeCalls === 1 ? expectedOrigin : finalOrigin) + '/',
            },
          },
        });
        if (frameTreeCalls === 1 && scenario === 'stale-events') {
          emit('Network.responseReceived', {
            requestId: 'stale-document',
            loaderId: initialLoader,
            type: 'Document',
            frameId: 'main',
            response: {
              url: expectedOrigin + '/',
              remoteIPAddress: allowedAddress,
            },
          });
          emit('Page.lifecycleEvent', {
            name: 'load', frameId: 'main', loaderId: initialLoader,
          });
        }
        return;
      }
      case 'Page.reload': {
        if (request.params.loaderId !== initialLoader) {
          fail();
          return;
        }
        if (scenario === 'old-loader-events-during-reload') {
          emit('Network.responseReceived', {
            requestId: 'old-loader-document',
            loaderId: initialLoader,
            type: 'Document',
            frameId: 'main',
            response: {url: expectedOrigin + '/', remoteIPAddress: allowedAddress},
          });
          emit('Page.lifecycleEvent', {
            name: 'load', frameId: 'main', loaderId: initialLoader,
          });
        }
        const remoteIPAddress = scenario === 'disallowed-address'
          ? '203.0.113.7'
          : (scenario === 'invalid-address'
            ? 'not-an-ip'
            : (scenario === 'ipv6-zone-address' ? '[fd00:0:0::1%eth0]' : allowedAddress));
        const responseLoader = scenario === 'loader-mismatch'
          ? 'different-loader' : reloadLoader;
        emit('Network.responseReceived', {
          requestId: 'reload-document',
          loaderId: responseLoader,
          type: 'Document',
          frameId: 'main',
          response: {url: expectedOrigin + '/', remoteIPAddress},
        });
        if (scenario === 'response-then-close') {
          setInterval(() => {}, 1000);
          this.readyState = 3;
          if (this.onclose) this.onclose();
          return;
        }
        emit('Page.lifecycleEvent', {
          name: 'load', frameId: 'main', loaderId: reloadLoader,
        });
        reply();
        return;
      }
      case 'Runtime.evaluate': {
        const expression = String(request.params.expression || '');
        if (expression.includes('identity_type: identityType')) {
          formContractCalls += 1;
          if (scenario === 'verified-then-element-failure') {
            reply({result: {value: {
              valid: false, origin: expectedOrigin, selector_error: true,
            }}});
          } else if (scenario === 'delayed-form-hydration' && formContractCalls < 3) {
            reply({result: {value: {
              valid: false, origin: expectedOrigin, selector_error: false,
            }}});
          } else {
            reply({result: {value: {
              valid: true,
              origin: expectedOrigin,
              selector_error: false,
              identity_type: 'text',
              protected_type: 'password',
              submit_type: 'submit',
              identity_visible: true,
              protected_visible: true,
              submit_visible: true,
              identity_disabled: false,
              protected_disabled: false,
              submit_disabled: false,
            }}});
          }
          return;
        }
        if (expression.includes('for (const selector of [s.identity, s.protected])')) {
          clearFieldsCalls += 1;
          const changed = scenario !== 'delayed-cleanup-hydration' || clearFieldsCalls >= 3;
          reply({result: {value: changed}});
          return;
        }
        if (expression.includes('document.elementFromPoint')) {
          reply({result: {value: {x: 10, y: 10}}});
          return;
        }
        if (expression.includes('identity_filled')) {
          reply({result: {value: {identity_filled: true, protected_filled: true}}});
          return;
        }
        reply({result: {value: true}});
        return;
      }
      default:
        reply();
    }
  }

  close() {
    if (this.readyState === 3) return;
    this.readyState = 3;
    queueMicrotask(() => {
      if (this.onclose) this.onclose();
    });
  }
}

globalThis.WebSocket = FakeWebSocket;
globalThis.fetch = async () => ({
  ok: true,
  json: async () => [{
    type: 'page',
    url: expectedOrigin + '/',
    webSocketDebuggerUrl: 'ws://127.0.0.1:9222/devtools/page/1',
  }],
});
""",
            encoding="utf-8",
        )
        request_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "port": 9222,
                    "expected_origin": "http://device.home.arpa",
                    "allowed_addresses": allowed_addresses or ["192.168.1.10"],
                    "cleanup_only": cleanup_only,
                    "action_mode": action_mode,
                    "selectors": {
                        "identity": "#identity",
                        "protected": "#protected",
                        "submit": "button",
                    },
                    "identity_choice": None,
                    "timeout_ms": 250,
                }
            ),
            encoding="utf-8",
        )
        execution = subprocess.run(
            [node, "--import", str(preload_path), str(helper_path), str(request_path)],
            cwd=self.root,
            env={**os.environ, "GRABOWSKI_TEST_SCENARIO": scenario},
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        lines = [line for line in execution.stdout.splitlines() if line.strip()]
        self.assertTrue(lines, execution.stderr)
        return execution, json.loads(lines[-1])

    def _run_browser_semantic_node(
        self, scenario: str, *, observation_filter: dict[str, str] | None = None,
        drop_stdout_callback: bool = False
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required for the browser helper runtime test")
        fixture_root = Path(
            tempfile.mkdtemp(prefix=".browser-semantic-test-", dir=ROOT)
        )
        self.addCleanup(shutil.rmtree, fixture_root, True)
        helper_path = fixture_root / "browser-semantic-helper.mjs"
        preload_path = fixture_root / "fake-semantic-cdp.mjs"
        request_path = fixture_root / "semantic-request.json"
        import re
        source, count = re.subn(
            r"await import\('/nix/store/[a-z0-9]+-playwright-core-[\d.]+/index\.mjs'\)",
            "globalThis.testPlaywright", workers.BROWSER_SEMANTIC_NODE_SOURCE,
        )
        self.assertEqual(count, 1)
        helper_path.write_text(source, encoding="utf-8")
        preload_path.write_text(
            r"""
const scenario = process.env.GRABOWSKI_TEST_SCENARIO;
if (process.env.GRABOWSKI_TEST_DROP_STDOUT_CALLBACK === '1') {
  // Emulate an open transport after a receipt has been written, but its
  // stdout completion callback was lost. Keep the process alive until exit.
  setInterval(() => {}, 1000);
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = (chunk, ...args) => {
    if (typeof args[args.length - 1] === 'function') args.pop();
    return write(chunk, ...args);
  };
}

const readVisibleTextScenario = scenario.startsWith('read-visible-text');
const enterSelectionScenario = scenario === 'enter-selection-readback';
const largeSelectionScenario = scenario === 'read-large-selection' || scenario === 'scroll-large-selection' || enterSelectionScenario;
let entered = false;
let enterDown = 0;
let enterUp = 0;
let resultReads = 0;
if (enterSelectionScenario) {
  process.on('exit', () => console.error(JSON.stringify({enterDown, enterUp, resultReads})));
}
let frameTreeCalls = 0;
let historyCalls = 0;
let describeCalls = 0;
const activateScenario = scenario.startsWith('activate-');
const readNameFailureScenario = scenario === 'read-name-lookup-failure' || scenario === 'read-name-snapshot-failure';
const readNameFallbackScenario = scenario === 'read-name-fallback' ||
  scenario.startsWith('read-name-duplicate-') || readNameFailureScenario;
const readSensitiveDescendantFallbackScenario = scenario === 'read-sensitive-descendant-fallback';
const readSensitiveRootFallbackScenario = scenario === 'read-sensitive-root-fallback';
const readRoleTokenDescendantFallbackScenario = scenario === 'read-role-token-descendant-fallback';
const readLongRoleTokenFallbackScenario = scenario === 'read-long-role-token-fallback';
const readMeterRoleFallbackScenario = scenario === 'read-meter-role-fallback';
const readHiddenDescendantFallbackScenario = scenario === 'read-hidden-descendant-fallback';
const readCssHiddenFallbackScenario = scenario === 'read-css-hidden-fallback';
const readInheritedContentEditableFallbackScenario = scenario === 'read-inherited-contenteditable-fallback';
const readContentEditableFalseBoundaryScenario = scenario === 'read-contenteditable-false-boundary-fallback';
const readInheritedValueRoleFallbackScenario = scenario === 'read-inherited-value-role-fallback';
const readInheritedValueTagFallbackScenario = scenario === 'read-inherited-value-tag-fallback';
const readAncestorOpacityFallbackScenario = scenario === 'read-ancestor-opacity-fallback';
const readAncestorFilterOpacityFallbackScenario = scenario === 'read-ancestor-filter-opacity-fallback';
const readUrlFilterFallbackScenario = scenario === 'read-url-filter-fallback';
const readAncestorAriaHiddenFallbackScenario = scenario === 'read-ancestor-aria-hidden-fallback';
const readAncestorInertFallbackScenario = scenario === 'read-ancestor-inert-fallback';
const readTextHeavyPageFallbackScenario = scenario === 'read-text-heavy-page-fallback';
const readLongUnrelatedTextFallbackScenario = scenario === 'read-long-unrelated-text-fallback';
const readDesignModeFallbackScenario = scenario === 'read-design-mode-fallback';
const readChildDesignModeFallbackScenario = scenario === 'read-child-design-mode-fallback';
const readTransformZeroFallbackScenario = scenario === 'read-transform-zero-fallback';
const readTransformZeroDescendantFallbackScenario = scenario === 'read-transform-zero-descendant-fallback';
const readOffCanvasFallbackScenario = scenario === 'read-off-canvas-fallback';
const readClipPathFallbackScenario = scenario === 'read-clip-path-fallback';
const readMaskImageFallbackScenario = scenario === 'read-mask-image-fallback';
const readPaintContainmentFallbackScenario = scenario === 'read-paint-containment-fallback';
const readBackfaceHiddenFallbackScenario = scenario === 'read-backface-hidden-fallback';
const readEmbeddingOpacityFallbackScenario = scenario === 'read-embedding-opacity-fallback';
const readOverflowClippedFallbackScenario = scenario === 'read-overflow-clipped-fallback';
const readOverflowContainedFallbackScenario = scenario === 'read-overflow-contained-fallback';
const readTransparentColorFallbackScenario = scenario === 'read-transparent-color-fallback';
const readTransparentFillFallbackScenario = scenario === 'read-transparent-fill-fallback';
const readSvgTextFallbackScenario = scenario === 'read-svg-text-fallback';
const readVisibilityOverrideFallbackScenario = scenario === 'read-visibility-override-fallback';
const readValueRoleFallbackScenario = scenario === 'read-value-role-fallback';
const scrollFallbackRevalidationFailureScenario = scenario === 'scroll-fallback-revalidation-failure';
const activateTarget = 'https://private.invalid/issues';

function makeSemanticSnapshot(spec, child = null) {
  const strings = [];
  const stringIndex = (value) => {
    const text = String(value);
    let index = strings.indexOf(text);
    if (index < 0) { index = strings.length; strings.push(text); }
    return index;
  };
  const makeDocument = (documentSpec, frameName) => {
    if (readVisibleTextScenario) {
      // Real CDP includes an unstyled #document layout row, above HTML elements.
      documentSpec = [
        {parent: -1, backendNodeId: 9000 + documentSpec[0].backendNodeId,
          nodeName: '#document', nodeType: 9, emptyStyle: true},
        ...documentSpec.map((node, i) => ({...node, parent: node.parent + 1,
          emptyStyle: (scenario === 'read-visible-text-empty-element-style' && i === 0) ||
            (scenario === 'read-visible-text-partial' && node.backendNodeId === 102)})),
      ];
    }
    const nodes = {
      parentIndex: [], nodeType: [], nodeName: [], backendNodeId: [], attributes: [],
      contentDocumentIndex: {index: [], value: []},
    };
    const layout = {nodeIndex: [], styles: [], bounds: [], text: []};
    documentSpec.forEach((node, nodeIndex) => {
      nodes.parentIndex.push(node.parent);
      nodes.nodeType.push(node.nodeType || (node.nodeName === '#text' ? 3 : 1));
      nodes.nodeName.push(stringIndex(node.nodeName));
      nodes.backendNodeId.push(node.backendNodeId);
      // Native CDP uses -1 as the empty attribute-value sentinel, not a string.
      nodes.attributes.push((node.attributes || []).map((value, index) =>
        typeof value === 'number' ? value : index % 2 === 1 && value === '' ? -1 : stringIndex(value)));
      if (node.layout === false) return;
      layout.nodeIndex.push(nodeIndex);
      layout.styles.push(node.emptyStyle ? [] : [
        stringIndex(node.visibility || 'visible'),
        stringIndex(node.opacity === undefined ? '1' : node.opacity),
        stringIndex(node.contentVisibility || 'visible'),
        stringIndex(node.filter || 'none'),
        stringIndex(node.clipPath || 'none'),
        stringIndex(node.clip || 'auto'),
        stringIndex(node.overflowX || 'visible'),
        stringIndex(node.overflowY || 'visible'),
        stringIndex(node.color === undefined ? 'rgb(0, 0, 0)' : node.color),
        stringIndex(node.textFillColor === undefined
          ? (node.color === undefined ? 'rgb(0, 0, 0)' : node.color)
          : node.textFillColor),
        stringIndex(node.maskImage || 'none'),
        stringIndex(node.contain || 'none'),
        stringIndex(node.backfaceVisibility || 'visible'),
      ]);
      layout.bounds.push(node.bounds || [10 + nodeIndex, 10 + nodeIndex, 100, 20]);
      layout.text.push(stringIndex(node.layoutText || ''));
    });
    const contentWidth = Math.max(1200, ...layout.bounds.map((box) => Number(box[0]) + Number(box[2])));
    const contentHeight = Math.max(800, ...layout.bounds.map((box) => Number(box[1]) + Number(box[3])));
    const documentURL = stringIndex(scenario === 'read-visible-text-wrong-root'
      ? 'https://other.invalid/' : 'https://before.invalid/messages');
    if (scenario === 'read-visible-text-invalid-layout' && frameName === 'main-frame') {
      layout.nodeIndex[1] = nodes.backendNodeId.length;
    }
    if (frameName === 'main-frame') {
      const duplicateId = {
        'read-name-duplicate-unrelated': 104,
        'read-name-duplicate-target': 101,
        'read-name-duplicate-descendant': 103,
        'read-name-duplicate-ancestor': 100,
        'read-visible-text-duplicate-unrelated': 112,
        'read-visible-text-duplicate-target': 102,
        'read-visible-text-duplicate-ancestor': 101,
      }[scenario];
      if (duplicateId !== undefined) {
        const nodeIndex = nodes.backendNodeId.indexOf(duplicateId);
        const row = layout.nodeIndex.indexOf(nodeIndex);
        if (row < 0) throw new Error('missing duplicate fixture');
        layout.nodeIndex.push(nodeIndex);
        layout.styles.push(layout.styles[row]);
        layout.bounds.push(layout.bounds[row]);
        layout.text.push(stringIndex('ambiguous-' + 'se' + 'cret'));
      }
    }
    const frameId = stringIndex(
      scenario === 'read-visible-text-wrong-frame' && frameName === 'main-frame'
        ? 'foreign-frame' : frameName);
    return {nodes, layout, contentWidth, contentHeight, documentURL, frameId};
  };
  const documents = [makeDocument(spec, 'main-frame')];
  if (child) {
    if (!Number.isInteger(child.ownerNodeIndex) || child.ownerNodeIndex < 0 ||
        child.ownerNodeIndex >= spec.length || !Array.isArray(child.spec)) {
      throw new Error('invalid child semantic snapshot fixture');
    }
    documents[0].nodes.contentDocumentIndex.index.push(child.ownerNodeIndex + (readVisibleTextScenario ? 1 : 0));
    documents[0].nodes.contentDocumentIndex.value.push(1);
    documents.push(makeDocument(child.spec, 'child-frame'));
  }
  return {strings, documents};
}

function fallbackSnapshot() {
  const marker = 'se' + 'cret';
  if (scenario === 'read-visible-text-capped') return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV'},
    ...Array.from({length: 513}, (_, i) => ({
      parent: 0, backendNodeId: 1000 + i, nodeName: '#text', layoutText: 'Visible ' + i,
    })),
  ]);
  if (readVisibleTextScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ({
      'read-visible-text-empty-class': ['class', '', 'data-large', 'x'.repeat(5000), 'role', '', 'aria-hidden', ''],
      'read-visible-text-empty-hidden': ['hidden', ''],
      'read-visible-text-empty-inert': ['inert', ''],
      'read-visible-text-empty-editable': ['contenteditable', ''],
      'read-visible-text-malformed-proof': ['role', -2],
      'read-visible-text-malformed-name': [-1, ''],
      'read-visible-text-duplicate-proof': ['aria-hidden', 'false', 'aria-hidden', 'true'],
    })[scenario] || []},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'Bitte bis Montag anrufen'},
    {parent: 0, backendNodeId: 103, nodeName: 'DIV', attributes: ['hidden', '']},
    {parent: 2, backendNodeId: 104, nodeName: '#text', layoutText: 'hidden-' + marker},
    {parent: 0, backendNodeId: 105, nodeName: 'TEXTAREA'},
    {parent: 4, backendNodeId: 106, nodeName: '#text', layoutText: 'form-' + marker},
    {parent: 0, backendNodeId: 107, nodeName: 'DIV', attributes: ['contenteditable', 'true']},
    {parent: 6, backendNodeId: 108, nodeName: '#text', layoutText: 'draft-' + marker},
    {parent: 0, backendNodeId: 109, nodeName: '#text', layoutText: 'Termin Dienstag ' + 'x'.repeat(200)},
    {parent: 0, backendNodeId: 110, nodeName: '#text', layoutText: 'transparent-' + marker, color: 'transparent'},
    {parent: 0, backendNodeId: 111, nodeName: 'IFRAME'},
    {parent: 0, backendNodeId: 112, nodeName: 'SPAN'},
    {parent: 0, backendNodeId: 113, nodeName: 'svg'},
    {parent: 12, backendNodeId: 114, nodeName: 'text', attributes: ['fill', 'none', 'stroke', 'none']},
    {parent: 13, backendNodeId: 115, nodeName: '#text', layoutText: 'svg-' + marker},
  ], {ownerNodeIndex: 10, spec: [
    {parent: -1, backendNodeId: 201, nodeName: 'DIV'},
    {parent: 0, backendNodeId: 202, nodeName: '#text', layoutText: 'frame-' + marker},
  ]});
  if (readNameFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'MAIN'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', '   ', 'title', '\\t']},
    {parent: 1, backendNodeId: 102, nodeName: 'SPAN'},
    {parent: 2, backendNodeId: 103, nodeName: '#text', layoutText: '  Dismiss   onboarding  ' + 'x'.repeat(200)},
    {parent: 0, backendNodeId: 104, nodeName: 'DIV'},
  ]);
  if (readSensitiveDescendantFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button']},
    {parent: 0, backendNodeId: 102, nodeName: 'TEXTAREA', attributes: ['aria-hidden', 'true']},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'textarea-' + marker},
    {parent: 0, backendNodeId: 104, nodeName: 'DIV', attributes: ['role', 'textbox']},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'aria-' + marker},
    {parent: 0, backendNodeId: 106, nodeName: 'DIV', attributes: ['contenteditable', 'plaintext-only']},
    {parent: 5, backendNodeId: 107, nodeName: '#text', layoutText: 'editable-' + marker},
    {parent: 0, backendNodeId: 108, nodeName: 'SPAN'},
    {parent: 7, backendNodeId: 109, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readSensitiveRootFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button', 'contenteditable', 'plaintext-only']},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'root-' + marker},
  ]);
  if (readRoleTokenDescendantFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button']},
    {parent: 0, backendNodeId: 102, nodeName: 'DIV', attributes: ['role', 'future-widget textbox']},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'token-' + marker},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN'},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'Proceed'},
  ]);
  if (readLongRoleTokenFallbackScenario) {
    const longRole = Array.from({length: 45}, (_, index) => 'future' + index).join(' ') + ' textbox';
    return makeSemanticSnapshot([
      {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button']},
      {parent: 0, backendNodeId: 102, nodeName: 'DIV', attributes: ['role', longRole]},
      {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'long-role-' + marker},
      {parent: 0, backendNodeId: 104, nodeName: 'SPAN'},
      {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'Proceed'},
    ]);
  }
  if (readMeterRoleFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button']},
    {parent: 0, backendNodeId: 102, nodeName: 'DIV', attributes: ['role', 'meter']},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: '73 percent'},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN'},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readHiddenDescendantFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON'},
    {parent: 0, backendNodeId: 102, nodeName: 'SPAN', attributes: ['hidden', '']},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'hidden-' + marker},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN', attributes: ['aria-hidden', 'true']},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'aria-hidden-' + marker},
    {parent: 0, backendNodeId: 106, nodeName: 'SPAN', attributes: ['inert', '']},
    {parent: 5, backendNodeId: 107, nodeName: '#text', layoutText: 'inert-' + marker},
    {parent: 0, backendNodeId: 108, nodeName: 'SPAN'},
    {parent: 7, backendNodeId: 109, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readCssHiddenFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON'},
    {parent: 0, backendNodeId: 102, nodeName: 'SPAN', attributes: ['class', 'collapsed-by-sheet'], layout: false},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'display-' + marker, layout: false},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN', visibility: 'hidden'},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'visibility-' + marker, visibility: 'hidden'},
    {parent: 0, backendNodeId: 106, nodeName: 'SPAN', opacity: '0'},
    {parent: 5, backendNodeId: 107, nodeName: '#text', layoutText: 'opacity-' + marker},
    {parent: 0, backendNodeId: 108, nodeName: 'SPAN', contentVisibility: 'hidden'},
    {parent: 7, backendNodeId: 109, nodeName: '#text', layoutText: 'content-' + marker},
    {parent: 0, backendNodeId: 110, nodeName: 'SPAN'},
    {parent: 9, backendNodeId: 111, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readInheritedContentEditableFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', attributes: ['contenteditable', '']},
    {parent: 0, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button', 'aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'inherited-' + marker},
  ]);
  if (readContentEditableFalseBoundaryScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', attributes: ['contenteditable', '']},
    {parent: 0, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button', 'contenteditable', 'false']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readInheritedValueRoleFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', attributes: ['role', 'textbox']},
    {parent: 0, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button', 'aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'role-' + marker},
  ]);
  if (readInheritedValueTagFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'TEXTAREA'},
    {parent: 0, backendNodeId: 101, nodeName: 'DIV', attributes: ['role', 'button', 'aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'tag-' + marker},
  ]);
  if (readAncestorOpacityFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', opacity: '0'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'ancestor-opacity-' + marker},
  ]);
  if (readAncestorFilterOpacityFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', filter: 'blur(1px) opacity(0%)'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'ancestor-filter-' + marker},
  ]);
  if (readUrlFilterFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', filter: 'url("#hide-text")'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'url-filter-' + marker},
  ]);
  if (readAncestorAriaHiddenFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', attributes: ['aria-hidden', 'true']},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'ancestor-aria-' + marker},
  ]);
  if (readAncestorInertFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', attributes: ['inert', '']},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'ancestor-inert-' + marker},
  ]);
  if (readTextHeavyPageFallbackScenario) {
    const spec = [{parent: -1, backendNodeId: 100, nodeName: 'DIV'}];
    for (let index = 0; index < 520; index += 1) {
      const spanIndex = spec.length;
      spec.push({parent: 0, backendNodeId: 1000 + (index * 2), nodeName: 'SPAN'});
      spec.push({
        parent: spanIndex,
        backendNodeId: 1001 + (index * 2),
        nodeName: '#text',
        layoutText: 'outside-' + index,
      });
    }
    const targetIndex = spec.length;
    spec.push({parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']});
    spec.push({parent: targetIndex, backendNodeId: 102, nodeName: '#text', layoutText: 'Continue'});
    return makeSemanticSnapshot(spec);
  }
  if (readLongUnrelatedTextFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV'},
    {parent: 0, backendNodeId: 200, nodeName: 'SPAN'},
    {parent: 1, backendNodeId: 201, nodeName: '#text', layoutText: 'x'.repeat(5000)},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 3, backendNodeId: 102, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readTransformZeroFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'collapsed-' + marker, bounds: [49.328125, 18.5, 0.015625, 0]},
  ]);
  if (readTransformZeroDescendantFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 0, backendNodeId: 102, nodeName: 'SPAN'},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'collapsed-' + marker, bounds: [49.328125, 18.5, 0.015625, 0]},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN'},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'Continue', bounds: [60, 18, 55, 15]},
  ]);
  if (readOffCanvasFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 0, backendNodeId: 102, nodeName: 'SPAN'},
    {parent: 1, backendNodeId: 103, nodeName: '#text', layoutText: 'off-canvas-' + marker, bounds: [-10000, 20, 90, 20]},
    {parent: 0, backendNodeId: 104, nodeName: 'SPAN'},
    {parent: 3, backendNodeId: 105, nodeName: '#text', layoutText: 'Continue', bounds: [60, 18, 55, 15]},
  ]);
  if (readClipPathFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], clipPath: 'inset(100%)'},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'clipped-' + marker, clipPath: 'inset(100%)'},
  ]);
  if (readMaskImageFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], maskImage: 'linear-gradient(transparent, transparent)'},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'masked-' + marker},
  ]);
  if (readPaintContainmentFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', contain: 'paint', bounds: [10, 10, 40, 40]},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], bounds: [80, 10, 80, 30]},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'paint-contained-' + marker, bounds: [90, 15, 60, 20]},
  ]);
  if (readBackfaceHiddenFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], backfaceVisibility: 'hidden', bounds: [10, 10, 100, 30]},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'backface-' + marker, bounds: [20, 15, 70, 20]},
  ]);
  if (readEmbeddingOpacityFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 200, nodeName: 'DIV', opacity: '0'},
    {parent: 0, backendNodeId: 201, nodeName: 'IFRAME'},
  ], {ownerNodeIndex: 1, spec: [
    {parent: -1, backendNodeId: 300, nodeName: 'HTML'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'embedded-' + marker},
  ]});
  if (readOverflowClippedFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', overflowX: 'hidden', overflowY: 'hidden', bounds: [10, 10, 0, 0]},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], bounds: [10, 10, 80, 30]},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'overflow-' + marker, bounds: [18, 13, 60, 20]},
  ]);
  if (readOverflowContainedFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', overflowX: 'hidden', overflowY: 'hidden', bounds: [10, 10, 120, 50]},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], bounds: [20, 15, 80, 30]},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'Continue', bounds: [28, 18, 55, 20]},
  ]);
  if (readTransparentColorFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], color: 'rgba(0, 0, 0, 0)'},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'color-' + marker, color: 'rgba(0, 0, 0, 0)'},
  ]);
  if (readTransparentFillFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], textFillColor: 'rgba(0, 0, 0, 0)'},
    {parent: 0, backendNodeId: 102, nodeName: '#text', layoutText: 'fill-' + marker, textFillColor: 'rgba(0, 0, 0, 0)'},
  ]);
  if (readSvgTextFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 0, backendNodeId: 102, nodeName: 'svg'},
    {parent: 1, backendNodeId: 103, nodeName: 'text'},
    {parent: 2, backendNodeId: 104, nodeName: '#text', layoutText: 'svg-' + marker},
    {parent: 0, backendNodeId: 105, nodeName: 'SPAN'},
    {parent: 4, backendNodeId: 106, nodeName: '#text', layoutText: 'Continue'},
  ]);
  if (readVisibilityOverrideFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'DIV', visibility: 'hidden'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' '], visibility: 'visible'},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'Continue', visibility: 'visible'},
  ]);
  if (readDesignModeFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'HTML'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'design-mode-' + marker},
  ]);
  if (readChildDesignModeFallbackScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 100, nodeName: 'HTML'},
    {parent: 0, backendNodeId: 101, nodeName: 'BUTTON', attributes: ['aria-label', ' ']},
    {parent: 1, backendNodeId: 102, nodeName: '#text', layoutText: 'child-design-mode-' + marker},
  ]);
  if (scrollFallbackRevalidationFailureScenario) return makeSemanticSnapshot([
    {parent: -1, backendNodeId: 101, nodeName: 'BUTTON'},
  ]);
  return null;
}

import {EventEmitter} from 'node:events';
class FakeSession extends EventEmitter {
  send(method, params) {
    return new Promise((resolve, reject) => {
      const request = {method, params};
      const reply = (result = {}) => resolve(result);
      const fail = () => reject(new Error('protocol'));
      const emit = (method, params = {}) => this.emit(method, params);
    switch (request.method) {
      case 'Target.getTargetInfo':
        reply({targetInfo:{type:'page',targetId:scenario==='read-swapped-page'?'2':'1'}});
        return;
      case 'Runtime.enable':
      case 'Page.enable':
      case 'DOM.enable':
      case 'Accessibility.enable':
        reply();
        return;
      case 'Page.getFrameTree': {
        frameTreeCalls += 1;
        if (scenario === 'readback-failure' && frameTreeCalls > 1) {
          fail();
          return;
        }
        const after = frameTreeCalls > 1;
        const loaderId = ['correlated-new-document', 'activate-correlated-new-document'].includes(scenario) && after
          ? 'loader-after' : 'loader-before';
        const frameTree = {frame: {id: 'main-frame', loaderId}};
        if (readChildDesignModeFallbackScenario || readEmbeddingOpacityFallbackScenario || readVisibleTextScenario) {
          frameTree.childFrames = [{frame: {id: 'child-frame', loaderId: 'child-loader'}}];
        }
        reply({frameTree});
        return;
      }
      case 'Page.createIsolatedWorld': {
        const params = request.params || {};
        const validFrame = params.frameId === 'main-frame' ||
          ((readChildDesignModeFallbackScenario || readEmbeddingOpacityFallbackScenario || readVisibleTextScenario) && params.frameId === 'child-frame');
        if (!validFrame || params.worldName !== 'grabowski-semantic-design-mode-v1' ||
            params.grantUniveralAccess !== false ||
            (scenario === 'read-visible-text-child-unavailable' && params.frameId === 'child-frame')) {
          fail();
          return;
        }
        reply({executionContextId: params.frameId === 'child-frame' ? 902 : 901});
        return;
      }
      case 'Page.getNavigationHistory': {
        historyCalls += 1;
        const after = historyCalls > 1;
        const entryId = (scenario === 'correlated-same-document' || scenario === 'read-visible-text-navigation-drift') && after ? 8 : 7;
        reply({currentIndex: 0, entries: [{id: entryId, url: 'about:blank'}]});
        return;
      }
      case 'Runtime.evaluate': {
        if (request.params && request.params.expression === 'document.designMode') {
          const contextId = request.params.contextId;
          if (contextId !== 901 && contextId !== 902) {
            fail();
            return;
          }
          const enabled = readDesignModeFallbackScenario ||
            (readChildDesignModeFallbackScenario && contextId === 902) ||
            (scenario === 'read-visible-text-root-editable' && contextId === 901);
          reply({result: {value: enabled ? 'on' : 'off'}});
          return;
        }
        const title = scenario === 'stale-before-navigate' ? 'Drifted' : 'Before';
        reply({result: {value: {
          origin: 'https://before.invalid', ready_state: 'complete', title,
        }}});
        return;
      }
      case 'Accessibility.getFullAXTree':
        if (scenario === 'read-visible-text-ax-unavailable') {
          fail();
          return;
        }
        if (readVisibleTextScenario) {
          reply({nodes: [102, 104, 106, 108, 109, 110, 112, 115, 202].map(id => ({
            backendDOMNodeId: id, ignored: false, role: {value: 'StaticText'},
            name: {value: 'untrusted-AX-name-secret'}, value: {value: 'AX-value-secret'},
          }))});
          return;
        }
        if (largeSelectionScenario) {
          const ax = (id, role, name, extra = {}) => ({
            backendDOMNodeId: id, ignored: false, role: {value: role},
            name: {value: name}, ...extra,
          });
          if (enterSelectionScenario) {
            if (entered) resultReads += 1;
            reply({nodes: [
              ax(301, 'searchbox', 'Quellen durchsuchen'),
              ...(entered ? [ax(302, 'link', 'Quellen Ergebnis')] : []),
            ]});
            return;
          }
          reply({nodes: [
            ...Array.from({length: 100}, (_, i) => ax(i + 1, 'heading', 'Heading ' + i)),
            ...Array.from({length: 100}, (_, i) => ax(i + 101, 'link', 'Unrelated ' + i)),
            ax(301, 'searchbox', 'Quellen durchsuchen', {value: {value: 'credential-value-must-not-leak'}}),
            ax(302, 'link', 'Titan in Benin'),
            ax(303, 'link', 'Titan hidden', {ignored: true}),
            ax(304, 'link', 'Other', {value: {value: 'Titan secret-value'}}),
          ]});
          return;
        }
        reply({nodes: [{
          backendDOMNodeId: 101,
          ignored: false,
          role: {value: readValueRoleFallbackScenario ? 'textbox' : (activateScenario ? 'link' : 'button')},
          name: {value: (readNameFallbackScenario || readSensitiveDescendantFallbackScenario || readSensitiveRootFallbackScenario || readRoleTokenDescendantFallbackScenario || readLongRoleTokenFallbackScenario || readMeterRoleFallbackScenario || readHiddenDescendantFallbackScenario || readCssHiddenFallbackScenario || readInheritedContentEditableFallbackScenario || readContentEditableFalseBoundaryScenario || readInheritedValueRoleFallbackScenario || readInheritedValueTagFallbackScenario || readAncestorOpacityFallbackScenario || readAncestorFilterOpacityFallbackScenario || readUrlFilterFallbackScenario || readAncestorAriaHiddenFallbackScenario || readAncestorInertFallbackScenario || readTextHeavyPageFallbackScenario || readLongUnrelatedTextFallbackScenario || readTransformZeroFallbackScenario || readTransformZeroDescendantFallbackScenario || readOffCanvasFallbackScenario || readClipPathFallbackScenario || readMaskImageFallbackScenario || readPaintContainmentFallbackScenario || readBackfaceHiddenFallbackScenario || readEmbeddingOpacityFallbackScenario || readOverflowClippedFallbackScenario || readOverflowContainedFallbackScenario || readTransparentColorFallbackScenario || readTransparentFillFallbackScenario || readSvgTextFallbackScenario || readVisibilityOverrideFallbackScenario || readDesignModeFallbackScenario || readChildDesignModeFallbackScenario || readValueRoleFallbackScenario || scrollFallbackRevalidationFailureScenario) ? '' : (activateScenario ? 'Issues' : 'Target')},
        }]});
        return;
      case 'Accessibility.getPartialAXTree':
        if (largeSelectionScenario) {
          reply({nodes: [{backendDOMNodeId: 301, ignored: false,
            role: {value: 'searchbox'}, name: {value: 'Quellen durchsuchen'}}]});
          return;
        }
        reply({nodes: [{
          backendDOMNodeId: 101,
          ignored: false,
          role: {value: scrollFallbackRevalidationFailureScenario ? 'button' : 'link'},
          name: {value: scrollFallbackRevalidationFailureScenario ? '' : 'Issues'},
        }]});
        return;
      case 'DOM.resolveNode':
        reply({object: {objectId: 'link-object'}});
        return;
      case 'Runtime.callFunctionOn':
        if (largeSelectionScenario) {
          reply({result: {value: true}});
          return;
        }
        if (readNameFallbackScenario || readSensitiveDescendantFallbackScenario || readSensitiveRootFallbackScenario || readRoleTokenDescendantFallbackScenario || readLongRoleTokenFallbackScenario || readMeterRoleFallbackScenario || readHiddenDescendantFallbackScenario || readCssHiddenFallbackScenario || readInheritedContentEditableFallbackScenario || readContentEditableFalseBoundaryScenario || readInheritedValueRoleFallbackScenario || readInheritedValueTagFallbackScenario || readAncestorOpacityFallbackScenario || readAncestorFilterOpacityFallbackScenario || readUrlFilterFallbackScenario || readAncestorAriaHiddenFallbackScenario || readAncestorInertFallbackScenario || readTextHeavyPageFallbackScenario || readLongUnrelatedTextFallbackScenario || readTransformZeroFallbackScenario || readTransformZeroDescendantFallbackScenario || readOffCanvasFallbackScenario || readClipPathFallbackScenario || readMaskImageFallbackScenario || readPaintContainmentFallbackScenario || readBackfaceHiddenFallbackScenario || readEmbeddingOpacityFallbackScenario || readOverflowClippedFallbackScenario || readOverflowContainedFallbackScenario || readTransparentColorFallbackScenario || readTransparentFillFallbackScenario || readSvgTextFallbackScenario || readVisibilityOverrideFallbackScenario || readDesignModeFallbackScenario || readChildDesignModeFallbackScenario || readValueRoleFallbackScenario || scrollFallbackRevalidationFailureScenario) {
          fail();
          return;
        }
        reply({result: {value: null}});
        return;
      case 'Runtime.releaseObject':
        reply();
        return;
      case 'DOM.getDocument':
        reply({root: {
          baseURL: 'https://before.invalid/repository/',
          documentURL: 'https://before.invalid/repository/',
        }});
        return;
      case 'DOMSnapshot.captureSnapshot': {
        const expectedStyles = ['visibility', 'opacity', 'content-visibility', 'filter', 'clip-path', 'clip', 'overflow-x', 'overflow-y', 'color', '-webkit-text-fill-color', 'mask-image', 'contain', 'backface-visibility'];
        if (JSON.stringify(request.params && request.params.computedStyles) !== JSON.stringify(expectedStyles) ||
            request.params.includePaintOrder !== false || request.params.includeDOMRects !== false) {
          fail();
          return;
        }
        if (scenario === 'read-name-snapshot-failure') {
          fail();
          return;
        }
        const snapshot = fallbackSnapshot();
        if (!snapshot) {
          fail();
          return;
        }
        reply(snapshot);
        return;
      }
      case 'DOM.describeNode': {
        if (!request.params || request.params.depth !== 0 || request.params.pierce !== false) {
          fail();
          return;
        }
        describeCalls += 1;
        if (largeSelectionScenario) {
          reply({node: {backendNodeId: request.params.backendNodeId,
            nodeType: 1, localName: 'a', nodeName: 'A',
            attributes: ['href', '/research/titan/']}});
          return;
        }
        if (readNameFallbackScenario) {
          if (scenario === 'read-name-lookup-failure') {
            fail();
            return;
          }
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'button',
            nodeName: 'BUTTON',
            attributes: ['aria-label', '   ', 'title', '\t'],
            children: [{
              backendNodeId: 102,
              nodeType: 1,
              localName: 'span',
              nodeName: 'SPAN',
              attributes: [],
              children: [{
                backendNodeId: 103,
                nodeType: 3,
                localName: '',
                nodeName: '#text',
                nodeValue: '  Dismiss   onboarding  ' + 'x'.repeat(200),
              }],
            }],
          }});
          return;
        }
        if (readSensitiveDescendantFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button'],
            children: [
              {
                backendNodeId: 102,
                nodeType: 1,
                localName: 'textarea',
                nodeName: 'TEXTAREA',
                attributes: ['aria-hidden', 'true'],
                children: [{backendNodeId: 103, nodeType: 3, nodeName: '#text', nodeValue: 'textarea-secret'}],
              },
              {
                backendNodeId: 104,
                nodeType: 1,
                localName: 'div',
                nodeName: 'DIV',
                attributes: ['role', 'textbox'],
                children: [{backendNodeId: 105, nodeType: 3, nodeName: '#text', nodeValue: 'aria-secret'}],
              },
              {
                backendNodeId: 106,
                nodeType: 1,
                localName: 'div',
                nodeName: 'DIV',
                attributes: ['contenteditable', 'plaintext-only'],
                children: [{backendNodeId: 107, nodeType: 3, nodeName: '#text', nodeValue: 'editable-secret'}],
              },
              {
                backendNodeId: 108,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: [],
                children: [{backendNodeId: 109, nodeType: 3, nodeName: '#text', nodeValue: 'Continue'}],
              },
            ],
          }});
          return;
        }
        if (readSensitiveRootFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button', 'contenteditable', 'plaintext-only'],
            children: [{
              backendNodeId: 102,
              nodeType: 3,
              localName: '',
              nodeName: '#text',
              nodeValue: 'root-secret',
            }],
          }});
          return;
        }
        if (readRoleTokenDescendantFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button'],
            children: [
              {
                backendNodeId: 102,
                nodeType: 1,
                localName: 'div',
                nodeName: 'DIV',
                attributes: ['role', 'future-widget textbox'],
                children: [{backendNodeId: 103, nodeType: 3, nodeName: '#text', nodeValue: 'token-secret'}],
              },
              {
                backendNodeId: 104,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: [],
                children: [{backendNodeId: 105, nodeType: 3, nodeName: '#text', nodeValue: 'Proceed'}],
              },
            ],
          }});
          return;
        }
        if (readLongRoleTokenFallbackScenario) {
          const longRole = Array.from({length: 45}, (_, index) => 'future' + index).join(' ') + ' textbox';
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button'],
            children: [
              {
                backendNodeId: 102,
                nodeType: 1,
                localName: 'div',
                nodeName: 'DIV',
                attributes: ['role', longRole],
                children: [{backendNodeId: 103, nodeType: 3, nodeName: '#text', nodeValue: 'long-role-secret'}],
              },
              {
                backendNodeId: 104,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: [],
                children: [{backendNodeId: 105, nodeType: 3, nodeName: '#text', nodeValue: 'Proceed'}],
              },
            ],
          }});
          return;
        }
        if (readInheritedContentEditableFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button', 'aria-label', ' '],
            children: [{backendNodeId: 102, nodeType: 3, nodeName: '#text', nodeValue: 'inherited-secret'}],
          }});
          return;
        }
        if (readContentEditableFalseBoundaryScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button', 'contenteditable', 'false'],
            children: [{backendNodeId: 102, nodeType: 3, nodeName: '#text', nodeValue: 'Continue'}],
          }});
          return;
        }
        if (readInheritedValueRoleFallbackScenario || readInheritedValueTagFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: ['role', 'button', 'aria-label', ' '],
            children: [{backendNodeId: 102, nodeType: 3, nodeName: '#text', nodeValue: 'ancestor-secret'}],
          }});
          return;
        }
        if (readAncestorOpacityFallbackScenario || readAncestorFilterOpacityFallbackScenario || readUrlFilterFallbackScenario || readAncestorAriaHiddenFallbackScenario || readAncestorInertFallbackScenario || readTextHeavyPageFallbackScenario || readLongUnrelatedTextFallbackScenario || readMeterRoleFallbackScenario || readTransformZeroFallbackScenario || readTransformZeroDescendantFallbackScenario || readOffCanvasFallbackScenario || readClipPathFallbackScenario || readMaskImageFallbackScenario || readPaintContainmentFallbackScenario || readBackfaceHiddenFallbackScenario || readEmbeddingOpacityFallbackScenario || readOverflowClippedFallbackScenario || readOverflowContainedFallbackScenario || readTransparentColorFallbackScenario || readTransparentFillFallbackScenario || readSvgTextFallbackScenario || readVisibilityOverrideFallbackScenario || readDesignModeFallbackScenario || readChildDesignModeFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'button',
            nodeName: 'BUTTON',
            attributes: ['aria-label', ' '],
            children: [{backendNodeId: 102, nodeType: 3, nodeName: '#text', nodeValue: 'Continue'}],
          }});
          return;
        }
        if (readHiddenDescendantFallbackScenario || readCssHiddenFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'button',
            nodeName: 'BUTTON',
            attributes: [],
            children: [
              {
                backendNodeId: 102,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: ['hidden', ''],
                children: [{backendNodeId: 103, nodeType: 3, nodeName: '#text', nodeValue: 'hidden-secret'}],
              },
              {
                backendNodeId: 104,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: ['aria-hidden', 'true'],
                children: [{backendNodeId: 105, nodeType: 3, nodeName: '#text', nodeValue: 'aria-hidden-secret'}],
              },
              {
                backendNodeId: 106,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: ['inert', ''],
                children: [{backendNodeId: 107, nodeType: 3, nodeName: '#text', nodeValue: 'inert-secret'}],
              },
              {
                backendNodeId: 108,
                nodeType: 1,
                localName: 'span',
                nodeName: 'SPAN',
                attributes: [],
                children: [{backendNodeId: 109, nodeType: 3, nodeName: '#text', nodeValue: 'Continue'}],
              },
            ],
          }});
          return;
        }
        if (readValueRoleFallbackScenario) {
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'div',
            nodeName: 'DIV',
            attributes: [],
            children: [{
              backendNodeId: 102,
              nodeType: 3,
              localName: '',
              nodeName: '#text',
              nodeValue: 'secret-value',
            }],
          }});
          return;
        }
        if (scrollFallbackRevalidationFailureScenario) {
          if (describeCalls > 1) {
            fail();
            return;
          }
          reply({node: {
            backendNodeId: 101,
            nodeType: 1,
            localName: 'button',
            nodeName: 'BUTTON',
            attributes: [],
            children: [],
          }});
          return;
        }
        let href = scenario === 'activate-target-drift' && describeCalls > 1
          ? 'https://private.invalid/pulls' : activateTarget;
        if (scenario === 'activate-backslash-target') {
          href = activateTarget + String.fromCharCode(92);
        }
        reply({node: {
          backendNodeId: 101,
          localName: 'a',
          nodeName: 'A',
          attributes: ['href', href],
        }});
        return;
      }
      case 'Input.dispatchKeyEvent': {
        if (!enterSelectionScenario) { reply(); return; }
        const p = request.params;
        if (p.key !== 'Enter' || p.code !== 'Enter' ||
            p.windowsVirtualKeyCode !== 13 || p.nativeVirtualKeyCode !== 13) {
          fail(); return;
        }
        if (p.type === 'keyDown') enterDown += 1;
        else if (p.type === 'keyUp') { enterUp += 1; entered = true; }
        else { fail(); return; }
        reply(); return;
      }
      case 'Page.navigate': {
        if (['stale-before-navigate', 'activate-target-drift', 'activate-backslash-target'].includes(scenario)) {
          throw new Error('Page.navigate must not run after stale revalidation');
        }
        if (scenario === 'transport-loss') {
          connected = false; fail();
          return;
        }
        if (scenario === 'navigation-error') {
          reply({frameId: 'main-frame', errorText: 'ERR_FAILED private-target'});
          return;
        }
        if (['correlated-new-document', 'activate-correlated-new-document'].includes(scenario)) {
          reply({frameId: 'main-frame', loaderId: 'loader-after'});
          return;
        }
        if (scenario === 'correlated-same-document') {
          emit('Page.navigatedWithinDocument', {
            frameId: 'main-frame', url: 'https://private.invalid/#changed',
            navigationType: 'fragment',
          });
          reply({frameId: 'main-frame'});
          return;
        }
        reply({frameId: 'main-frame', loaderId: 'loader-before'});
        return;
      }
      default:
        reply();
    }
    });
  }
}

let connected = true;
const page = {isClosed:()=>!connected};
const context = {
  pages:()=>scenario === 'read-two-pages' ? [page,page] : [page],
  newCDPSession:async()=>new FakeSession(),
};
globalThis.testPlaywright = {chromium:{connectOverCDP:async(url, options)=>{
  if (!options.noDefaults || !url.startsWith('ws://127.0.0.1:9222/devtools/browser/'))
    throw new Error('invalid managed connection');
  return {contexts:()=>[context], isConnected:()=>connected};
}}};
globalThis.fetch = async url => ({
  ok: true,
  json: async () => url.endsWith('/json/version') ? {
    webSocketDebuggerUrl: 'ws://' + (scenario === 'read-remote-browser' ? 'remote.invalid' : '127.0.0.1')
      + ':9222/devtools/browser/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
  } : [{
    type: 'page', id:'1',
    webSocketDebuggerUrl: 'ws://127.0.0.1:9222/devtools/page/1',
  }],
});
""",
            encoding="utf-8",
        )
        read_only = scenario.startswith("read-")
        activate = scenario.startswith("activate-")
        scroll = scenario.startswith("scroll-")
        expected_element = (
            self._semantic_link(
                name="Issues", target="https://private.invalid/issues"
            )
            if activate
            else {
                "backend_node_id": "101",
                "role": "button",
                "name": "" if scroll else "Target",
                "navigation_target_sha256": None,
            }
        )
        request = {
            "schema_version": 1,
            "port": 9222,
            "timeout_ms": 250,
            "op": "read_state" if read_only else ("activate" if activate else ("scroll_into_view" if scroll else "navigate")),
            "expected_state": {
                "origin": "https://before.invalid",
                "ready_state": "complete",
                "title": "Before",
                "main_frame_id": "main-frame",
                "loader_id": "loader-before",
                "navigation_entry_id": "7",
                "elements": [expected_element],
            },
        }
        if observation_filter is not None:
            request["observation_filter"] = observation_filter
            request["expected_state"]["observation_filter"] = observation_filter
        if scenario in ("scroll-large-selection", "enter-selection-readback"):
            expected_element = {
                "backend_node_id": "301", "role": "textbox",
                "name": "Quellen durchsuchen", "navigation_target_sha256": None,
            }
            request["expected_state"]["elements"] = [expected_element]
        if scenario == "enter-selection-readback":
            request["op"] = "press_enter"
            request["expected_element"] = expected_element
        elif activate or scroll:
            request["expected_element"] = expected_element
        elif not read_only:
            request["navigation_target"] = (
                "https://private.invalid/path?secret=value"
            )
        request_path.write_text(
            json.dumps(request),
            encoding="utf-8",
        )
        execution = subprocess.run(
            [node, "--import", str(preload_path), str(helper_path), str(request_path)],
            cwd=fixture_root,
            env={**os.environ, "GRABOWSKI_TEST_SCENARIO": scenario,
                 "GRABOWSKI_TEST_DROP_STDOUT_CALLBACK": "1" if drop_stdout_callback else "0"},
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        lines = [line for line in execution.stdout.splitlines() if line.strip()]
        self.assertTrue(lines, execution.stderr)
        return execution, json.loads(lines[-1])

    def test_browser_launch_is_loopback_only_and_leased(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ) as run:
            started = workers.browser_start(
                str(self.binary), port=9222, args=["--headless=new"], runtime_seconds=60
            )
        worker = started["worker"]
        self.assertEqual(worker["kind"], "browser")
        self.assertEqual(worker["state"], "running")
        self.assertIn("--remote-debugging-address=127.0.0.1", worker["argv"])
        self.assertIn("--remote-debugging-port=9222", worker["argv"])
        self.assertNotIn("--remote-debugging-pipe", worker["argv"])
        record = workers._row(worker["worker_id"])
        config = json.loads(Path(record["config_path"]).read_text(encoding="utf-8"))
        self.assertEqual(config["environment"]["XDG_CONFIG_HOME"], worker["profile_path"])
        launch = run.call_args.args[0]
        descriptions = [item for item in launch if item.startswith("--description=")]
        self.assertEqual(1, len(descriptions))
        self.assertIn("Grabowski browser-worker grabowski-browser-worker-", descriptions[0])
        self.assertIn(" argv=", descriptions[0])
        self.assertNotIn("\n", descriptions[0])
        self.assertIn("--slice=grabowski-workers.slice", launch)
        self.assertEqual(launch.count("--property=LimitCORE=0"), 1)
        self.assertIn("--property=NoNewPrivileges=yes", launch)
        self.assertEqual(
            workers.resources.inspect_resource("port:9222")["owner_id"],
            f"worker:{worker['worker_id']}",
        )

    def test_browser_control_plane_projects_canonical_chrome_without_new_state(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9224, args=["--headless=new"], runtime_seconds=60
            )
        worker = started["worker"]
        control = worker["control_plane"]
        self.assertEqual(control["schema_version"], 1)
        self.assertEqual(control["authority"]["control_plane"], "grabowski")
        self.assertEqual(control["intent"]["effect_class"], "managed-runtime-process")
        self.assertEqual(control["adapter"]["id"], "chrome-cdp")
        self.assertEqual(control["adapter"]["protocol"], "cdp")
        self.assertTrue(control["adapter"]["implemented"])
        self.assertEqual(control["browser"]["family"], "chrome-stable")
        self.assertEqual(control["browser"]["selection_role"], "canonical-operator")
        self.assertEqual(control["endpoint"]["address"], "127.0.0.1")
        self.assertTrue(control["endpoint"]["loopback_only"])
        self.assertEqual(control["profile"]["mode"], "ephemeral")
        self.assertEqual(control["profile"]["scope_kind"], "worker-ephemeral")
        self.assertEqual(
            control["profile"]["identity_sha256"],
            workers._browser_profile_identity(worker["profile_path"]),
        )
        future = control["adapter"]["future_adapters"]
        self.assertEqual(future[0]["id"], "webdriver-bidi")
        self.assertFalse(future[0]["implemented"])

    def test_distinct_ephemeral_profiles_can_run_concurrently(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            first = workers.browser_start(
                str(self.binary), port=9240, runtime_seconds=60
            )["worker"]
            second = workers.browser_start(
                str(self.binary), port=9241, runtime_seconds=60
            )["worker"]
        self.assertNotEqual(first["worker_id"], second["worker_id"])
        self.assertNotEqual(first["profile_path"], second["profile_path"])
        self.assertEqual(first["control_plane"]["profile"]["mode"], "ephemeral")
        self.assertEqual(second["control_plane"]["profile"]["mode"], "ephemeral")
        self.assertEqual(
            workers.resources.inspect_resource(f"browser-profile:{first['profile_path']}")["owner_id"],
            f"worker:{first['worker_id']}",
        )
        self.assertEqual(
            workers.resources.inspect_resource(f"browser-profile:{second['profile_path']}")["owner_id"],
            f"worker:{second['worker_id']}",
        )

    def test_canonical_ephemeral_start_uses_distinct_leased_profiles_and_ports(self) -> None:
        with patch.dict(
            os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(self.binary)}
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ), patch.object(workers.resources.operator, "_require_operator_mutation"):
            first = workers.browser_start(args=["--headless=new"], runtime_seconds=60)["worker"]
            second = workers.browser_start(args=["--headless=new"], runtime_seconds=60)["worker"]
            for worker in (first, second):
                self.assertEqual(Path(worker["executable"]), self.binary.resolve())
                self.assertEqual(worker["control_plane"]["profile"]["mode"], "ephemeral")
                self.assertEqual(worker["control_plane"]["profile"]["scope_kind"], "worker-ephemeral")
                self.assertTrue(worker["control_plane"]["endpoint"]["loopback_only"])
                self.assertEqual(
                    workers.resources.inspect_resource(f"port:{worker['port']}")["owner_id"],
                    f"worker:{worker['worker_id']}",
                )
            self.assertNotEqual(first["port"], second["port"])
            self.assertNotEqual(first["profile_path"], second["profile_path"])

    def test_canonical_ephemeral_start_requires_unique_chrome_and_safe_arguments(self) -> None:
        for declaration in ("", os.pathsep.join([str(self.binary), str(self.binary)])):
            with self.subTest(declaration=declaration), patch.dict(
                os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": declaration}
            ), patch.object(workers, "_browser_start_cdp_worker") as start:
                with self.assertRaisesRegex(PermissionError, "unique explicitly configured"):
                    workers.browser_start()
                start.assert_not_called()
        with patch.dict(
            os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(self.binary)}
        ), patch.object(workers, "_browser_start_cdp_worker") as start:
            with self.assertRaisesRegex(ValueError, "override profile or CDP binding"):
                workers.browser_start(args=["--remote-debugging-address=0.0.0.0"])
            for arguments in (
                {"executable": str(self.binary)},
                {"port": 9243},
                {"persistent_profile": str(self.root / "other")},
                {"chromedriver_executable": str(self.binary)},
            ):
                with self.subTest(arguments=arguments):
                    with self.assertRaisesRegex(ValueError, "provide both executable and port"):
                        workers.browser_start(**arguments)
            start.assert_not_called()

    def test_explicit_browser_start_rejects_unallowlisted_executable_with_guidance(self) -> None:
        with patch.object(
            workers, "_executable", side_effect=PermissionError("not allowlisted")
        ), patch.object(workers, "_browser_start_cdp_worker") as start:
            with self.assertRaisesRegex(PermissionError, "omit.*both executable and port"):
                workers.browser_start(str(self.binary), port=9243)
            start.assert_not_called()

    def test_browser_start_routes_launch_through_adapter_contract(self) -> None:
        with patch.object(
            workers,
            "_browser_adapter_launch_argv",
            wraps=workers._browser_adapter_launch_argv,
        ) as launch_adapter, patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(
                str(self.binary), port=9242, args=["--headless=new"], runtime_seconds=60
            )
        launch_adapter.assert_called_once()
        call = launch_adapter.call_args
        self.assertEqual(call.args[0]["adapter_id"], "chrome-cdp")
        self.assertEqual(call.kwargs["port"], 9242)
        self.assertEqual(
            started["worker"]["control_plane"]["endpoint"],
            {"address": "127.0.0.1", "port": 9242, "loopback_only": True},
        )
        self.assertIn(
            "loopback-debugging",
            started["worker"]["control_plane"]["adapter"]["capabilities"],
        )

    def test_brave_uses_chromium_cdp_fallback_policy(self) -> None:
        brave = self.root / "brave-browser"
        brave.write_text("#!/bin/sh\nexit 0\n")
        brave.chmod(0o755)
        with patch.object(workers, "_executable", return_value=brave.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(brave), port=9227, runtime_seconds=60)
        control = started["worker"]["control_plane"]
        self.assertEqual(control["adapter"]["id"], "chromium-cdp")
        self.assertEqual(control["adapter"]["protocol"], "cdp")
        self.assertEqual(control["browser"]["family"], "brave")
        self.assertEqual(control["browser"]["selection_role"], "fallback-test")

    def test_chrome_for_testing_is_reproducible_test_only(self) -> None:
        policy = workers._browser_adapter_policy(
            "/opt/chrome-for-testing/chrome-linux64/chrome"
        )
        self.assertEqual(policy["family"], "chrome-for-testing")
        self.assertEqual(policy["adapter_id"], "chrome-cdp")
        self.assertEqual(policy["selection_role"], "reproducible-test")

    def test_chrome_channel_detection_ignores_unrelated_ancestor_names(self) -> None:
        for path in (
            "/tmp/random-dev-parent/google-chrome",
            "/usr/bin/google-chrome-stable",
        ):
            with self.subTest(path=path):
                stable = workers._browser_adapter_policy(path)
                self.assertEqual(stable["family"], "chrome-stable")
                self.assertEqual(stable["selection_role"], "canonical-operator")

        for path in (
            "/usr/bin/google-chrome-beta",
            "/usr/bin/google-chrome-unstable",
            "/opt/google/chrome-dev/chrome",
            "/usr/bin/google-chrome-canary",
            "/opt/google/chrome-canary/chrome",
        ):
            with self.subTest(path=path):
                policy = workers._browser_adapter_policy(path)
                self.assertEqual(policy["family"], "chrome-nonstable")
                self.assertEqual(policy["selection_role"], "fallback-test")

        for path in (
            "/usr/bin/google-chrome-nightly",
            "/opt/google/chrome-nightly/chrome",
        ):
            with self.subTest(path=path):
                with self.assertRaisesRegex(
                    ValueError,
                    "unsupported Google Chrome channel",
                ):
                    workers._browser_adapter_policy(path)
                projected = workers._browser_adapter_policy(
                    path,
                    require_supported=False,
                )
                self.assertEqual(projected["family"], "unsupported")
                self.assertEqual(projected["vendor"], "google")
                self.assertFalse(projected["implemented"])

    def test_non_chromium_browser_fails_closed_before_profile_creation(self) -> None:
        firefox = self.root / "firefox"
        firefox.write_text("#!/bin/sh\nexit 0\n")
        firefox.chmod(0o755)
        with patch.object(workers, "_executable", return_value=firefox.resolve()):
            with self.assertRaisesRegex(ValueError, "WebDriver BiDi is not implemented"):
                workers.browser_start(str(firefox), port=9228, runtime_seconds=60)
        self.assertFalse(workers.WORKER_STATE.exists())
        projected = workers._browser_adapter_policy(firefox, require_supported=False)
        self.assertFalse(projected["implemented"])
        self.assertEqual(projected["selection_role"], "unsupported")

    def test_same_persistent_profile_is_exclusive(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        profile = profile_root / "github-auth"
        configured_roots = [str(profile_root)]
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=configured_roots
        ), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            first = workers.browser_start(
                str(self.binary),
                port=9230,
                persistent_profile=str(profile),
                runtime_seconds=60,
            )["worker"]
            with self.assertRaises(workers.resources.ResourceConflict):
                workers.browser_start(
                    str(self.binary),
                    port=9231,
                    persistent_profile=str(profile),
                    runtime_seconds=60,
                )
        profile_key = f"browser-profile:{profile}"
        self.assertEqual(
            workers.resources.inspect_resource(profile_key)["owner_id"],
            f"worker:{first['worker_id']}",
        )
        self.assertIsNone(workers.resources.inspect_resource("port:9231"))
        self.assertEqual(first["control_plane"]["profile"]["mode"], "persistent")
        self.assertEqual(
            first["control_plane"]["profile"]["scope_kind"],
            "explicit-auth-trust-scope",
        )

    def test_distinct_persistent_profiles_can_run_concurrently(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        first_profile = profile_root / "github-auth"
        second_profile = profile_root / "n8n-auth"
        configured_roots = [str(profile_root)]
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=configured_roots
        ), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            first = workers.browser_start(
                str(self.binary),
                port=9232,
                persistent_profile=str(first_profile),
                runtime_seconds=60,
            )["worker"]
            second = workers.browser_start(
                str(self.binary),
                port=9233,
                persistent_profile=str(second_profile),
                runtime_seconds=60,
            )["worker"]
        self.assertNotEqual(first["worker_id"], second["worker_id"])
        self.assertNotEqual(
            first["control_plane"]["profile"]["identity_sha256"],
            second["control_plane"]["profile"]["identity_sha256"],
        )
        self.assertEqual(
            workers.resources.inspect_resource(f"browser-profile:{first_profile}")["owner_id"],
            f"worker:{first['worker_id']}",
        )
        self.assertEqual(
            workers.resources.inspect_resource(f"browser-profile:{second_profile}")["owner_id"],
            f"worker:{second['worker_id']}",
        )

    def test_browser_audit_uses_hashed_profile_identity_only(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9234, runtime_seconds=60)
        worker = started["worker"]
        with patch.object(workers.base, "_append_audit") as append:
            workers._audit("browser-worker-start", started)
        audit = append.call_args.args[0]
        serialized = json.dumps(audit, sort_keys=True)
        self.assertNotIn(worker["profile_path"], serialized)
        control = audit["browser_control_plane"]
        self.assertEqual(control["adapter_id"], "chrome-cdp")
        self.assertEqual(control["protocol"], "cdp")
        self.assertEqual(control["profile_mode"], "ephemeral")
        self.assertEqual(
            control["profile_identity_sha256"],
            worker["control_plane"]["profile"]["identity_sha256"],
        )
        self.assertTrue(control["loopback_only"])

    def test_persistent_profile_ignores_missing_alternative_roots(self) -> None:
        existing_root = self.root / "brave"
        existing_root.mkdir()
        missing_root = self.root / "chromium"
        profile = existing_root / "schauwerk"
        configured_roots = [str(existing_root), str(missing_root)]

        with patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=configured_roots
        ):
            resolved, ephemeral = workers._browser_profile("0" * 20, str(profile))

        self.assertEqual(resolved, profile)
        self.assertTrue(resolved.is_dir())
        self.assertFalse(ephemeral)

    def test_named_operator_profile_uses_managed_root_and_long_bounded_default(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        with patch.object(workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(workers.base, "_profile_values", return_value=[str(managed_root)]), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            worker = workers.browser_start(
                str(self.binary), port=9245, operator_profile="provider-operator"
            )["worker"]
        self.assertEqual(worker["runtime_seconds"], 21600)
        self.assertEqual(Path(worker["profile_path"]).parent, managed_root)
        self.assertEqual(managed_root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(Path(worker["profile_path"]).stat().st_mode & 0o777, 0o700)
        self.assertEqual(worker["control_plane"]["profile"]["scope_kind"], "managed-operator-profile")

    def test_managed_profile_ensure_starts_and_reuses_exact_worker(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        args = ["--app=https://example.test/"]
        active_probe = result(stdout=(
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainCode=0\nExecMainStatus=0\n"
            "RuntimeMaxUSec=6h\nActiveEnterTimestampMonotonic=1000000\n"
            "ActiveExitTimestampMonotonic=0\n"
        ))
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ), patch.dict(
            os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(self.binary)}
        ), patch.object(
            workers.operator, "_run", return_value=active_probe
        ) as run, patch.object(
            workers.resources.operator, "_require_operator_mutation"
        ), patch.object(
            workers, "_browser_cdp_target_health", return_value={"state": "ready"}
        ):
            first = workers.browser_start(operator_profile="test-app", args=args)
            with patch.object(workers, "_browser_cdp_target_health", side_effect=[
                {"state": "starting"}, {"state": "ready"}, {"state": "ready"},
            ]):
                second = workers.browser_start(operator_profile="test-app", args=args)
            self.assertGreater(second["remaining_seconds"], 0)
            self.assertLessEqual(second["remaining_seconds"], first["remaining_seconds"])
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(first["worker"]["worker_id"], second["worker"]["worker_id"])
            self.assertEqual(Path(first["worker"]["executable"]), self.binary.resolve())
            self.assertGreaterEqual(first["worker"]["port"], 1024)
            self.assertIn("--remote-debugging-pipe", first["worker"]["argv"])
            launches = [c.args[0] for c in run.call_args_list if c.args[0][0] == "systemd-run"]
            self.assertEqual(len(launches), 1)
            self.assertIn("--property=KillMode=mixed", launches[0])
            self.assertFalse(any(arg.startswith("--property=ExecStop=") for arg in launches[0]))
            with self.assertRaisesRegex(RuntimeError, "launch identity differs"):
                workers.browser_start(operator_profile="test-app", args=["--app=https://other.test/"])
            with patch.object(
                workers, "_browser_cdp_target_health",
                side_effect=lambda record, require_single=False: {
                    "state": "target_unavailable" if require_single else "ready"
                },
            ):
                with self.assertRaisesRegex(RuntimeError, "not ready"):
                    workers.browser_start(operator_profile="test-app", args=args)

    def test_managed_profile_ensure_resolves_new_generation_after_stop(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        second_binary = self.root / "new-generation" / "google-chrome"
        second_binary.parent.mkdir()
        second_binary.write_text("#!/bin/sh\nexit 0\n")
        second_binary.chmod(0o755)
        args = ["--app=https://example.test/"]
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ), patch.object(workers.resources.operator, "_require_operator_mutation"):
            with patch.dict(os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(self.binary)}):
                first = workers.browser_start(operator_profile="test-app", args=args)["worker"]
            marker = Path(first["profile_path"]) / "synthetic-session-marker"
            marker.write_text("persistent", encoding="utf-8")
            with patch.object(workers.operator, "_run", return_value=inactive_unit_result()), patch.object(
                workers, "_browser_native_listener_closed", return_value=True
            ):
                stopped = workers.worker_stop(first["worker_id"], expected_kind="browser")
            self.assertEqual(stopped["worker"]["state"], "stopped")
            with patch.dict(os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(second_binary)}):
                second = workers.browser_start(operator_profile="test-app", args=args)
            self.assertFalse(second["reused"])
            self.assertNotEqual(first["worker_id"], second["worker"]["worker_id"])
            self.assertEqual(first["profile_path"], second["worker"]["profile_path"])
            self.assertEqual(Path(second["worker"]["executable"]), second_binary.resolve())
            self.assertEqual(marker.read_text(encoding="utf-8"), "persistent")

    def test_managed_profile_ensure_requires_unique_declared_chrome(self) -> None:
        for declaration in ("", os.pathsep.join([str(self.binary), str(self.binary)])):
            with self.subTest(declaration=declaration), patch.dict(
                os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": declaration}
            ), patch.object(
                workers, "_operator_browser_profile_path",
                return_value=self.root / "must-not-start",
            ):
                with self.assertRaisesRegex(PermissionError, "unique explicitly configured"):
                    workers.browser_start(operator_profile="test-app")
        self.assertFalse((self.root / "must-not-start").exists())

    def test_managed_profile_ensure_does_not_replace_active_unleased_worker(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ), patch.dict(
            os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(self.binary)}
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ), patch.object(workers.resources.operator, "_require_operator_mutation"):
            first = workers.browser_start(operator_profile="test-app")["worker"]
            workers.resources.release_resources(
                f"worker:{first['worker_id']}", first["lease_keys"]
            )
            with patch.object(workers, "worker_status", return_value=first):
                with self.assertRaisesRegex(RuntimeError, "lacks a live profile lease"):
                    workers.browser_start(operator_profile="test-app")

    def test_active_managed_profile_blocks_raw_persistent_descendant(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            active = workers.browser_start(
                str(self.binary),
                port=9250,
                operator_profile="provider-operator",
                runtime_seconds=60,
            )["worker"]
            active_profile = Path(active["profile_path"])
            descendant = active_profile / "nested-raw-profile"
            with self.assertRaisesRegex(
                PermissionError,
                "raw persistent_profile may not overlap.*use operator_profile",
            ):
                workers.browser_start(
                    str(self.binary),
                    port=9251,
                    persistent_profile=str(descendant),
                    runtime_seconds=60,
                )
        self.assertFalse(descendant.exists())
        self.assertIsNone(workers.resources.inspect_resource("port:9251"))
        self.assertIsNone(
            workers.resources.inspect_resource(f"browser-profile:{descendant}")
        )

    def test_active_managed_profile_blocks_raw_persistent_parent(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            active = workers.browser_start(
                str(self.binary),
                port=9252,
                operator_profile="provider-operator",
                runtime_seconds=60,
            )["worker"]
            self.assertEqual(Path(active["profile_path"]).parent, managed_root)
            with self.assertRaisesRegex(
                PermissionError,
                "raw persistent_profile may not overlap.*use operator_profile",
            ):
                workers.browser_start(
                    str(self.binary),
                    port=9253,
                    persistent_profile=str(managed_root),
                    runtime_seconds=60,
                )
        self.assertIsNone(workers.resources.inspect_resource("port:9253"))
        self.assertIsNone(
            workers.resources.inspect_resource(f"browser-profile:{managed_root}")
        )

    def test_named_operator_profile_rejects_unconfigured_managed_root(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        another_root = self.root / "another-root"
        another_root.mkdir()
        with patch.object(workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(workers.base, "_profile_values", return_value=[str(another_root)]):
            with self.assertRaisesRegex(PermissionError, "explicitly configured"):
                workers._operator_browser_profile_path("provider-operator")
        self.assertFalse(managed_root.exists())

    def test_named_operator_profile_rejects_missing_or_malformed_roots_cleanly(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        for configured in (None, "not-a-list", [None]):
            with self.subTest(configured=configured), patch.object(
                workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
            ), patch.object(
                workers.base, "_load_policy", return_value={}
            ), patch.object(
                workers.base, "_profile_values", return_value=configured
            ):
                with self.assertRaisesRegex(PermissionError, "explicitly configured"):
                    workers._operator_browser_profile_path("provider-operator")
        self.assertFalse(managed_root.exists())

    def test_operator_profile_rejects_bidi_before_managed_root_creation(self) -> None:
        managed_root = self.root / "managed-browser-profiles"
        with patch.object(
            workers.base, "OPERATOR_BROWSER_PROFILE_ROOT", managed_root
        ), patch.object(
            workers.base, "_load_policy", return_value={}
        ), patch.object(
            workers.base, "_profile_values", return_value=[str(managed_root)]
        ):
            with self.assertRaisesRegex(ValueError, "does not support operator_profile"):
                workers.browser_start(
                    str(self.binary),
                    port=9254,
                    operator_profile="provider-operator",
                    chromedriver_executable="/does/not/exist",
                )
        self.assertFalse(managed_root.exists())

    def test_persistent_profile_outside_allowed_root_remains_blocked(self) -> None:
        allowed_root = self.root / "allowed-browser-profiles"
        allowed_root.mkdir()
        outside = self.root / "outside-profile"
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(allowed_root)]
        ):
            with self.assertRaisesRegex(PermissionError, "outside configured roots"):
                workers._browser_profile("0" * 20, str(outside))
        self.assertFalse(outside.exists())

    def test_persistent_profile_rejects_symlink_components(self) -> None:
        allowed_root = self.root / "allowed-browser-profiles"
        allowed_root.mkdir()
        real_parent = allowed_root / "real"
        real_parent.mkdir()
        alias = allowed_root / "alias"
        alias.symlink_to(real_parent, target_is_directory=True)
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(allowed_root)]
        ):
            with self.assertRaisesRegex(PermissionError, "symlink components"):
                workers._browser_profile("0" * 20, str(alias / "provider"))

    def test_persistent_profile_survives_stop_and_restart(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        profile = profile_root / "provider"
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(profile_root)]
        ), patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ), patch.object(
            workers.resources.operator, "_require_operator_mutation"
        ) as resource_admission:
            first = workers.browser_start(str(self.binary), port=9246, persistent_profile=str(profile), runtime_seconds=60)["worker"]
            marker = profile / "session-state-marker"
            marker.write_text("survives", encoding="utf-8")
            with patch.object(workers.operator, "_run", return_value=inactive_unit_result()), patch.object(
                workers, "_browser_native_listener_closed", return_value=True
            ):
                stopped = workers.worker_stop(first["worker_id"], expected_kind="browser")
            self.assertEqual(stopped["worker"]["state"], "stopped")
            self.assertTrue(profile.is_dir())
            second = workers.browser_start(str(self.binary), port=9247, persistent_profile=str(profile), runtime_seconds=60)["worker"]
        resource_admission.assert_any_call("resource_lease")
        self.assertNotEqual(first["worker_id"], second["worker_id"])
        self.assertEqual(first["profile_path"], second["profile_path"])
        self.assertEqual(marker.read_text(encoding="utf-8"), "survives")

    def test_native_close_pipe_is_bound_to_child_and_nul_framed(self) -> None:
        import time

        child = self.root / "native-close-fixture.py"
        child.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "ready, received = map(Path, sys.argv[1:3])\n"
            "ready.touch()\n"
            "data = b''\n"
            "while not data.endswith(bytes([0])):\n"
            "    block = os.read(3, 4096)\n"
            "    if not block: raise SystemExit(2)\n"
            "    data += block\n"
            "received.write_bytes(data)\n"
            "os.write(4, b'{}' + bytes([0]))\n"
            "raise SystemExit(int(sys.argv[3]))\n",
            encoding="utf-8",
        )
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code):
                ready = self.root / f"ready-{exit_code}"
                received = self.root / f"received-{exit_code}"
                config = self.root / f"native-close-{exit_code}.json"
                config.write_text(json.dumps({
                    "schema_version": 1,
                    "kind": "browser",
                    "argv": [sys.executable, "-B", str(child), str(ready), str(received),
                             str(exit_code), "--remote-debugging-pipe"],
                    "environment": {},
                    "xvfb_argv": None,
                }), encoding="utf-8")
                process = subprocess.Popen(
                    [sys.executable, "-B", str(SRC / "grabowski_worker_process.py"),
                     "--config", str(config)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                try:
                    deadline = time.monotonic() + 5
                    while not ready.exists() and time.monotonic() < deadline:
                        self.assertIsNone(process.poll())
                        time.sleep(0.02)
                    self.assertTrue(ready.exists())
                    process.terminate()
                    _, stderr = process.communicate(timeout=9)
                    self.assertEqual(process.returncode, 0 if exit_code == 0 else 1)
                    self.assertEqual(
                        received.read_bytes(),
                        b'{"id":1,"method":"Browser.close"}' + bytes([0]),
                    )
                    self.assertEqual(b"native browser close not confirmed" in stderr,
                                     exit_code != 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=5)

    def test_deactivating_persistent_browser_keeps_profile_and_port_leases(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        profile = profile_root / "provider"
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(profile_root)]
        ), patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(
                str(self.binary), port=9249, persistent_profile=str(profile), runtime_seconds=60
            )["worker"]
        probe = result(stdout=(
            "LoadState=loaded\nActiveState=deactivating\nSubState=stop-sigterm\n"
            "Result=timeout\nExecMainStatus=0\n"
        ))
        with patch.object(workers.operator, "_run", return_value=probe), patch.object(
            workers, "_browser_cdp_target_health", side_effect=AssertionError("stopping browser must not be used")
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
            with self.assertRaisesRegex(RuntimeError, "is stopping"):
                workers._browser_semantic_preflight(worker["worker_id"])
        self.assertEqual(status["state"], "running")
        self.assertEqual(status["control_plane"]["outcome"]["control_state"], "process_stopping")
        self.assertFalse(status["control_plane"]["outcome"]["recovery"]["profile_reusable"])
        for key in worker["lease_keys"]:
            self.assertEqual(workers.resources.inspect_resource(key)["owner_id"],
                             f"worker:{worker['worker_id']}")
        self.assertTrue(profile.is_dir())
        terminal = inactive_unit_result()
        with patch.object(workers.operator, "_run", return_value=terminal), patch.object(
            workers, "_browser_native_listener_closed", return_value=False
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
            self.assertEqual(status["state"], "running")
            self.assertEqual(status["control_plane"]["outcome"]["control_state"], "process_stopping")
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
            self.assertEqual(stopped["worker"]["state"], "running")
        self.assertIsNotNone(workers.resources.inspect_resource("port:9249"))
        with patch.object(workers.operator, "_run", return_value=terminal), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(status["state"], "completed")
        for key in worker["lease_keys"]:
            self.assertIsNone(workers.resources.inspect_resource(key))
        self.assertTrue(profile.is_dir())

    def test_native_persistent_profile_waits_for_confirmed_terminal_state(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        profile = profile_root / "provider"
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(profile_root)]
        ), patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(
                str(self.binary), port=9249, persistent_profile=str(profile), runtime_seconds=60
            )["worker"]
        # A closed listener does not prove that the profile-owning process
        # has exited. The observation can fail during the browser's final flush.
        terminal = inactive_unit_result()
        probes = (
            result(returncode=1),
            result(stdout="LoadState=loaded\n"),
            {**terminal, "timed_out": True},
            {**terminal, "stdout_truncated": True},
        )
        for probe in probes:
            with self.subTest(probe=probe), patch.object(
                workers.operator, "_run", return_value=probe
            ), patch.object(workers, "_browser_native_listener_closed", return_value=True):
                status = workers.worker_status(worker["worker_id"], expected_kind="browser")
                self.assertEqual(status["state"], "running")
                self.assertEqual(status["control_plane"]["outcome"]["control_state"], "process_stopping")
                with self.assertRaisesRegex(RuntimeError, "is stopping"):
                    workers._browser_semantic_preflight(worker["worker_id"])
                for key in worker["lease_keys"]:
                    self.assertEqual(workers.resources.inspect_resource(key)["owner_id"],
                                     f"worker:{worker['worker_id']}")
        with patch.object(workers.operator, "_run", return_value=terminal), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(status["state"], "completed")
        for key in worker["lease_keys"]:
            self.assertIsNone(workers.resources.inspect_resource(key))
        self.assertTrue(profile.is_dir())

    def test_persistent_profile_survives_runtime_timeout_terminalization(self) -> None:
        profile_root = self.root / "browser-profiles"
        profile_root.mkdir()
        profile = profile_root / "provider-timeout"
        with patch.object(workers.base, "_load_policy", return_value={}), patch.object(
            workers.base, "_profile_values", return_value=[str(profile_root)]
        ), patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(str(self.binary), port=9248, persistent_profile=str(profile), runtime_seconds=60)["worker"]
        marker = profile / "session-state-marker"
        marker.write_text("survives-timeout", encoding="utf-8")
        timeout_probe = result(stdout=(
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            "Result=timeout\nExecMainCode=2\nExecMainStatus=15\n"
            "RuntimeMaxUSec=1min\nActiveEnterTimestampMonotonic=1000000\n"
            "ActiveExitTimestampMonotonic=61000000\n"
        ))
        with patch.object(workers.operator, "_run", return_value=timeout_probe):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(status["state"], "completed")
        self.assertTrue(profile.is_dir())
        self.assertEqual(marker.read_text(encoding="utf-8"), "survives-timeout")

    def test_browser_cdp_target_health_validates_real_target_payloads(self) -> None:
        port = 9255
        record = {
            "kind": "browser",
            "executable": str(self.binary),
            "port": port,
            "argv_json": "[]",
        }

        def probe(payload: bytes, *, status: int = 200) -> dict[str, object]:
            response = Mock()
            response.status = status
            response.read.return_value = payload
            connection = Mock()
            connection.getresponse.return_value = response
            with patch.object(
                workers.http.client, "HTTPConnection", return_value=connection
            ) as constructor:
                outcome = workers._browser_cdp_target_health(record)
            constructor.assert_called_once_with(
                "127.0.0.1",
                port,
                timeout=workers.BROWSER_TARGET_HEALTH_TIMEOUT_SECONDS,
            )
            connection.request.assert_called_once_with("GET", "/json/list")
            connection.close.assert_called_once_with()
            return outcome

        page_one = {
            "type": "page",
            "webSocketDebuggerUrl": f"ws://127.0.0.1:{port}/devtools/page/one",
        }
        page_two = {
            "type": "page",
            "webSocketDebuggerUrl": f"ws://localhost:{port}/devtools/page/two",
        }

        cases = (
            ("zero-pages", json.dumps([]).encode(), 200, "target_unavailable"),
            ("one-page", json.dumps([page_one]).encode(), 200, "ready"),
            ("two-pages", json.dumps([page_one, page_two]).encode(), 200, "ready"),
            ("non-list", json.dumps({"targets": [page_one]}).encode(), 200, "target_unavailable"),
            ("invalid-json", b"{", 200, "target_unavailable"),
            (
                "oversized",
                b"x" * (workers.BROWSER_TARGET_HEALTH_MAX_BYTES + 1),
                200,
                "target_unavailable",
            ),
            ("bad-status", json.dumps([page_one]).encode(), 503, "target_unavailable"),
            (
                "wrong-port",
                json.dumps(
                    [
                        {
                            "type": "page",
                            "webSocketDebuggerUrl": "ws://127.0.0.1:9999/devtools/page/other",
                        }
                    ]
                ).encode(),
                200,
                "target_unavailable",
            ),
        )
        for label, payload, status, expected_state in cases:
            with self.subTest(case=label):
                self.assertEqual(
                    probe(payload, status=status),
                    {"state": expected_state},
                )

    def test_running_worker_without_cdp_target_is_attention_and_recoverable(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(str(self.binary), port=9249, runtime_seconds=60)["worker"]
        active_probe = result(stdout=(
            "LoadState=loaded\nActiveState=active\nSubState=running\n"
            "Result=success\nExecMainStatus=0\n"
        ))
        with patch.object(workers.operator, "_run", return_value=active_probe), patch.object(
            workers, "_browser_cdp_target_health", return_value={"state": "target_unavailable"}
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
            listed = workers.worker_list("browser", limit=20, view="current")
        self.assertEqual(status["state"], "running")
        self.assertEqual(status["control_plane"]["outcome"]["control_state"], "target_unavailable")
        self.assertTrue(status["control_plane"]["outcome"]["recovery"]["required"])
        projected = next(item for item in listed["workers"] if item["worker_id"] == worker["worker_id"])
        self.assertEqual(projected["projection"]["reason"], "browser-target-unavailable")

    def test_browser_args_cannot_override_binding_or_profile(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()):
            for argument in (
                "--remote-debugging-address=0.0.0.0",
                "--remote-debugging-port=9999",
                "--remote-debugging-pipe",
                "--remote-debugging-pipe=true",
                "--user-data-dir=/tmp/x",
            ):
                with self.assertRaises(ValueError):
                    workers.browser_start(str(self.binary), port=9222, args=[argument])

    def _periodic_unit_probe(self, worker, **overrides):
        fields = {
            "Id": worker["unit"], "LoadState": "not-found",
            "ActiveState": "inactive", "SubState": "dead",
            "MainPID": "0", "ControlPID": "0", "ControlGroup": "",
            "TasksCurrent": "[not set]", "Job": "",
            "Result": "success", "ExecMainStatus": "0",
        }
        fields.update(overrides)
        return result(stdout="".join(f"{key}={value}\n" for key, value in fields.items()))

    def test_periodic_worker_terminalization_single_probe_and_retained_evidence(self):
        worker = self._running_browser(port=9461)
        identifier = worker["worker_id"]
        profile = Path(worker["profile_path"])
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)) as run, patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            observed = workers.reconcile_running_workers()
        self.assertEqual(observed["terminalized"], [{"worker_id": identifier, "state": "completed", "settled": True}])
        self.assertEqual(observed["examined"], 1)
        self.assertEqual(run.call_count, 1)
        self.assertIn("--property=MainPID", run.call_args.args[0])
        self.assertFalse(profile.exists())
        self.assertTrue((self.state / "instances" / identifier / "worker.json").is_file())
        for key in worker["lease_keys"]:
            self.assertIsNone(workers.resources.inspect_resource(key))
        with patch.object(workers, "_observe", side_effect=AssertionError("terminal history must not be scanned")):
            self.assertEqual(workers.reconcile_running_workers()["examined"], 0)

    def test_periodic_worker_preserves_unconfirmed_and_live_rows(self):
        worker = self._running_browser(port=9462)
        identifier = worker["worker_id"]
        original = workers._row(identifier)
        terminal = self._periodic_unit_probe(worker)
        probes = [
            result(returncode=1), result(stdout="LoadState=loaded\n"),
            {**terminal, "timed_out": True}, {**terminal, "stdout_truncated": True},
            {**terminal, "stderr_truncated": True},
            {**terminal, "stdout": terminal["stdout"] + "ActiveState=inactive\n"},
            {**terminal, "stdout": terminal["stdout"].replace("Id=" + worker["unit"], "Id=other.service")},
            self._periodic_unit_probe(worker, MainPID="123"),
            self._periodic_unit_probe(worker, ControlPID="123"),
            self._periodic_unit_probe(worker, Job="77"),
            self._periodic_unit_probe(worker, ControlGroup="/user.slice/worker", TasksCurrent="[not set]"),
            self._periodic_unit_probe(worker, TasksCurrent="1"),
            self._periodic_unit_probe(worker, LoadState="loaded", ActiveState="deactivating", SubState="stop-sigterm"),
            self._periodic_unit_probe(worker, LoadState="loaded", ActiveState="active", SubState="running", MainPID="123"),
        ]
        for probe in probes:
            with self.subTest(probe=probe), patch.object(workers.operator, "_run", return_value=probe) as run, patch.object(
                workers, "_browser_native_listener_closed", return_value=True
            ), patch.object(workers, "_browser_cdp_target_health", side_effect=AssertionError("periodic path must not use browser")):
                observed = workers.reconcile_running_workers()
            self.assertEqual(run.call_count, 1)
            self.assertFalse(observed["terminalized"], observed)
            self.assertFalse(observed["errors"], observed)
            self.assertEqual(observed["deferred"], [{"worker_id": identifier, "reason": "not-confirmed-terminal"}])
            self.assertEqual(workers._row(identifier), original)
            self.assertTrue(Path(worker["profile_path"]).is_dir())
            for key in worker["lease_keys"]:
                self.assertEqual(workers.resources.inspect_resource(key)["owner_id"], f"worker:{identifier}")

    def test_periodic_worker_failed_unit_reuses_observation_for_exact_reset(self):
        worker = self._running_browser(port=9465)
        probe = self._periodic_unit_probe(
            worker, LoadState="loaded", ActiveState="failed", SubState="failed",
            Result="exit-code", ExecMainStatus="1", TasksCurrent="0",
        )
        with patch.object(workers.operator, "_run", side_effect=[probe, result()]) as run, patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            observed = workers.reconcile_running_workers()
        self.assertEqual(observed["terminalized"], [{"worker_id": worker["worker_id"], "state": "failed", "settled": True}])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[1].args[0], ["systemctl", "--user", "reset-failed", worker["unit"]])
        self.assertFalse(Path(worker["profile_path"]).exists())

    def test_periodic_worker_failed_unit_evidence_survives_reset_interruption(self):
        worker = self._running_browser(port=9469)
        identifier = worker["worker_id"]
        probe = self._periodic_unit_probe(
            worker, LoadState="loaded", ActiveState="failed", SubState="failed",
            Result="exit-code", ExecMainStatus="1", TasksCurrent="0",
        )
        with patch.object(workers.operator, "_run", return_value=probe), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers, "_reset_failed_unit", side_effect=RuntimeError("interrupted reset")):
            observed = workers.reconcile_running_workers()
        self.assertEqual(observed["errors"], [{"worker_id": identifier, "error_class": "RuntimeError"}])
        record = workers._row(identifier)
        stored = json.loads(record["last_observation_json"])
        self.assertEqual(record["state"], "failed")
        self.assertEqual(stored["properties"]["ActiveState"], "failed")
        self.assertTrue(workers._terminalization_core_complete(stored["terminalization"]))
        self.assertTrue(workers._terminalization_action_required(stored))
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers, "_release", side_effect=AssertionError("already released")), patch.object(
            workers, "_cleanup", side_effect=AssertionError("already cleaned")
        ), patch.object(workers, "_reset_failed_unit", side_effect=AssertionError("already absent")):
            retried = workers.reconcile_running_workers()
        self.assertEqual(retried["terminalized"], [{"worker_id": identifier, "state": "failed", "settled": True}])
        stored = json.loads(workers._row(identifier)["last_observation_json"])
        self.assertEqual(stored["prior_observation"]["properties"]["ActiveState"], "failed")
        self.assertTrue(workers._terminalization_settled(stored))
        self.assertEqual(workers.reconcile_running_workers()["examined"], 0)

    def test_manual_worker_ambiguous_probe_cannot_release_profile(self):
        worker = self._running_browser(port=9466)
        identifier = worker["worker_id"]
        with patch.object(workers, "_browser_native_close", return_value=False), patch.object(
            workers.operator, "_run", return_value=result(returncode=1)
        ), patch.object(workers, "_release") as release, patch.object(workers, "_cleanup") as cleanup:
            status = workers.worker_status(identifier)
        release.assert_not_called()
        cleanup.assert_not_called()
        self.assertEqual(status["state"], "running")
        self.assertTrue(status["last_observation"]["terminal_observation_unconfirmed"])
        self.assertEqual(status["control_plane"]["outcome"]["control_state"], "process_stopping")
        self.assertTrue(Path(worker["profile_path"]).is_dir())

    def test_periodic_worker_native_listener_must_be_closed(self):
        worker = self._running_browser(port=9463)
        identifier = worker["worker_id"]
        # Use the actual native-close classification even with the test executable.
        with patch.object(workers, "_browser_native_close", return_value=True), patch.object(
            workers, "_browser_native_listener_closed", return_value=False
        ), patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)):
            self.assertFalse(workers.reconcile_running_workers()["terminalized"])
        self.assertEqual(workers._row(identifier)["state"], "running")
        self.assertTrue(Path(worker["profile_path"]).is_dir())

    def test_periodic_worker_launch_and_concurrent_lifecycle_are_excluded(self):
        worker = self._running_browser(port=9464)
        identifier = worker["worker_id"]
        with workers._worker_lifecycle(identifier), patch.object(
            workers, "_observe", side_effect=AssertionError("busy worker must not be observed")
        ):
            observed = workers.reconcile_running_workers()
            self.assertEqual(observed["deferred"], [{"worker_id": identifier, "reason": "lifecycle-busy"}])
            with self.assertRaises(BlockingIOError):
                workers.worker_status(identifier)
            with self.assertRaises(BlockingIOError):
                workers.worker_stop(identifier)
        workers._update(identifier, "launching")
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers.operator, "_run_mutating_user_systemd_unit", side_effect=AssertionError("unconfirmed launch must not be stopped")):
            observed = workers.reconcile_running_workers()
            self.assertEqual(observed["deferred"], [{"worker_id": identifier, "reason": "launch-unconfirmed"}])
            self.assertEqual(workers.worker_status(identifier)["state"], "launching")
            with self.assertRaisesRegex(RuntimeError, "launch is not settled"):
                workers.worker_stop(identifier)
        self.assertTrue(Path(worker["profile_path"]).is_dir())

    def test_periodic_worker_orphaned_launch_recovers_positive_native_unit(self):
        worker = self._running_browser(port=9482)
        identifier = worker["worker_id"]
        workers._update(identifier, "launching")
        active = self._periodic_unit_probe(
            worker, LoadState="loaded", ActiveState="active", SubState="running", MainPID="123",
        )
        with patch.object(workers.operator, "_run", return_value=active), patch.object(
            workers, "_browser_cdp_target_health", side_effect=AssertionError("periodic path must not use browser")
        ):
            recovered = workers.reconcile_running_workers()
        self.assertEqual(recovered["deferred"], [{"worker_id": identifier, "reason": "launch-recovered"}])
        self.assertEqual(workers._row(identifier)["state"], "running")
        self.assertTrue(Path(worker["profile_path"]).is_dir())
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            self.assertEqual(workers.reconcile_running_workers()["terminalized"],
                             [{"worker_id": identifier, "state": "completed", "settled": True}])

    def test_orphaned_launch_can_be_stopped_under_existing_lifecycle_lock(self):
        worker = self._running_browser(port=9483)
        identifier = worker["worker_id"]
        workers._update(identifier, "launching")
        active = self._periodic_unit_probe(
            worker, LoadState="loaded", ActiveState="active", SubState="running", MainPID="123",
        )
        absent = self._periodic_unit_probe(worker)
        with patch.object(workers.operator, "_run", side_effect=[active, absent, absent]), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers.operator, "_run_mutating_user_systemd_unit", return_value=result()) as stop:
            stopped = workers.worker_stop(identifier)
        self.assertEqual(stopped["worker"]["state"], "stopped")
        self.assertEqual(stop.call_args.args, (worker["unit"], "stop"))
        self.assertFalse(Path(worker["profile_path"]).exists())

    def test_periodic_worker_retries_partial_terminal_receipt(self):
        worker = self._running_browser(port=9484)
        identifier = worker["worker_id"]
        probe = self._periodic_unit_probe(worker)
        with patch.object(workers.operator, "_run", return_value=probe), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers, "_cleanup", return_value={"status": "partial"}):
            first = workers.reconcile_running_workers()
        self.assertEqual(first["terminalized"], [{"worker_id": identifier, "state": "completed", "settled": False}])
        self.assertTrue(Path(worker["profile_path"]).exists())
        with patch.object(workers.operator, "_run", return_value=probe), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            second = workers.reconcile_running_workers()
        self.assertEqual(second["terminalized"], [{"worker_id": identifier, "state": "completed", "settled": True}])
        self.assertFalse(Path(worker["profile_path"]).exists())
        self.assertEqual(workers.reconcile_running_workers()["examined"], 0)

    def test_worker_lifecycle_independent_instances_and_missing_inode_exclusion(self):
        first = self._running_browser(port=9467)
        second = self._running_browser(port=9468)
        first_id, second_id = first["worker_id"], second["worker_id"]
        with workers._worker_lifecycle(first_id):
            with workers._worker_lifecycle(second_id):
                pass
            shutil.rmtree(self.state / "instances" / first_id)
            with self.assertRaises(BlockingIOError):
                with workers._worker_lifecycle(first_id):
                    self.fail("unlinked inode holder must exclude fallback")
        with workers._worker_lifecycle(first_id):
            with self.assertRaises(BlockingIOError):
                with workers._worker_lifecycle(second_id):
                    self.fail("missing inode recovery must exclude concurrent holder")
        self.assertFalse((self.state / "instances" / first_id).exists())

    def test_periodic_worker_bounded_rotation_and_failure_isolation(self):
        workers_by_id = {w["worker_id"]: w for w in (self._running_browser(port=9470+i) for i in range(6))}
        seen = set()
        original = {identifier: workers._row(identifier) for identifier in workers_by_id}
        bad = min(workers_by_id)
        def observe(record, *, periodic=False):
            self.assertTrue(periodic)
            seen.add(record["worker_id"])
            if record["worker_id"] == bad:
                raise RuntimeError("fixture failure")
            return {"state": "running"}
        for epoch in range(3):
            with patch.object(workers, "_now", return_value=epoch*300), patch.object(workers, "_observe", side_effect=observe):
                observed = workers.reconcile_running_workers(batch_size=4)
            self.assertEqual(observed["examined"], 4)
            self.assertFalse(observed["terminalized"])
            self.assertEqual(len(observed["errors"]) + len(observed["deferred"]), 4)
        self.assertEqual(seen, set(workers_by_id))
        self.assertEqual({identifier: workers._row(identifier) for identifier in workers_by_id}, original)

    def test_periodic_worker_failed_cleanup_can_be_reobserved_and_retried(self):
        worker = self._running_browser(port=9480)
        identifier = worker["worker_id"]
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ), patch.object(workers, "_cleanup", side_effect=RuntimeError("fixture interruption")):
            first = workers.reconcile_running_workers()
        self.assertEqual(first["errors"], [{"worker_id": identifier, "error_class": "RuntimeError"}])
        self.assertEqual(workers._row(identifier)["state"], "running")
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            second = workers.reconcile_running_workers()
        self.assertEqual(second["terminalized"][0]["state"], "completed")
        self.assertTrue(second["terminalized"][0]["settled"])

    def test_periodic_worker_changed_row_cannot_trigger_cleanup(self):
        worker = self._running_browser(port=9481)
        identifier = worker["worker_id"]
        original = workers._row(identifier)
        with patch.object(workers.operator, "_run", return_value=self._periodic_unit_probe(worker)), patch.object(
            workers, "_browser_native_listener_closed", return_value=True
        ):
            observation = workers._observe(original, periodic=True)
        workers._update(identifier, "running", observation={"state": "running", "new": True})
        with workers._worker_lifecycle(identifier), patch.object(workers, "_release") as release, patch.object(workers, "_cleanup") as cleanup:
            with self.assertRaisesRegex(RuntimeError, "state changed"):
                workers._reconcile_record(original, observation=observation, periodic=True)
        release.assert_not_called()
        cleanup.assert_not_called()

    def test_terminal_status_releases_leases_and_ephemeral_profile(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9223, runtime_seconds=60)
        worker = started["worker"]
        profile = Path(worker["profile_path"])
        self.assertTrue(profile.exists())
        probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                "Result=success\nExecMainStatus=0\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(status["state"], "completed")
        self.assertIsNone(workers.resources.inspect_resource("port:9223"))
        self.assertFalse(profile.exists())

    def test_failed_terminalization_resets_exact_unit_after_cleanup(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9234, runtime_seconds=60
            )
        worker = started["worker"]
        failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=exit-code\nExecMainCode=1\nExecMainStatus=1\n"
            )
        )
        with patch.object(
            workers.operator, "_run", side_effect=[failed_probe, result()]
        ) as run:
            status = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )

        self.assertEqual(status["state"], "failed")
        terminalization = status["last_observation"]["terminalization"]
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertEqual(terminalization["unit_reset"]["status"], "reset")
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

        with patch.object(
            workers,
            "_observe",
            side_effect=AssertionError("settled worker must not re-probe"),
        ), patch.object(
            workers.operator,
            "_run",
            side_effect=AssertionError("settled worker must not re-run systemd"),
        ):
            repeated = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(repeated["state"], "failed")
        self.assertEqual(
            repeated["last_observation"]["terminalization"]["unit_reset"]["status"],
            "reset",
        )

    def test_failed_unit_reset_failure_stays_attention_and_retries_without_reprobe(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9235, runtime_seconds=60
            )
        worker = started["worker"]
        failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=exit-code\nExecMainCode=1\nExecMainStatus=1\n"
            )
        )
        with patch.object(
            workers.operator,
            "_run",
            side_effect=[failed_probe, result(returncode=1), failed_probe],
        ) as run:
            status = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        unit_reset = status["last_observation"]["terminalization"]["unit_reset"]
        self.assertEqual(unit_reset["status"], "incomplete")
        self.assertEqual(unit_reset["readback"]["status"], "failed")
        self.assertEqual(run.call_count, 3)
        self.assertEqual(
            run.call_args_list[2].args[0],
            [
                "systemctl",
                "--user",
                "show",
                worker["unit"],
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
            ],
        )
        current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        self.assertEqual(
            current["workers"][0]["projection"]["reason"],
            "terminalization-incomplete",
        )

        with patch.object(
            workers,
            "_observe",
            side_effect=AssertionError("reset retry must not re-probe"),
        ), patch.object(workers.operator, "_run", return_value=result()) as run:
            retried = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(run.call_count, 1)
        self.assertEqual(
            run.call_args.args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        self.assertEqual(
            retried["last_observation"]["terminalization"]["unit_reset"]["status"],
            "reset",
        )
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_failed_unit_reset_retry_settles_when_unit_is_no_longer_loaded(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9355, runtime_seconds=60
            )
        worker = started["worker"]
        failed_probe = result(
            stdout="LoadState=loaded\nActiveState=failed\nSubState=failed\n"
        )
        with patch.object(
            workers.operator,
            "_run",
            side_effect=[failed_probe, result(returncode=1), failed_probe],
        ):
            first = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(
            first["last_observation"]["terminalization"]["unit_reset"]["status"],
            "incomplete",
        )
        not_loaded_probe = result(
            stdout="LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
        )
        with patch.object(
            workers,
            "_observe",
            side_effect=AssertionError("reset retry must not use full worker observation"),
        ), patch.object(
            workers.operator,
            "_run",
            side_effect=[result(returncode=1), not_loaded_probe],
        ) as run:
            settled = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        unit_reset = settled["last_observation"]["terminalization"]["unit_reset"]
        self.assertEqual(unit_reset["status"], "not-required")
        self.assertEqual(unit_reset["readback"]["status"], "not-failed")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args_list[0].args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        self.assertEqual(
            run.call_args_list[1].args[0],
            [
                "systemctl",
                "--user",
                "show",
                worker["unit"],
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
            ],
        )
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_planned_runtime_completion_resets_failed_systemd_unit(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(
                str(self.binary), port=9236, runtime_seconds=60
            )
        worker = started["worker"]
        timeout_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=timeout\nExecMainCode=1\nExecMainStatus=0\n"
                "RuntimeMaxUSec=1min\n"
                "ActiveEnterTimestampMonotonic=1000000\n"
                "ActiveExitTimestampMonotonic=61000000\n"
            )
        )
        with patch.object(workers, "_now", return_value=1060), patch.object(
            workers.operator, "_run", side_effect=[timeout_probe, result()]
        ) as run:
            status = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "completed")
        self.assertEqual(
            status["last_observation"]["terminalization"]["unit_reset"]["status"],
            "reset",
        )
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )

    def test_legacy_failed_terminalization_is_migrated_without_reprobe(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9237, runtime_seconds=60
            )
        worker = started["worker"]
        record = workers._row(worker["worker_id"])
        terminalization = {
            "release": workers._release(record),
            "cleanup": workers._cleanup(record),
        }
        legacy_observation = {
            "state": "failed",
            "properties": {
                "LoadState": "loaded",
                "ActiveState": "failed",
                "SubState": "failed",
                "Result": "timeout",
            },
            "observed_at_unix": 123456,
            "terminalization": terminalization,
        }
        workers._update(
            worker["worker_id"], "failed", observation=legacy_observation
        )

        current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        self.assertEqual(
            current["workers"][0]["projection"]["reason"],
            "terminalization-incomplete",
        )
        with patch.object(
            workers,
            "_observe",
            side_effect=AssertionError("legacy migration must not re-probe"),
        ), patch.object(workers.operator, "_run", return_value=result()) as run:
            migrated = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(run.call_count, 1)
        self.assertEqual(
            run.call_args.args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        self.assertEqual(
            migrated["last_observation"]["terminalization"]["unit_reset"]["status"],
            "reset",
        )
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_planned_runtime_limit_is_completed_and_releases_ephemeral_profile(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9224, runtime_seconds=60)
        worker = started["worker"]
        profile = Path(worker["profile_path"])
        timeout_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=timeout\nExecMainCode=1\nExecMainStatus=0\n"
                "RuntimeMaxUSec=1min\n"
                "ActiveEnterTimestampMonotonic=1000000\n"
                "ActiveExitTimestampMonotonic=61000000\n"
            )
        )
        with patch.object(workers, "_now", return_value=1060), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(status["state"], "completed")
        self.assertEqual(status["last_observation"]["properties"]["Result"], "timeout")
        self.assertIsNone(workers.resources.inspect_resource("port:9224"))
        self.assertFalse(profile.exists())

    def test_planned_runtime_sigterm_is_completed(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9390, runtime_seconds=300)
        timeout_probe = result(
            stdout=(
                "RuntimeMaxUSec=5min\n"
                "Result=timeout\nExecMainCode=2\nExecMainStatus=15\n"
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "ActiveEnterTimestampMonotonic=423983505569\n"
                "ActiveExitTimestampMonotonic=424283631535\n"
            )
        )
        with patch.object(workers, "_now", return_value=1300), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "completed")
        self.assertEqual(status["last_observation"]["properties"]["ExecMainStatus"], "15")
        self.assertIsNone(workers.resources.inspect_resource("port:9390"))

    def test_planned_runtime_sigterm_with_mismatched_runtime_limit_is_failed(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9391, runtime_seconds=300)
        timeout_probe = result(
            stdout=(
                "RuntimeMaxUSec=4min\n"
                "Result=timeout\nExecMainCode=2\nExecMainStatus=15\n"
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "ActiveEnterTimestampMonotonic=423983505569\n"
                "ActiveExitTimestampMonotonic=424283631535\n"
            )
        )
        with patch.object(workers, "_now", return_value=1300), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "failed")

    def test_planned_runtime_sigterm_without_runtime_limit_evidence_is_failed(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9392, runtime_seconds=300)
        timeout_probe = result(
            stdout=(
                "Result=timeout\nExecMainCode=2\nExecMainStatus=15\n"
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "ActiveEnterTimestampMonotonic=423983505569\n"
                "ActiveExitTimestampMonotonic=424283631535\n"
            )
        )
        with patch.object(workers, "_now", return_value=1300), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "failed")

    def test_timeout_before_planned_runtime_limit_is_failed(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9228, runtime_seconds=60)
        timeout_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=timeout\nExecMainCode=1\nExecMainStatus=0\n"
                "RuntimeMaxUSec=1min\n"
                "ActiveEnterTimestampMonotonic=1000000\n"
                "ActiveExitTimestampMonotonic=60000000\n"
            )
        )
        with patch.object(workers, "_now", return_value=1100), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "failed")

    def test_timeout_with_nonzero_exit_is_failed_after_runtime_limit(self) -> None:
        with patch.object(workers, "_now", return_value=1000), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.browser_start(str(self.binary), port=9229, runtime_seconds=60)
        timeout_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=timeout\nExecMainCode=1\nExecMainStatus=1\n"
                "RuntimeMaxUSec=1min\n"
                "ActiveEnterTimestampMonotonic=1000000\n"
                "ActiveExitTimestampMonotonic=61000000\n"
            )
        )
        with patch.object(workers, "_now", return_value=1060), patch.object(
            workers.operator, "_run", return_value=timeout_probe
        ):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "failed")

    def test_collected_successful_unit_is_completed(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9225, runtime_seconds=60)
        probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                "Result=success\nExecMainStatus=0\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "completed")
        self.assertIsNone(workers.resources.inspect_resource("port:9225"))

    def test_collected_failed_unit_is_failed(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9226, runtime_seconds=60)
        probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                "Result=exit-code\nExecMainStatus=1\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "failed")
        self.assertIsNone(workers.resources.inspect_resource("port:9226"))

    def test_collected_unit_without_result_is_interrupted(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9227, runtime_seconds=60)
        probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                "Result=\nExecMainStatus=\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            status = workers.worker_status(
                started["worker"]["worker_id"], expected_kind="browser"
            )
        self.assertEqual(status["state"], "interrupted")
        self.assertIsNone(workers.resources.inspect_resource("port:9227"))

    def _running_browser(self, port: int = 9333) -> dict[str, object]:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            return workers.browser_start(str(self.binary), port=port, runtime_seconds=60)["worker"]

    def _confirmation(
        self,
        worker_id: str,
        *,
        origin: str = "http://device.home.arpa",
        identity: str = "#identity",
        protected: str = "#protected",
        submit: str = "button",
        choice: str | None = None,
        action_mode: str = "submit",
    ) -> str:
        scope, _, _ = workers._browser_form_action_scope(
            worker_id,
            origin,
            {"identity": identity, "protected": protected, "submit": submit},
            choice,
            action_mode,
        )
        return workers._browser_form_confirmation(worker_id, origin, scope)

    def test_stored_form_action_is_target_bound_and_redacted(self) -> None:
        worker = self._running_browser()
        payload = {
            "schema_version": 1,
            "ok": True,
            "result_code": "ok",
            "fill_confirmed": True,
            "submitted": True,
            "action_effect_observed": True,
            "navigation_observed": False,
            "form_disappeared": True,
            "post_origin": "http://device.home.arpa",
            "post_path_sha256": "a" * 64,
            "remote_address_sha256": "d" * 64,
            "cleaned": False,
        }
        audit_path = self.root / "audit.jsonl"
        with patch.object(workers, "_canonical_local_origin", return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"])), patch.object(
            workers, "_run_node_form_action", return_value=payload
        ) as action, patch.object(workers.base, "_append_audit") as append, patch.object(
            workers.base, "_verify_audit_log", return_value={"last_record_sha256": "c" * 64}
        ), patch.object(workers.base, "AUDIT_LOG", audit_path), patch.object(
            workers, "_observe", return_value={"state": "running", "properties": {}, "probe": result(), "observed_at_unix": 1}
        ):
            response = workers.browser_stored_form_action(
                worker["worker_id"],
                expected_origin="http://device.home.arpa",
                identity_selector="#identity",
                protected_selector="#protected",
                submit_selector="button[type=submit]",
                identity_choice="operator",
                confirmation=self._confirmation(
                    worker["worker_id"],
                    submit="button[type=submit]",
                    choice="operator",
                ),
            )
        self.assertTrue(response["ok"])
        self.assertTrue(response["submitted"])
        self.assertNotIn("#identity", json.dumps(response))
        self.assertNotIn("#protected", json.dumps(response))
        request = action.call_args.args[1]
        self.assertEqual(request["expected_origin"], "http://device.home.arpa")
        record = append.call_args.args[0]
        self.assertNotIn("identity_selector", record)
        self.assertNotIn("protected_selector", record)
        self.assertEqual(record["selector_sha256"]["identity"], workers._sha256_text("#identity"))
        self.assertIsNone(workers.resources.inspect_resource(f"component:browser-action:{worker['worker_id']}"))

    def test_stored_form_readiness_is_fill_only_and_cleans_fields(self) -> None:
        worker = self._running_browser(port=9342)
        payload = {
            "schema_version": 1,
            "ok": True,
            "result_code": "ready",
            "fill_confirmed": True,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": "http://device.home.arpa",
            "post_path_sha256": None,
            "remote_address_sha256": "d" * 64,
            "cleaned": True,
        }
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(workers, "_run_node_form_action", return_value=payload) as action, patch.object(
            workers.base, "_append_audit"
        ) as append, patch.object(
            workers.base, "_verify_audit_log", return_value={"last_record_sha256": "c" * 64}
        ), patch.object(
            workers,
            "_observe",
            return_value={"state": "running", "properties": {}, "probe": result(), "observed_at_unix": 1},
        ):
            response = workers.browser_stored_form_action(
                worker["worker_id"],
                expected_origin="http://device.home.arpa",
                identity_selector="#identity",
                protected_selector="#protected",
                submit_selector="button",
                action_mode="readiness",
                confirmation=self._confirmation(worker["worker_id"], action_mode="readiness"),
            )
        self.assertTrue(response["ok"])
        self.assertEqual(response["result_code"], "ready")
        self.assertIs(response["submitted"], False)
        self.assertIs(response["cleaned"], True)
        self.assertEqual(response["action_mode"], "readiness")
        self.assertEqual(action.call_args.args[1]["action_mode"], "readiness")
        self.assertEqual(append.call_args.args[0]["action_mode"], "readiness")
        self.assertEqual(
            response["does_not_establish"],
            [
                "authentication_success",
                "future_submit_success",
                "browser_profile_contains_a_reusable_stored_entry",
            ],
        )

    def test_stored_form_action_rejects_invalid_mode_before_transport(self) -> None:
        worker = self._running_browser(port=9344)
        with patch.object(workers, "_canonical_local_origin") as origin, patch.object(
            workers, "_run_node_form_action"
        ) as action:
            with self.assertRaisesRegex(ValueError, "action_mode"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    action_mode="inspect",
                    confirmation="unused",
                )
        origin.assert_not_called()
        action.assert_not_called()

    def test_stored_form_readiness_rejects_drifted_success_receipts(self) -> None:
        worker = self._running_browser(port=9345)
        base_payload = {
            "schema_version": 1,
            "ok": True,
            "result_code": "ready",
            "fill_confirmed": True,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": "http://device.home.arpa",
            "post_path_sha256": None,
            "remote_address_sha256": "d" * 64,
            "cleaned": True,
        }
        record = workers._row(worker["worker_id"])
        request = {
            "schema_version": 1,
            "port": 9345,
            "expected_origin": "http://device.home.arpa",
            "allowed_addresses": ["192.168.1.1"],
            "cleanup_only": False,
            "action_mode": "readiness",
            "selectors": {"identity": "#i", "protected": "#p", "submit": "button"},
            "identity_choice": None,
            "timeout_ms": 5000,
        }
        for key, value in (
            ("form_disappeared", True),
            ("post_origin", "http://other.home.arpa"),
            ("post_path_sha256", "a" * 64),
        ):
            with self.subTest(key=key):
                payload = {**base_payload, key: value}
                execution = result(stdout=json.dumps(payload) + "\n")
                node = self.root / f"node-{key}"
                node.write_text("#!/bin/sh\nexit 0\n")
                node.chmod(0o755)
                with patch.object(workers.shutil, "which", return_value=str(node)), patch.object(
                    workers.operator, "_run", return_value=execution
                ):
                    with self.assertRaisesRegex(RuntimeError, "readiness receipt"):
                        workers._run_node_form_action(
                            record,
                            request,
                            timeout_seconds=5,
                        )

    def test_stored_form_readiness_confirmation_cannot_authorize_submit(self) -> None:
        worker = self._running_browser(port=9343)
        readiness_confirmation = self._confirmation(
            worker["worker_id"], action_mode="readiness"
        )
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(workers, "_run_node_form_action") as action:
            with self.assertRaisesRegex(PermissionError, "confirmation mismatch"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    action_mode="submit",
                    confirmation=readiness_confirmation,
                )
        action.assert_not_called()

    def test_stored_form_readiness_helper_clears_before_submit_branch(self) -> None:
        source = workers.BROWSER_FORM_NODE_SOURCE
        readiness = source.index("if (request.action_mode === 'readiness')")
        clear = source.index("cleaned = await clearFields();", readiness)
        ready_receipt = source.index("result_code: 'ready'", readiness)
        submit = source.index("stage = 'submit-target';", readiness)
        self.assertLess(readiness, clear)
        self.assertLess(clear, ready_receipt)
        self.assertLess(ready_receipt, submit)

    def test_stored_form_action_requires_exact_confirmation(self) -> None:
        worker = self._running_browser(port=9334)
        with patch.object(workers, "_canonical_local_origin", return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"])), patch.object(
            workers, "_run_node_form_action"
        ) as action:
            with self.assertRaisesRegex(PermissionError, "confirmation mismatch"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    confirmation="wrong",
                )
        action.assert_not_called()

    def test_stored_form_action_rejects_public_resolution(self) -> None:
        public_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        with patch.object(workers.socket, "getaddrinfo", return_value=public_answer):
            with self.assertRaisesRegex(PermissionError, "outside local"):
                workers._canonical_local_origin("http://example.invalid")

    def test_stored_form_action_canonicalizes_resolved_ipv6_addresses(self) -> None:
        local_answers = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:0:0:0:0:0:0:1", 80, 0, 3)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00::1", 80, 0, 0)),
        ]
        with patch.object(workers.socket, "getaddrinfo", return_value=local_answers):
            origin, address_sha256, addresses = workers._canonical_local_origin(
                "http://device.invalid"
            )
        self.assertEqual(origin, "http://device.invalid")
        self.assertEqual(addresses, ["fd00::1"])
        self.assertEqual(address_sha256, hashlib.sha256(b"fd00::1").hexdigest())

    def test_stored_form_action_rejects_invalid_resolver_address(self) -> None:
        invalid_answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 80))
        ]
        with patch.object(workers.socket, "getaddrinfo", return_value=invalid_answers):
            with self.assertRaisesRegex(RuntimeError, "invalid address"):
                workers._canonical_local_origin("http://device.invalid")

    def test_stored_form_action_rejects_multiline_selector(self) -> None:
        with self.assertRaisesRegex(ValueError, "bounded single-line"):
            workers._validate_form_selector("#field\nscript", "identity_selector")

    def test_stored_form_action_fails_closed_when_browser_fill_is_absent(self) -> None:
        worker = self._running_browser(port=9335)
        payload = {
            "schema_version": 1,
            "ok": False,
            "result_code": "browser-fill",
            "fill_confirmed": False,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": None,
            "post_path_sha256": None,
            "remote_address_sha256": "d" * 64,
            "cleaned": True,
        }
        with patch.object(workers, "_canonical_local_origin", return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"])), patch.object(
            workers, "_run_node_form_action", return_value=payload
        ), patch.object(workers.base, "_append_audit") as append, patch.object(
            workers.base, "_verify_audit_log", return_value={"last_record_sha256": "c" * 64}
        ), patch.object(workers, "_observe", return_value={"state": "running", "properties": {}, "probe": result(), "observed_at_unix": 1}):
            response = workers.browser_stored_form_action(
                worker["worker_id"],
                expected_origin="http://device.home.arpa",
                identity_selector="#identity",
                protected_selector="#protected",
                submit_selector="button",
                confirmation=self._confirmation(worker["worker_id"]),
            )
        self.assertFalse(response["ok"])
        self.assertEqual(response["result_code"], "browser-fill")
        self.assertTrue(response["cleaned"])
        self.assertTrue(append.call_args.args[0]["cleaned"])

    def test_node_action_removes_private_request_files(self) -> None:
        worker = self._running_browser(port=9336)
        record = workers._row(worker["worker_id"])
        output = json.dumps({
            "schema_version": 1,
            "ok": False,
            "result_code": "transport",
            "fill_confirmed": False,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": None,
            "post_path_sha256": None,
            "remote_address_sha256": None,
            "cleaned": False,
        }) + "\n"
        node_target = self.root / "heim-node-tool"
        node_target.write_text("#!/bin/sh\nexit 0\n")
        node_target.chmod(0o755)
        node = self.root / "node"
        node.symlink_to(node_target)
        with patch.object(workers.shutil, "which", return_value=str(node)), patch.object(
            workers.operator, "_run", return_value=result(returncode=2, stdout=output)
        ) as run:
            parsed = workers._run_node_form_action(
                record,
                {
                    "schema_version": 1,
                    "port": 9336,
                    "expected_origin": "http://device.home.arpa",
                    "allowed_addresses": ["192.168.1.1"],
                    "cleanup_only": False,
                    "selectors": {"identity": "#i", "protected": "#p", "submit": "button"},
                    "identity_choice": None,
                    "timeout_ms": 5000,
                },
                timeout_seconds=5,
            )
        self.assertEqual(parsed["result_code"], "transport")
        self.assertEqual(run.call_args.args[0][0], str(node))
        self.assertNotEqual(run.call_args.args[0][0], str(node_target))
        instance = Path(record["config_path"]).parent
        self.assertEqual(list(instance.glob(".stored-form-*")), [])

    def test_stored_form_action_rejects_origin_path_query_and_fragment(self) -> None:
        local_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 80))]
        with patch.object(workers.socket, "getaddrinfo", return_value=local_answer):
            for value in (
                "http://device.home.arpa/login",
                "http://device.home.arpa?next=login",
                "http://device.home.arpa/#login",
            ):
                with self.subTest(value=value), self.assertRaisesRegex(ValueError, "canonical"):
                    workers._canonical_local_origin(value)

    def test_stored_form_action_rejects_terminal_worker_before_transport(self) -> None:
        worker = self._running_browser(port=9337)
        completed = {
            "state": "completed",
            "properties": {},
            "probe": result(),
            "observed_at_unix": 1,
        }
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(workers, "_observe", return_value=completed), patch.object(
            workers, "_run_node_form_action"
        ) as action:
            with self.assertRaisesRegex(RuntimeError, "not running"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    confirmation=self._confirmation(worker["worker_id"]),
                )
        action.assert_not_called()

    def test_stored_form_action_audits_protocol_failure_after_cleanup_retry(self) -> None:
        worker = self._running_browser(port=9338)
        cleanup = {
            "schema_version": 1,
            "ok": True,
            "result_code": "cleanup",
            "fill_confirmed": False,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": "http://device.home.arpa",
            "post_path_sha256": None,
            "remote_address_sha256": "d" * 64,
            "cleaned": True,
        }
        audit_path = self.root / "audit.jsonl"
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(
            workers,
            "_run_node_form_action",
            side_effect=[RuntimeError("untrusted internal detail"), cleanup],
        ) as action, patch.object(workers.base, "_append_audit") as append, patch.object(
            workers.base, "_verify_audit_log", return_value={"last_record_sha256": "c" * 64}
        ), patch.object(workers.base, "AUDIT_LOG", audit_path), patch.object(
            workers,
            "_observe",
            return_value={"state": "running", "properties": {}, "probe": result(), "observed_at_unix": 1},
        ):
            response = workers.browser_stored_form_action(
                worker["worker_id"],
                expected_origin="http://device.home.arpa",
                identity_selector="#identity",
                protected_selector="#protected",
                submit_selector="button",
                confirmation=self._confirmation(worker["worker_id"]),
            )
        self.assertFalse(response["ok"])
        self.assertEqual(response["result_code"], "protocol")
        self.assertNotIn("untrusted internal detail", json.dumps(response))
        self.assertEqual(action.call_count, 2)
        self.assertEqual(append.call_count, 2)
        self.assertIs(action.call_args_list[1].args[1]["cleanup_only"], True)
        record = append.call_args.args[0]
        self.assertEqual(record["result_code"], "protocol")
        self.assertIs(record["outcome_known"], False)
        self.assertIsNone(record["ok"])
        self.assertIsNone(record["submitted"])
        self.assertTrue(record["cleaned"])
        self.assertNotIn("untrusted internal detail", json.dumps(record))
        self.assertIsNone(
            workers.resources.inspect_resource(
                f"component:browser-action:{worker['worker_id']}"
            )
        )

    def test_stored_form_action_preserves_fixed_element_contract_failure(self) -> None:
        worker = self._running_browser(port=9339)
        payload = {
            "schema_version": 1,
            "ok": False,
            "result_code": "element-contract",
            "fill_confirmed": False,
            "submitted": False,
            "action_effect_observed": False,
            "navigation_observed": False,
            "form_disappeared": False,
            "post_origin": None,
            "post_path_sha256": None,
            "remote_address_sha256": "d" * 64,
            "cleaned": True,
        }
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(workers, "_run_node_form_action", return_value=payload), patch.object(
            workers.base, "_append_audit"
        ), patch.object(
            workers.base, "_verify_audit_log", return_value={"last_record_sha256": "c" * 64}
        ), patch.object(
            workers,
            "_observe",
            return_value={"state": "running", "properties": {}, "probe": result(), "observed_at_unix": 1},
        ):
            response = workers.browser_stored_form_action(
                worker["worker_id"],
                expected_origin="http://device.home.arpa",
                identity_selector="#identity",
                protected_selector="#protected",
                submit_selector="button",
                confirmation=self._confirmation(worker["worker_id"]),
            )
        self.assertFalse(response["ok"])
        self.assertEqual(response["result_code"], "element-contract")
        self.assertTrue(response["cleaned"])

    def test_stored_form_confirmation_changes_with_every_selector(self) -> None:
        worker = self._running_browser(port=9340)
        original = self._confirmation(worker["worker_id"])
        for key, kwargs in (
            ("identity", {"identity": "#other-identity"}),
            ("protected", {"protected": "#other-protected"}),
            ("submit", {"submit": "button.primary"}),
            ("choice", {"choice": "other-user"}),
            ("action_mode", {"action_mode": "readiness"}),
        ):
            with self.subTest(key=key):
                self.assertNotEqual(original, self._confirmation(worker["worker_id"], **kwargs))

    def test_stored_form_action_requires_worker_owned_port_lease(self) -> None:
        worker = self._running_browser(port=9341)
        workers.resources.release_resources(
            f"worker:{worker['worker_id']}",
            ["port:9341"],
        )
        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(workers, "_observe", return_value={
            "state": "running",
            "properties": {},
            "probe": result(),
            "observed_at_unix": 1,
        }), patch.object(workers, "_run_node_form_action") as action:
            with self.assertRaisesRegex(RuntimeError, "no longer owns"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    confirmation=self._confirmation(worker["worker_id"]),
                )
        action.assert_not_called()

    def test_stored_form_helper_handles_prearmed_reload_events_at_runtime(self) -> None:
        execution, receipt = self._run_browser_form_node("reload-events-before-reply")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(receipt["result_code"], "cleanup")
        self.assertEqual(
            receipt["remote_address_sha256"],
            hashlib.sha256(b"192.168.1.10").hexdigest(),
        )

    def test_stored_form_helper_ignores_stale_pre_reload_events(self) -> None:
        execution, receipt = self._run_browser_form_node("stale-events")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(
            receipt["remote_address_sha256"],
            hashlib.sha256(b"192.168.1.10").hexdigest(),
        )

    def test_stored_form_helper_ignores_old_loader_events_during_reload(self) -> None:
        execution, receipt = self._run_browser_form_node(
            "old-loader-events-during-reload"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(
            receipt["remote_address_sha256"],
            hashlib.sha256(b"192.168.1.10").hexdigest(),
        )

    def test_stored_form_helper_rejects_loader_mismatch(self) -> None:
        execution, receipt = self._run_browser_form_node("loader-mismatch")
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertEqual(receipt["result_code"], "target-origin")
        self.assertIsNone(receipt["remote_address_sha256"])

    def test_stored_form_helper_rejects_final_frame_origin_drift(self) -> None:
        execution, receipt = self._run_browser_form_node("wrong-final-origin")
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertEqual(receipt["result_code"], "target-origin")
        self.assertIsNone(receipt["remote_address_sha256"])

    def test_stored_form_helper_does_not_claim_incomplete_transport_evidence(self) -> None:
        execution, receipt = self._run_browser_form_node("response-then-close")
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertIs(receipt["ok"], False)
        self.assertEqual(receipt["result_code"], "transport")
        self.assertIsNone(receipt["remote_address_sha256"])

    def test_stored_form_helper_flushes_receipt_before_bounded_exit(self) -> None:
        source = workers.BROWSER_FORM_NODE_SOURCE
        self.assertIn("const EXIT_FLUSH_TIMEOUT_MS = 1000;", source)
        self.assertIn("process.stdout.write(line, () => {", source)
        self.assertIn("const forcedExit = setTimeout(finish, EXIT_FLUSH_TIMEOUT_MS);", source)
        self.assertIn("process.exit(status);", source)

    def test_stored_form_helper_preserves_digest_after_verified_later_failure(self) -> None:
        execution, receipt = self._run_browser_form_node(
            "verified-then-element-failure", cleanup_only=False
        )
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertEqual(receipt["result_code"], "element-contract")
        self.assertEqual(
            receipt["remote_address_sha256"],
            hashlib.sha256(b"192.168.1.10").hexdigest(),
        )

    def test_stored_form_helper_does_not_disclose_rejected_remote_address(self) -> None:
        execution, receipt = self._run_browser_form_node("disallowed-address")
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertIs(receipt["ok"], False)
        self.assertEqual(receipt["result_code"], "target-origin")
        self.assertIsNone(receipt["remote_address_sha256"])

    def test_stored_form_helper_rejects_invalid_remote_address(self) -> None:
        execution, receipt = self._run_browser_form_node("invalid-address")
        self.assertEqual(execution.returncode, 2, execution.stderr)
        self.assertEqual(receipt["result_code"], "target-origin")
        self.assertIsNone(receipt["remote_address_sha256"])

    def test_stored_form_helper_normalizes_ipv6_zone_address(self) -> None:
        execution, receipt = self._run_browser_form_node(
            "ipv6-zone-address", allowed_addresses=["fd00::1"]
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(
            receipt["remote_address_sha256"],
            hashlib.sha256(b"fd00::1").hexdigest(),
        )

    def test_stored_form_helper_executes_non_cleanup_readiness_path(self) -> None:
        execution, receipt = self._run_browser_form_node(
            "readiness-success", cleanup_only=False, action_mode="readiness"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(receipt["result_code"], "ready")
        self.assertIs(receipt["fill_confirmed"], True)
        self.assertIs(receipt["cleaned"], True)

    def test_stored_form_helper_polls_until_form_contract_is_hydrated(self) -> None:
        execution, receipt = self._run_browser_form_node(
            "delayed-form-hydration", cleanup_only=False, action_mode="readiness"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(receipt["result_code"], "ready")
        self.assertIs(receipt["fill_confirmed"], True)
        self.assertIs(receipt["cleaned"], True)

    def test_stored_form_helper_polls_cleanup_until_fields_are_hydrated(self) -> None:
        execution, receipt = self._run_browser_form_node("delayed-cleanup-hydration")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(receipt["result_code"], "cleanup")
        self.assertIs(receipt["cleaned"], True)

    def test_stored_form_helper_uses_topmost_pointer_and_guarded_enter(self) -> None:
        source = workers.BROWSER_FORM_NODE_SOURCE
        self.assertIn("document.elementFromPoint", source)
        self.assertIn("Input.dispatchMouseEvent", source)
        self.assertIn("guardedEnter", source)
        browser_fill = source.split("stage = 'browser-fill';", 1)[1].split(
            "stage = 'submit-target';", 1
        )[0]
        self.assertNotIn(".focus()", browser_fill)
        self.assertIn("await key('Tab', 'Tab', 9)", browser_fill)
        self.assertIn("await guardedEnter()", browser_fill)

    def test_gui_fails_clearly_without_xvfb(self) -> None:
        with patch.object(workers.shutil, "which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Xvfb is not installed"):
                workers.gui_start(str(self.binary), display_number=20)

    def test_gui_config_has_no_tcp_listener(self) -> None:
        xvfb = self.root / "Xvfb"
        xvfb.write_text("#!/bin/sh\nexit 0\n")
        xvfb.chmod(0o755)
        with patch.object(workers.shutil, "which", return_value=str(xvfb)), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.gui_start(
                str(self.binary), display_number=21, args=["--example"], runtime_seconds=60
            )
        worker = started["worker"]
        record = workers._row(worker["worker_id"])
        config = json.loads(Path(record["config_path"]).read_text())
        self.assertEqual(config["environment"]["DISPLAY"], ":21")
        self.assertIn("-nolisten", config["xvfb_argv"])
        self.assertIn("tcp", config["xvfb_argv"])
        self.assertNotIn("vnc", " ".join(config["xvfb_argv"]).lower())
        self.assertEqual(
            workers.resources.inspect_resource("display:21")["owner_id"],
            f"worker:{worker['worker_id']}",
        )

    def test_launch_failure_releases_worker_leases_and_clears_missing_unit(self) -> None:
        missing_probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
            )
        )
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator,
            "_run",
            side_effect=[result(returncode=1), missing_probe],
        ) as run:
            started = workers.browser_start(str(self.binary), port=9224, runtime_seconds=60)
        self.assertEqual(started["worker"]["state"], "failed")
        terminalization = started["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertEqual(terminalization["unit_reset"]["status"], "not-required")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[1].args[0][0:4], [
            "systemctl", "--user", "show", started["worker"]["unit"]
        ])
        self.assertIsNone(workers.resources.inspect_resource("port:9224"))

    def test_launch_failure_resets_exact_failed_unit_after_cleanup(self) -> None:
        failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
            )
        )
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator,
            "_run",
            side_effect=[result(returncode=1), failed_probe, result()],
        ) as run:
            started = workers.browser_start(str(self.binary), port=9224, runtime_seconds=60)
        worker = started["worker"]
        self.assertEqual(worker["state"], "failed")
        terminalization = worker["last_observation"]["terminalization"]
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertEqual(terminalization["unit_reset"]["status"], "reset")
        self.assertEqual(terminalization["unit_reset"]["probe"]["status"], "failed")
        self.assertEqual(
            run.call_args_list[2].args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        self.assertIsNone(workers.resources.inspect_resource("port:9224"))


    def test_browser_prelaunch_failure_cleans_private_key_and_ephemeral_state(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers, "_write_config", side_effect=OSError("simulated config write failure")
        ):
            with self.assertRaisesRegex(OSError, "simulated config write failure"):
                workers.browser_start(str(self.binary), port=9225, runtime_seconds=60)
        self.assertIsNone(workers.resources.inspect_resource("port:9225"))
        instances = workers.WORKER_STATE / "instances"
        profiles = workers.WORKER_STATE / "profiles"
        self.assertEqual(list(instances.iterdir()) if instances.exists() else [], [])
        self.assertEqual(list(profiles.iterdir()) if profiles.exists() else [], [])


    def test_current_list_observes_stale_running_without_mutation(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9320, runtime_seconds=60)
        worker = started["worker"]
        record = workers._row(worker["worker_id"])
        config_path = Path(record["config_path"])
        probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                "Result=success\nExecMainStatus=0\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe), patch.object(
            workers, "_update", side_effect=AssertionError("list must not persist")
        ), patch.object(
            workers, "_release", side_effect=AssertionError("list must not release")
        ), patch.object(
            workers, "_cleanup", side_effect=AssertionError("list must not cleanup")
        ):
            current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["view"], "current")
        self.assertEqual(current["count"], 0)
        self.assertEqual(current["observed_count"], 1)
        self.assertEqual(
            workers.resources.inspect_resource("port:9320")["owner_id"],
            f"worker:{worker['worker_id']}",
        )
        self.assertEqual(workers._row(worker["worker_id"])["state"], "running")
        self.assertTrue(config_path.exists())

        with patch.object(workers.operator, "_run", return_value=probe):
            reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(reconciled["state"], "completed")
        self.assertIsNone(workers.resources.inspect_resource("port:9320"))
        observation = reconciled["last_observation"]
        self.assertEqual(observation["terminalization"]["release"]["status"], "released")
        self.assertIn(
            str(config_path.parent),
            observation["terminalization"]["cleanup"]["preserved_evidence"],
        )
        with patch.object(workers, "_observe", side_effect=AssertionError("history must not probe")):
            history = workers.worker_list("browser", limit=10, view="history")
        self.assertEqual(history["count"], 1)
        self.assertEqual(history["workers"][0]["state"], "completed")
        self.assertFalse(history["workers"][0]["projection"]["fresh"])

    def test_list_missing_registry_does_not_create_state(self) -> None:
        self.assertFalse(workers.WORKER_STATE.exists())
        current = workers.worker_list("browser", limit=10)
        history = workers.worker_list("gui", limit=10, view="history")
        self.assertEqual(current["count"], 0)
        self.assertEqual(history["count"], 0)
        self.assertFalse(workers.WORKER_STATE.exists())
        self.assertFalse(workers.WORKER_DB.exists())

    def test_current_list_does_not_migrate_worker_database(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            workers.browser_start(str(self.binary), port=9323, runtime_seconds=60)
        with closing(sqlite3.connect(workers.WORKER_DB)) as connection:
            before = connection.execute(
                "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
            ).fetchall()
        before_bytes = workers.WORKER_DB.read_bytes()
        before_stat = workers.WORKER_DB.stat()
        before_entries = sorted(path.name for path in workers.WORKER_STATE.iterdir())
        observation = {
            "state": "running",
            "properties": {"LoadState": "loaded", "ActiveState": "active"},
            "probe": result(),
            "observed_at_unix": 223344,
        }
        with patch.object(workers, "_observe", return_value=observation):
            current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        with closing(sqlite3.connect(workers.WORKER_DB)) as connection:
            after = connection.execute(
                "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
            ).fetchall()
        after_stat = workers.WORKER_DB.stat()
        self.assertEqual(after, before)
        self.assertEqual(workers.WORKER_DB.read_bytes(), before_bytes)
        self.assertEqual(after_stat.st_mode, before_stat.st_mode)
        self.assertEqual(after_stat.st_size, before_stat.st_size)
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)
        self.assertEqual(
            sorted(path.name for path in workers.WORKER_STATE.iterdir()),
            before_entries,
        )

    def test_current_list_surfaces_ambiguous_missing_unit_without_persisting(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9321, runtime_seconds=60)
        worker_id = started["worker"]["worker_id"]
        probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                "Result=\nExecMainStatus=\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        item = current["workers"][0]
        self.assertEqual(item["state"], "interrupted")
        self.assertEqual(item["projection"]["stored_state"], "running")
        self.assertFalse(item["projection"]["persisted_by_list"])
        self.assertEqual(item["projection"]["bucket"], "attention")
        self.assertEqual(item["projection"]["reason"], "systemd-observation-ambiguous")
        self.assertEqual(workers._row(worker_id)["state"], "running")
        self.assertIsNotNone(workers.resources.inspect_resource("port:9321"))
        with patch.object(workers.operator, "_run", return_value=probe):
            reconciled = workers.worker_status(worker_id, expected_kind="browser")
        self.assertEqual(reconciled["state"], "interrupted")
        self.assertIsNone(workers.resources.inspect_resource("port:9321"))

    def test_status_releases_only_exact_worker_owned_leases(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9322, runtime_seconds=60)
        worker = started["worker"]
        owner = f"worker:{worker['worker_id']}"
        profile_key = f"browser-profile:{worker['profile_path']}"
        workers.resources.release_resources(owner, ["port:9322"])
        workers.resources.acquire_resources(
            "foreign-owner",
            ["port:9322"],
            purpose="foreign replacement",
            ttl_seconds=60,
        )
        probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                "Result=success\nExecMainStatus=0\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=probe):
            reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")
        release = reconciled["last_observation"]["terminalization"]["release"]
        self.assertEqual(release["status"], "partial")
        self.assertEqual(release["blocked"][0]["resource_key"], "port:9322")
        self.assertEqual(
            workers.resources.inspect_resource("port:9322")["owner_id"],
            "foreign-owner",
        )
        self.assertIsNone(workers.resources.inspect_resource(profile_key))

        current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        self.assertEqual(current["observed_count"], 0)
        self.assertEqual(
            current["workers"][0]["projection"]["reason"],
            "terminalization-incomplete",
        )
        self.assertFalse(current["workers"][0]["projection"]["fresh"])
        workers.resources.release_resources("foreign-owner", ["port:9322"])
        still_attention = workers.worker_list("browser", limit=10)
        self.assertEqual(still_attention["count"], 1)
        with patch.object(workers.operator, "_run", return_value=probe):
            workers.worker_status(worker["worker_id"], expected_kind="browser")
        final = workers.worker_list("browser", limit=10)
        self.assertEqual(final["count"], 0)
        self.assertIsNone(workers.resources.inspect_resource("port:9322"))

    def test_history_cursor_is_stable_for_same_second_records(self) -> None:
        created: list[str] = []
        with patch.object(workers, "_now", return_value=123456), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            for port in (9330, 9331, 9332):
                worker = workers.browser_start(
                    str(self.binary), port=port, runtime_seconds=60
                )["worker"]
                created.append(worker["worker_id"])
                workers._update(worker["worker_id"], "completed")
        with patch.object(workers, "_observe", side_effect=AssertionError("history must not probe")):
            first = workers.worker_list("browser", limit=2, view="history")
            second = workers.worker_list(
                "browser", limit=2, view="history", cursor=first["next_cursor"]
            )
        first_ids = [item["worker_id"] for item in first["workers"]]
        second_ids = [item["worker_id"] for item in second["workers"]]
        self.assertEqual(first["count"], 2)
        self.assertTrue(first["has_more"])
        self.assertEqual(second["count"], 1)
        self.assertFalse(second["has_more"])
        self.assertEqual(set(first_ids + second_ids), set(created))
        self.assertEqual(len(first_ids + second_ids), len(set(first_ids + second_ids)))

    def test_current_cursor_is_stable_and_reconciles_each_page(self) -> None:
        created: list[str] = []
        with patch.object(workers, "_now", return_value=222222), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            for port in (9340, 9341, 9342):
                worker = workers.browser_start(
                    str(self.binary), port=port, runtime_seconds=60
                )["worker"]
                created.append(worker["worker_id"])
        observation = {
            "state": "running",
            "properties": {"LoadState": "loaded", "ActiveState": "active"},
            "probe": result(),
            "observed_at_unix": 222223,
        }
        with patch.object(workers, "_observe", return_value=observation) as observe, patch.object(
            workers, "_update", side_effect=AssertionError("list must not persist")
        ), patch.object(
            workers, "_release", side_effect=AssertionError("list must not release")
        ), patch.object(
            workers, "_cleanup", side_effect=AssertionError("list must not cleanup")
        ):
            first = workers.worker_list("browser", limit=2)
            second = workers.worker_list(
                "browser", limit=2, cursor=first["next_cursor"]
            )
        ids = [item["worker_id"] for item in first["workers"] + second["workers"]]
        self.assertEqual(set(ids), set(created))
        self.assertEqual(first["observed_count"], 2)
        self.assertEqual(second["observed_count"], 1)
        self.assertEqual(observe.call_count, 3)
        self.assertTrue(all(item["projection"]["bucket"] == "active" for item in first["workers"] + second["workers"]))

    def test_gui_list_uses_shared_terminal_reconciliation(self) -> None:
        xvfb = self.root / "Xvfb-list"
        xvfb.write_text("#!/bin/sh\nexit 0\n")
        xvfb.chmod(0o755)
        with patch.object(workers.shutil, "which", return_value=str(xvfb)), patch.object(
            workers, "_executable", return_value=self.binary.resolve()
        ), patch.object(workers.operator, "_run", return_value=result()):
            started = workers.gui_start(
                str(self.binary), display_number=31, runtime_seconds=60
            )
        config_path = Path(workers._row(started["worker"]["worker_id"])["config_path"])
        probe = result(
            stdout=(
                "LoadState=not-found\nActiveState=inactive\nSubState=dead\n"
                "Result=success\nExecMainStatus=0\n"
            )
        )
        worker_id = started["worker"]["worker_id"]
        with patch.object(workers.operator, "_run", return_value=probe):
            current = workers.worker_list("gui", limit=10)
        self.assertEqual(current["count"], 0)
        self.assertIsNotNone(workers.resources.inspect_resource("display:31"))
        self.assertEqual(workers._row(worker_id)["state"], "running")
        with patch.object(workers.operator, "_run", return_value=probe):
            reconciled = workers.worker_status(worker_id, expected_kind="gui")
        self.assertEqual(reconciled["state"], "completed")
        self.assertIsNone(workers.resources.inspect_resource("display:31"))
        self.assertTrue(config_path.exists())

    def test_stop_records_terminalization_and_preserves_manifest(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9350, runtime_seconds=60)
        worker = started["worker"]
        config_path = Path(workers._row(worker["worker_id"])["config_path"])
        handle_key = config_path.parent / ".semantic-handle-key"
        self.assertTrue(handle_key.is_file())
        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        self.assertEqual(stopped["worker"]["state"], "stopped")
        self.assertTrue(config_path.exists())
        self.assertFalse(handle_key.exists())
        self.assertIsNone(workers.resources.inspect_resource("port:9350"))
        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertIn(str(handle_key), terminalization["cleanup"]["removed"])

    def test_stop_probes_and_resets_native_failed_marker_without_prior_failure(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(str(self.binary), port=9388, runtime_seconds=60)["worker"]
        failed_probe = result(stdout="LoadState=loaded\nActiveState=failed\nSubState=failed\n")
        with patch.object(
            workers.operator, "_run", side_effect=[result(), failed_probe, result()]
        ) as run:
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(stopped["worker"]["state"], "stopped")
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertEqual(terminalization["unit_reset"]["status"], "reset")
        self.assertEqual(terminalization["unit_reset"]["probe"]["status"], "failed")
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args_list[0].args[0], ["systemctl", "--user", "stop", worker["unit"]])
        self.assertEqual(run.call_args_list[1].args[0][:4], ["systemctl", "--user", "show", worker["unit"]])
        self.assertEqual(run.call_args_list[2].args[0], ["systemctl", "--user", "reset-failed", worker["unit"]])

    def test_stop_unknown_native_probe_remains_incomplete_until_reobserved(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(str(self.binary), port=9389, runtime_seconds=60)["worker"]
        with patch.object(
            workers.operator, "_run", side_effect=[result(), result(returncode=1)]
        ) as run:
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        self.assertEqual(stopped["worker"]["last_observation"]["terminalization"]["unit_reset"]["status"], "incomplete")
        self.assertEqual(run.call_count, 2)
        with patch.object(workers.operator, "_run", return_value=inactive_unit_result()) as run:
            reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(reconciled["last_observation"]["terminalization"]["unit_reset"]["status"], "not-required")
        self.assertEqual(run.call_count, 1)
        with patch.object(workers.operator, "_run", side_effect=AssertionError("verified stopped state must not reprobe")):
            workers.worker_status(worker["worker_id"], expected_kind="browser")

    def test_stop_unlinks_semantic_handle_key_symlink_without_following_target(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9380, runtime_seconds=60)
        worker = started["worker"]
        config_path = Path(workers._row(worker["worker_id"])["config_path"])
        handle_key = config_path.parent / ".semantic-handle-key"
        target = self.root / "semantic-key-cleanup-target"
        target.write_text("preserve-me")
        handle_key.unlink()
        handle_key.symlink_to(target)

        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")

        self.assertFalse(handle_key.exists())
        self.assertEqual(target.read_text(), "preserve-me")
        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertIn(str(handle_key), terminalization["cleanup"]["removed"])

    def test_stop_removes_private_bidi_session_file(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9381, runtime_seconds=60)
        worker = started["worker"]
        config_path = Path(workers._row(worker["worker_id"])["config_path"])
        session_path = workers._write_private_worker_json(
            config_path.parent,
            workers.BROWSER_BIDI_SESSION_NAME,
            {"schema_version": 1, "session_id": "dead-session"},
        )
        self.assertTrue(session_path.is_file())

        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")

        self.assertFalse(session_path.exists())
        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertIn(str(session_path), terminalization["cleanup"]["removed"])

    def test_stopped_status_reconciles_legacy_bidi_session_file(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9384, runtime_seconds=60)
        worker = started["worker"]
        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        self.assertEqual(stopped["worker"]["state"], "stopped")
        record = workers._row(worker["worker_id"])
        session_path = workers._write_private_worker_json(
            Path(record["config_path"]).parent,
            workers.BROWSER_BIDI_SESSION_NAME,
            {"schema_version": 1, "session_id": "legacy-dead-session"},
        )
        self.assertTrue(session_path.is_file())

        reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")

        self.assertEqual(reconciled["state"], "stopped")
        self.assertFalse(session_path.exists())
        terminalization = reconciled["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        private_cleanup = terminalization["private_session_cleanup"]
        self.assertEqual(private_cleanup["status"], "completed")
        self.assertIn(str(session_path), private_cleanup["removed"])

    def test_completed_status_reconciles_legacy_bidi_session_file(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9385, runtime_seconds=60)
        worker = started["worker"]
        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        record = workers._row(worker["worker_id"])
        terminal_observation = json.loads(record["last_observation_json"])
        workers._update(worker["worker_id"], "completed", observation=terminal_observation)
        record = workers._row(worker["worker_id"])
        session_path = workers._write_private_worker_json(
            Path(record["config_path"]).parent,
            workers.BROWSER_BIDI_SESSION_NAME,
            {"schema_version": 1, "session_id": "legacy-completed-session"},
        )
        self.assertTrue(session_path.is_file())

        reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")

        self.assertEqual(reconciled["state"], "completed")
        self.assertFalse(session_path.exists())
        terminalization = reconciled["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        private_cleanup = terminalization["private_session_cleanup"]
        self.assertEqual(private_cleanup["status"], "completed")
        self.assertIn(str(session_path), private_cleanup["removed"])

    def test_failed_status_private_cleanup_retry_preserves_terminal_state(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9387, runtime_seconds=60)
        worker = started["worker"]
        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            workers.worker_stop(worker["worker_id"], expected_kind="browser")
        record = workers._row(worker["worker_id"])
        terminal_observation = json.loads(record["last_observation_json"])
        workers._update(worker["worker_id"], "failed", observation=terminal_observation)
        record = workers._row(worker["worker_id"])
        session_path = Path(record["config_path"]).parent / workers.BROWSER_BIDI_SESSION_NAME
        session_path.mkdir()

        with patch.object(
            workers.operator,
            "_run",
            side_effect=AssertionError("settled cleanup retry must not reprobe systemd"),
        ):
            first = workers.worker_status(worker["worker_id"], expected_kind="browser")
            second = workers.worker_status(worker["worker_id"], expected_kind="browser")

        self.assertEqual(first["state"], "failed")
        self.assertEqual(second["state"], "failed")
        self.assertTrue(session_path.is_dir())
        for current in (first, second):
            terminalization = current["last_observation"]["terminalization"]
            self.assertEqual(terminalization["cleanup"]["status"], "completed")
            self.assertEqual(
                terminalization["private_session_cleanup"]["status"], "partial"
            )

    def test_stop_unlinks_bidi_session_symlink_without_following_target(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9382, runtime_seconds=60)
        worker = started["worker"]
        config_path = Path(workers._row(worker["worker_id"])["config_path"])
        session_path = config_path.parent / workers.BROWSER_BIDI_SESSION_NAME
        target = self.root / "bidi-session-cleanup-target"
        target.write_text("preserve-me", encoding="utf-8")
        session_path.symlink_to(target)

        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")

        self.assertFalse(session_path.exists())
        self.assertEqual(target.read_text(encoding="utf-8"), "preserve-me")
        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertIn(str(session_path), terminalization["cleanup"]["removed"])

    def test_stop_removes_semantic_temp_files_but_preserves_symlinks(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9383, runtime_seconds=60
            )
        worker = started["worker"]
        config_path = Path(workers._row(worker["worker_id"])["config_path"])
        directory = config_path.parent
        request_temp = directory / (".browser-semantic-" + "a" * 32 + ".json")
        script_temp = directory / (".browser-semantic-" + "b" * 32 + ".mjs")
        symlink_target = self.root / "semantic-temp-cleanup-target"
        symlink_temp = directory / (".browser-semantic-" + "c" * 32 + ".json")
        unrelated = directory / ".browser-semantic-not-a-token.json"
        group_readable = directory / (".browser-semantic-" + "d" * 32 + ".json")
        # The adapter creates these through _write_private_action_file at 0o600;
        # cleanup only removes files that still carry exactly that private mode.
        workers._write_private_action_file(request_temp, "private-request")
        workers._write_private_action_file(script_temp, "private-script")
        symlink_target.write_text("preserve-me", encoding="utf-8")
        symlink_temp.symlink_to(symlink_target)
        unrelated.write_text("preserve-unrelated", encoding="utf-8")
        workers._write_private_action_file(group_readable, "not-ours")
        group_readable.chmod(0o644)

        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(
                worker["worker_id"], expected_kind="browser"
            )

        self.assertFalse(request_temp.exists())
        self.assertFalse(script_temp.exists())
        self.assertTrue(symlink_temp.is_symlink())
        self.assertEqual(symlink_target.read_text(encoding="utf-8"), "preserve-me")
        self.assertEqual(unrelated.read_text(encoding="utf-8"), "preserve-unrelated")
        self.assertEqual(group_readable.read_text(encoding="utf-8"), "not-ours")
        cleanup = stopped["worker"]["last_observation"]["terminalization"]["cleanup"]
        self.assertIn(str(request_temp), cleanup["removed"])
        self.assertIn(str(script_temp), cleanup["removed"])
        self.assertIn(str(symlink_temp), cleanup["preserved_evidence"])
        self.assertIn(str(group_readable), cleanup["preserved_evidence"])

    def test_semantic_temp_cleanup_treats_missing_instance_directory_as_clean(self) -> None:
        missing = self.root / "missing-worker-instance"
        removed, preserved, errors = workers._cleanup_browser_semantic_temps(missing)
        self.assertEqual(removed, [])
        self.assertEqual(preserved, [])
        self.assertEqual(errors, [])

    def test_stop_converges_when_browser_instance_directory_is_already_absent(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(
                str(self.binary), port=9386, runtime_seconds=60
            )
        worker = started["worker"]
        record = workers._row(worker["worker_id"])
        instance_directory = Path(record["config_path"]).parent
        shutil.rmtree(instance_directory)

        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(
                worker["worker_id"], expected_kind="browser"
            )

        terminalization = stopped["worker"]["last_observation"]["terminalization"]
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertIn(
            str(instance_directory / ".semantic-handle-key"),
            terminalization["cleanup"]["already_absent"],
        )
        self.assertEqual(terminalization["unit_reset"]["status"], "not-required")
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_stopped_status_preserves_explicit_state_over_timeout_evidence(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9351, runtime_seconds=60)
        worker_id = started["worker"]["worker_id"]
        timeout_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=timeout\nExecMainStatus=0\n"
            )
        )
        with patch.object(workers.operator, "_run", return_value=timeout_probe):
            failed = workers.worker_status(worker_id, expected_kind="browser")
        self.assertEqual(failed["state"], "failed")

        with patch.object(workers.operator, "_run", return_value=result()):
            stopped = workers.worker_stop(worker_id, expected_kind="browser")
        self.assertEqual(stopped["worker"]["state"], "stopped")
        prior = stopped["worker"]["last_observation"]["prior_observation"]
        self.assertEqual(prior["state"], "failed")
        self.assertEqual(prior["properties"]["Result"], "timeout")

        with patch.object(
            workers, "_observe", side_effect=AssertionError("stopped status must not probe systemd")
        ):
            readback = workers.worker_status(worker_id, expected_kind="browser")
        self.assertEqual(readback["state"], "stopped")
        self.assertEqual(
            readback["last_observation"]["terminalization"]["release"]["status"],
            "already-absent",
        )
        self.assertEqual(
            readback["last_observation"]["prior_observation"]["properties"]["Result"],
            "timeout",
        )
        with patch.object(workers.operator, "_run", return_value=result()):
            repeated = workers.worker_stop(worker_id, expected_kind="browser")
        repeated_prior = repeated["worker"]["last_observation"]["prior_observation"]
        self.assertEqual(repeated_prior["state"], "failed")
        self.assertEqual(repeated_prior["properties"]["Result"], "timeout")
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)
        history = workers.worker_list("browser", limit=10, view="history")
        self.assertEqual(history["count"], 1)
        self.assertEqual(history["workers"][0]["state"], "stopped")

    def test_stopped_status_terminalizes_legacy_record_without_observation(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9353, runtime_seconds=60)
        worker = started["worker"]
        workers._update(worker["worker_id"], "stopped")
        not_failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            )
        )

        with patch.object(
            workers, "_observe", side_effect=AssertionError("legacy stopped status must not use full worker probe")
        ), patch.object(workers.operator, "_run", return_value=not_failed_probe) as run:
            reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(reconciled["state"], "stopped")
        terminalization = reconciled["last_observation"]["terminalization"]
        self.assertEqual(terminalization["release"]["status"], "released")
        self.assertEqual(terminalization["cleanup"]["status"], "completed")
        self.assertEqual(terminalization["unit_reset"]["status"], "not-required")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(
            run.call_args.args[0],
            [
                "systemctl",
                "--user",
                "show",
                worker["unit"],
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
            ],
        )
        self.assertIsNone(workers.resources.inspect_resource("port:9353"))
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_stopped_status_migrates_legacy_unprobed_not_required_with_exact_probe(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9354, runtime_seconds=60)
        worker = started["worker"]
        record = workers._row(worker["worker_id"])
        terminalization = {
            "release": workers._release(record),
            "cleanup": workers._cleanup(record),
            "unit_reset": {"status": "not-required"},
        }
        workers._update(
            worker["worker_id"],
            "stopped",
            observation={
                "state": "stopped",
                "stop": result(),
                "observed_at_unix": 123456,
                "terminalization": terminalization,
            },
        )
        failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
            )
        )
        with patch.object(
            workers, "_observe", side_effect=AssertionError("legacy stopped migration must not use full worker probe")
        ), patch.object(
            workers.operator, "_run", side_effect=[failed_probe, result()]
        ) as run:
            migrated = workers.worker_status(
                worker["worker_id"], expected_kind="browser"
            )
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args_list[0].args[0],
            [
                "systemctl",
                "--user",
                "show",
                worker["unit"],
                "--no-pager",
                "--property=LoadState",
                "--property=ActiveState",
                "--property=SubState",
            ],
        )
        self.assertEqual(
            run.call_args_list[1].args[0],
            ["systemctl", "--user", "reset-failed", worker["unit"]],
        )
        unit_reset = migrated["last_observation"]["terminalization"]["unit_reset"]
        self.assertEqual(unit_reset["status"], "reset")
        self.assertEqual(unit_reset["probe"]["status"], "failed")
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def test_stopped_status_retries_incomplete_terminalization_without_full_probe(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            started = workers.browser_start(str(self.binary), port=9352, runtime_seconds=60)
        worker = started["worker"]
        owner = f"worker:{worker['worker_id']}"
        workers.resources.release_resources(owner, ["port:9352"])
        workers.resources.acquire_resources(
            "foreign-owner",
            ["port:9352"],
            purpose="foreign replacement",
            ttl_seconds=60,
        )
        with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
            stopped = workers.worker_stop(worker["worker_id"], expected_kind="browser")
        self.assertEqual(stopped["worker"]["state"], "stopped")
        self.assertEqual(
            stopped["worker"]["last_observation"]["terminalization"]["release"]["status"],
            "partial",
        )
        current = workers.worker_list("browser", limit=10)
        self.assertEqual(current["count"], 1)
        self.assertEqual(
            current["workers"][0]["projection"]["reason"],
            "terminalization-incomplete",
        )

        workers.resources.release_resources("foreign-owner", ["port:9352"])
        not_failed_probe = result(
            stdout=(
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
            )
        )
        with patch.object(
            workers, "_observe", side_effect=AssertionError("stopped retry must not use full worker probe")
        ), patch.object(workers.operator, "_run", return_value=not_failed_probe) as run:
            reconciled = workers.worker_status(worker["worker_id"], expected_kind="browser")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(reconciled["state"], "stopped")
        self.assertEqual(
            reconciled["last_observation"]["terminalization"]["unit_reset"]["status"],
            "not-required",
        )
        self.assertEqual(workers.worker_list("browser", limit=10)["count"], 0)

    def _running_observation(self) -> dict[str, object]:
        return {
            "state": "running",
            "properties": {},
            "probe": result(),
            "observed_at_unix": 1,
        }

    @staticmethod
    def _semantic_link(
        *,
        name: str = "Next",
        target: str = "https://example.invalid/next",
        backend_node_id: str = "101",
    ) -> dict[str, object]:
        return {
            "backend_node_id": backend_node_id,
            "role": "link",
            "name": name,
            "navigation_target_sha256": hashlib.sha256(target.encode("utf-8")).hexdigest(),
        }

    def _semantic_state_payload(
        self,
        *,
        origin: str = "http://device.home.arpa",
        ready_state: str = "complete",
        title: str = "Example Domain",
        main_frame_id: str = "frame-1",
        loader_id: str = "loader-1",
        navigation_entry_id: str = "entry-1",
        elements: list[dict[str, object]] | None = None,
    ) -> dict[str, object]:
        if elements is None:
            elements = [
                {
                    "backend_node_id": "101",
                    "role": "button",
                    "name": "Target",
                }
            ]
        return {
            "schema_version": 1,
            "ok": True,
            "result_code": "ok",
            "state": {
                "origin": origin,
                "ready_state": ready_state,
                "title": title,
                "main_frame_id": main_frame_id,
                "loader_id": loader_id,
                "navigation_entry_id": navigation_entry_id,
                "elements": elements,
            },
        }

    def test_browser_semantic_node_runner_isolates_v8_write_execute_from_operator(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(
                str(self.binary), port=9280, args=["--headless=new"], runtime_seconds=60
            )["worker"]
        record = workers._row(worker["worker_id"])
        fake_target = self.root / "heim-node-tool"
        fake_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_target.chmod(0o755)
        fake_node = self.root / "node"
        fake_node.symlink_to(fake_target)
        payload = self._semantic_state_payload()
        with patch.object(workers.shutil, "which", return_value=str(fake_node)), patch.object(
            workers.operator,
            "_run",
            return_value=result(stdout=json.dumps(payload) + "\n"),
        ) as run:
            observed = workers._run_node_browser_semantic(
                record,
                {
                    "schema_version": 1,
                    "port": 9280,
                    "timeout_ms": 10_000,
                    "op": "read_state",
                },
                timeout_seconds=10,
            )
        self.assertEqual(observed, payload)
        launch = run.call_args.args[0]
        self.assertEqual(
            launch[:7],
            [
                "systemd-run",
                "--user",
                "--quiet",
                "--wait",
                "--collect",
                "--pipe",
                "--same-dir",
            ],
        )
        self.assertIn("--slice=grabowski-workers.slice", launch)
        self.assertIn("--property=NoNewPrivileges=yes", launch)
        self.assertIn("--property=ProtectSystem=full", launch)
        self.assertIn("--property=ProtectHome=read-only", launch)
        self.assertIn("--property=PrivateTmp=yes", launch)
        self.assertIn("--property=MemoryDenyWriteExecute=no", launch)
        self.assertIn(
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", launch
        )
        self.assertIn("--property=RuntimeMaxSec=15s", launch)
        self.assertIn("--property=MemoryMax=512M", launch)
        separator = launch.index("--")
        child = launch[separator + 1 :]
        self.assertEqual(
            child[:5],
            [
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "LANG=C.UTF-8",
                str(fake_node),
            ],
        )
        self.assertNotIn(str(fake_target.resolve()), child[:5])
        self.assertTrue(child[-2].endswith(".mjs"))
        self.assertTrue(child[-1].endswith(".json"))
        self.assertFalse(Path(child[-2]).exists())
        self.assertFalse(Path(child[-1]).exists())

    def test_browser_semantic_node_runner_no_receipt_exposes_only_runner_status(self) -> None:
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers.operator, "_run", return_value=result()
        ):
            worker = workers.browser_start(str(self.binary), port=9281, runtime_seconds=60)[
                "worker"
            ]
        record = workers._row(worker["worker_id"])
        fake_node = self.root / "node-no-receipt"
        fake_node.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_node.chmod(0o755)
        failed = result(returncode=-5)
        failed["stderr"] = "sensitive low-level V8 diagnostic"
        with patch.object(workers.shutil, "which", return_value=str(fake_node)), patch.object(
            workers.operator, "_run", return_value=failed
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                r"runner_returncode=-5, runner_timed_out=false",
            ) as raised:
                workers._run_node_browser_semantic(
                    record,
                    {
                        "schema_version": 1,
                        "port": 9281,
                        "timeout_ms": 10_000,
                        "op": "read_state",
                    },
                    timeout_seconds=10,
                )
        self.assertNotIn("sensitive low-level V8 diagnostic", str(raised.exception))

    def test_browser_semantic_snapshot_id_is_deterministic_and_dom_bound(self) -> None:
        handle_key = b"k" * 32
        state = workers._bounded_browser_state(
            {
                "origin": "http://device.home.arpa",
                "ready_state": "complete",
                "title": "Example",
                "main_frame_id": "frame-1",
                "loader_id": "loader-1",
                "elements": [
                    {
                        "backend_node_id": "101",
                        "role": "button",
                        "name": "Target",
                    }
                ],
            }
        )
        first = workers._browser_snapshot_id("worker-a", state, handle_key)
        second = workers._browser_snapshot_id("worker-a", state, handle_key)
        self.assertEqual(first, second)
        self.assertTrue(workers._is_browser_snapshot_id(first))
        self.assertTrue(first.startswith(workers.BROWSER_SNAPSHOT_ID_PREFIX))

        reloaded_state = {**state, "loader_id": "loader-2"}
        self.assertNotEqual(
            first, workers._browser_snapshot_id("worker-a", reloaded_state, handle_key)
        )
        same_document_state = {**state, "navigation_entry_id": "entry-2"}
        self.assertNotEqual(
            first,
            workers._browser_snapshot_id(
                "worker-a", same_document_state, handle_key
            ),
        )
        self.assertNotEqual(
            first, workers._browser_snapshot_id("worker-b", state, handle_key)
        )
        self.assertNotEqual(
            first, workers._browser_snapshot_id("worker-a", state, b"q" * 32)
        )
        changed_dom = {
            **state,
            "elements": [{**state["elements"][0], "name": "Changed target"}],
        }
        self.assertNotEqual(
            first, workers._browser_snapshot_id("worker-a", changed_dom, handle_key)
        )

    def test_browser_semantic_link_target_digest_is_snapshot_and_handle_bound(self) -> None:
        handle_key = b"k" * 32
        first_element = self._semantic_link(
            name="Issues", target="https://example.invalid/issues"
        )
        second_element = self._semantic_link(
            name="Issues", target="https://example.invalid/pulls"
        )
        base = self._semantic_state_payload(elements=[first_element])["state"]
        changed = self._semantic_state_payload(elements=[second_element])["state"]
        first_state = workers._bounded_browser_state(base)
        changed_state = workers._bounded_browser_state(changed)
        first_snapshot = workers._browser_snapshot_id(
            "worker-a", first_state, handle_key
        )
        changed_snapshot = workers._browser_snapshot_id(
            "worker-a", changed_state, handle_key
        )
        self.assertNotEqual(first_snapshot, changed_snapshot)
        first_handle = workers._browser_element_id(
            "worker-a", first_snapshot, first_state["elements"][0], handle_key
        )
        changed_handle = workers._browser_element_id(
            "worker-a", changed_snapshot, changed_state["elements"][0], handle_key
        )
        self.assertNotEqual(first_handle, changed_handle)
        public = workers._browser_observation("worker-a", first_state, handle_key)
        rendered = json.dumps(public, sort_keys=True)
        self.assertNotIn("navigation_target_sha256", rendered)
        self.assertNotIn("example.invalid", rendered)

    def test_browser_semantic_element_id_is_keyed_snapshot_and_worker_bound(self) -> None:
        handle_key = b"k" * 32
        state = workers._bounded_browser_state(
            self._semantic_state_payload()["state"]
        )
        snapshot_id = workers._browser_snapshot_id("worker-a", state, handle_key)
        element = state["elements"][0]
        first = workers._browser_element_id(
            "worker-a", snapshot_id, element, handle_key
        )
        second = workers._browser_element_id(
            "worker-a", snapshot_id, element, handle_key
        )
        self.assertEqual(first, second)
        self.assertTrue(workers._is_browser_element_id(first))
        self.assertTrue(first.startswith(workers.BROWSER_ELEMENT_ID_PREFIX))
        self.assertNotEqual(
            first,
            workers._browser_element_id(
                "worker-b", snapshot_id, element, handle_key
            ),
        )
        self.assertNotEqual(
            first,
            workers._browser_element_id(
                "worker-a", snapshot_id, element, b"q" * 32
            ),
        )
        changed_state = {
            **state,
            "elements": [{**element, "name": "Changed target"}],
        }
        changed_snapshot_id = workers._browser_snapshot_id(
            "worker-a", changed_state, handle_key
        )
        self.assertNotEqual(
            first,
            workers._browser_element_id(
                "worker-a",
                changed_snapshot_id,
                changed_state["elements"][0],
                handle_key,
            ),
        )

    def test_browser_semantic_handle_key_is_private_per_worker(self) -> None:
        worker_a = self._running_browser(port=9358)
        worker_b = self._running_browser(port=9359)
        record_a = workers._row(worker_a["worker_id"])
        record_b = workers._row(worker_b["worker_id"])
        key_a = workers._browser_semantic_handle_key(record_a)
        key_b = workers._browser_semantic_handle_key(record_b)
        self.assertEqual(len(key_a), 32)
        self.assertEqual(len(key_b), 32)
        self.assertNotEqual(key_a, key_b)
        key_path = Path(record_a["config_path"]).parent / ".semantic-handle-key"
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        rendered = json.dumps(worker_a)
        self.assertNotIn(key_a.hex(), rendered)

    def test_browser_semantic_handle_key_rejects_hard_link(self) -> None:
        worker = self._running_browser(port=9356)
        record = workers._row(worker["worker_id"])
        key_path = Path(record["config_path"]).parent / ".semantic-handle-key"
        linked_path = key_path.with_name(".semantic-handle-key-link")
        os.link(key_path, linked_path)
        try:
            with self.assertRaisesRegex(PermissionError, "metadata is unsafe"):
                workers._browser_semantic_handle_key(record)
        finally:
            linked_path.unlink()

    def test_browser_semantic_legacy_worker_without_handle_key_fails_before_transport(self) -> None:
        worker = self._running_browser(port=9357)
        record = workers._row(worker["worker_id"])
        key_path = Path(record["config_path"]).parent / ".semantic-handle-key"
        key_path.unlink()
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(workers, "_run_node_browser_semantic") as run:
            with self.assertRaisesRegex(
                RuntimeError, "predates semantic handle keys; start a fresh browser worker"
            ):
                workers.browser_semantic_observe(worker["worker_id"])
        run.assert_not_called()

    def test_browser_semantic_gateway_legacy_worker_preserves_fresh_worker_diagnostic(self) -> None:
        worker = self._running_browser(port=9376)
        record = workers._row(worker["worker_id"])
        key_path = Path(record["config_path"]).parent / ".semantic-handle-key"
        key_path.unlink()
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic"
        ) as run, patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "observe"
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "fresh_worker_required")
        self.assertEqual(outcome["effect_state"], "not_applicable")
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertEqual(
            outcome["retry_readback"]["authoritative_readback_state"],
            "unavailable",
        )
        require_mutation.assert_not_called()
        run.assert_not_called()
        self.assertEqual(append_audit.call_count, 1)

    def test_browser_semantic_gateway_legacy_worker_act_is_not_outcome_unknown(self) -> None:
        worker = self._running_browser(port=9377)
        record = workers._row(worker["worker_id"])
        key_path = Path(record["config_path"]).parent / ".semantic-handle-key"
        key_path.unlink()
        snapshot_id = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        element_id = workers.BROWSER_ELEMENT_ID_PREFIX + "b" * 64
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic"
        ) as run, patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=["a" * 64, "b" * 64],
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=snapshot_id,
                action_kind="scroll_into_view",
                element_id=element_id,
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "fresh_worker_required")
        self.assertEqual(outcome["effect_state"], "not_started")
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertFalse(
            outcome["retry_readback"]["authoritative_readback_required"]
        )
        require_mutation.assert_called_once_with("browser_worker")
        run.assert_not_called()
        self.assertEqual(append_audit.call_count, 2)

    def test_browser_semantic_gateway_legacy_worker_navigate_preserves_fresh_worker_diagnostic(self) -> None:
        worker = self._running_browser(port=9378)
        record = workers._row(worker["worker_id"])
        key_path = Path(record["config_path"]).parent / ".semantic-handle-key"
        key_path.unlink()
        snapshot_id = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        navigation_target = "https://example.test/next?token=secret-value"
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic"
        ) as run, patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=snapshot_id,
                action_kind="navigate",
                navigation_target=navigation_target,
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "fresh_worker_required")
        self.assertEqual(outcome["effect_state"], "not_started")
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertFalse(
            outcome["retry_readback"]["authoritative_readback_required"]
        )
        require_mutation.assert_called_once_with("browser_worker")
        run.assert_not_called()
        self.assertEqual(append_audit.call_count, 1)
        self.assertNotIn(navigation_target, repr(outcome))
        self.assertNotIn("secret-value", repr(outcome))

    def test_browser_semantic_observe_bounds_and_redacts_element_projection(self) -> None:
        worker = self._running_browser(port=9360)
        raw_elements = [
            {
                "backend_node_id": str(index + 1),
                "role": "button",
                "name": ("  Target   " + str(index) + "  ") * 40,
                "selector": f"#target-{index}",
                "value": "credential-value-must-not-leak",
                "html": "<button>secret</button>",
            }
            for index in range(100)
        ]
        payload = self._semantic_state_payload(elements=raw_elements)
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(workers, "_update") as update, patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            observation = workers.browser_semantic_observe(worker["worker_id"])
        self.assertEqual(observation["schema_version"], 1)
        self.assertEqual(observation["worker_id"], worker["worker_id"])
        self.assertTrue(workers._is_browser_snapshot_id(observation["snapshot_id"]))
        self.assertEqual(observation["origin"], "http://device.home.arpa")
        self.assertEqual(observation["ready_state"], "complete")
        self.assertEqual(len(observation["elements"]), workers.BROWSER_MAX_ELEMENTS)
        for element in observation["elements"]:
            self.assertEqual(set(element), {"element_id", "role", "name"})
            self.assertTrue(workers._is_browser_element_id(element["element_id"]))
            self.assertLessEqual(len(element["role"]), workers.BROWSER_ELEMENT_ROLE_MAX)
            self.assertLessEqual(len(element["name"]), workers.BROWSER_ELEMENT_NAME_MAX)
        self.assertNotIn("main_frame_id", observation)
        self.assertNotIn("loader_id", observation)
        rendered = json.dumps(observation)
        for hidden_term in (
            "backend_node_id",
            "selector",
            "credential-value-must-not-leak",
            "<button>secret</button>",
            "Runtime.evaluate",
            "Accessibility.getFullAXTree",
            "DOM.resolveNode",
        ):
            self.assertNotIn(hidden_term, rendered)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")
        self.assertNotIn("selector", run.call_args.args[1])
        update.assert_not_called()

    def test_browser_semantic_act_rejects_stale_snapshot_before_effect(self) -> None:
        worker = self._running_browser(port=9361)
        initial_payload = self._semantic_state_payload(title="Before")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=initial_payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        stale_snapshot_id = observation["snapshot_id"]
        element_id = observation["elements"][0]["element_id"]

        changed_payload = self._semantic_state_payload(title="After navigation")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=changed_payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                stale_snapshot_id,
                "scroll_into_view",
                element_id=element_id,
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "stale_snapshot")
        self.assertIsNone(outcome["post_action_snapshot_id"])
        self.assertEqual(outcome["requested_snapshot_id"], stale_snapshot_id)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_act_rejects_semantic_dom_drift_before_effect(self) -> None:
        worker = self._running_browser(port=9362)
        initial_payload = self._semantic_state_payload()
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=initial_payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        changed_payload = self._semantic_state_payload(
            elements=[
                {
                    "backend_node_id": "101",
                    "role": "button",
                    "name": "Target changed in place",
                }
            ]
        )
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=changed_payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "scroll_into_view",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "stale_snapshot")
        run.assert_called_once()

    def test_browser_semantic_act_rejects_tampered_element_handle_before_effect(self) -> None:
        worker = self._running_browser(port=9363)
        payload = self._semantic_state_payload()
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        element_id = observation["elements"][0]["element_id"]
        replacement = "0" if element_id[-1] != "0" else "1"
        tampered = element_id[:-1] + replacement
        self.assertTrue(workers._is_browser_element_id(tampered))
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "scroll_into_view",
                element_id=tampered,
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "element_contract")
        self.assertEqual(outcome["requested_element_id"], tampered)
        run.assert_called_once()

    def test_browser_semantic_act_rejects_cross_worker_element_replay(self) -> None:
        worker_a = self._running_browser(port=9364)
        worker_b = self._running_browser(port=9365)
        payload = self._semantic_state_payload()
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation_a = workers.browser_semantic_observe(worker_a["worker_id"])
            observation_b = workers.browser_semantic_observe(worker_b["worker_id"])
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker_b["worker_id"],
                observation_b["snapshot_id"],
                "scroll_into_view",
                element_id=observation_a["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "element_contract")
        run.assert_called_once()

    def test_browser_semantic_act_local_ui_scroll_uses_only_opaque_element_id(self) -> None:
        worker = self._running_browser(port=9366)
        pre_payload = self._semantic_state_payload(title="Steady")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=pre_payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        snapshot_id = observation["snapshot_id"]
        element_id = observation["elements"][0]["element_id"]

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[pre_payload, pre_payload],
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                snapshot_id,
                "scroll_into_view",
                element_id=element_id,
            )
        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["result_code"], "ok")
        self.assertEqual(outcome["effect_class"], "local_ui")
        self.assertEqual(outcome["requested_element_id"], element_id)
        self.assertEqual(outcome["pre_action_snapshot_id"], snapshot_id)
        self.assertEqual(outcome["post_action_snapshot_id"], snapshot_id)
        self.assertIn("credential_handling_safety", outcome["does_not_establish"])
        self.assertEqual(run.call_count, 2)
        effect_request = run.call_args_list[1].args[1]
        self.assertEqual(effect_request["op"], "scroll_into_view")
        self.assertNotIn("selector", effect_request)
        self.assertEqual(
            effect_request["expected_element"],
            workers._bounded_browser_state(pre_payload["state"])["elements"][0],
        )
        self.assertEqual(
            effect_request["expected_state"],
            workers._bounded_browser_state(pre_payload["state"]),
        )

    def test_browser_semantic_act_maps_adapter_element_toctou_to_stale_snapshot(self) -> None:
        worker = self._running_browser(port=9367)
        pre_payload = self._semantic_state_payload(title="Steady")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=pre_payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        stale_guard_payload = {
            "schema_version": 1,
            "ok": False,
            "result_code": "stale-snapshot",
            "state": None,
        }
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[pre_payload, stale_guard_payload],
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "scroll_into_view",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "stale_snapshot")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args_list[1].args[1]["expected_element"],
            workers._bounded_browser_state(pre_payload["state"])["elements"][0],
        )

    def test_playwright_rejects_remote_endpoint_page_replacement_and_extra_tab(self):
        for scenario in ("read-remote-browser", "read-swapped-page", "read-two-pages"):
            with self.subTest(scenario=scenario):
                execution, result = self._run_browser_semantic_node(scenario)
                self.assertNotEqual(execution.returncode, 0)
                self.assertEqual(result["result_code"], "target-discovery")
                self.assertIsNone(result["state"])

    def test_browser_semantic_node_revalidates_element_without_public_selector(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("Accessibility.getFullAXTree", source)
        self.assertIn("Accessibility.getPartialAXTree", source)
        self.assertIn("DOM.resolveNode", source)
        self.assertIn("Runtime.callFunctionOn", source)
        self.assertIn("Runtime.releaseObject", source)
        self.assertIn("Number.isSafeInteger", source)
        self.assertIn("async function readSemanticElementName", source)
        self.assertIn("function semanticDomAttribute", source)
        self.assertIn("function semanticDomRawAttribute", source)
        self.assertIn("Buffer.byteLength(value, 'utf8') > maxBytes", source)
        self.assertIn("function semanticDomTextSubtreeBlocked", source)
        self.assertIn("function semanticSnapshotString", source)
        self.assertIn("function semanticSnapshotNode", source)
        self.assertIn("function semanticSnapshotPathToTarget", source)
        self.assertIn("function semanticDomVisibilitySubtreeBlocked", source)
        self.assertIn("function semanticSnapshotHasHiddenAncestor", source)
        self.assertIn("function semanticDomValueBearingSubtreeBlocked", source)
        self.assertIn("function semanticSnapshotHasValueBearingAncestor", source)
        self.assertIn("semanticDomValueBearingSubtreeBlocked(node)", source)
        self.assertIn("function semanticSnapshotEffectiveContentEditable", source)
        self.assertIn("semanticDomRawAttribute(node, 'contenteditable', 64)", source)
        self.assertIn("if (value === 'false') return {ok: true, editable: false}", source)
        self.assertIn("function semanticFilterOpacityVisibility", source)
        self.assertIn("function semanticLayoutVisibility", source)
        self.assertIn("normalizedClipPath", source)
        self.assertIn("normalizedClip", source)
        self.assertIn("normalizedMaskImage", source)
        self.assertIn("function semanticOverflowClipping", source)
        self.assertIn("function semanticCssColorVisibility", source)
        self.assertIn("function semanticTextPaintVisibility", source)
        self.assertIn("current === targetIndex", source)
        self.assertIn("current === nodeIndex", source)
        self.assertIn("function semanticLayoutBoundsWithinClipping", source)
        self.assertIn("function semanticSnapshotBoundsWithinClippingAncestors", source)
        self.assertIn("function semanticSnapshotContentDocumentOwners", source)
        self.assertIn("function semanticSnapshotEmbeddingChainVisible", source)
        self.assertIn("contentDocumentIndex", source)
        self.assertIn("function semanticSnapshotTargetAncestorsLayoutVisible", source)
        self.assertIn("strings, layoutStyles[layoutIndex], current === targetIndex", source)
        self.assertIn("function semanticFrameIds", source)
        self.assertIn("async function readSemanticDesignModes", source)
        self.assertIn("Page.createIsolatedWorld", source)
        self.assertIn("worldName: 'grabowski-semantic-design-mode-v1'", source)
        self.assertIn("grantUniveralAccess: false", source)
        self.assertIn("contextId,", source)
        self.assertIn("expression: 'document.designMode'", source)
        self.assertIn("function semanticDesignModesAllOff", source)
        self.assertIn("async function captureSemanticVisibleSnapshot", source)
        self.assertIn("DOMSnapshot.captureSnapshot", source)
        self.assertIn("computedStyles: ['visibility', 'opacity', 'content-visibility', 'filter', 'clip-path', 'clip', 'overflow-x', 'overflow-y', 'color', '-webkit-text-fill-color', 'mask-image', 'contain', 'backface-visibility']", source)
        self.assertIn("function semanticPaintContainment", source)
        self.assertIn("includePaintOrder: false", source)
        self.assertIn("includeDOMRects: false", source)
        self.assertIn("function semanticVisibleTextFromSnapshot", source)
        self.assertIn("nodes.parentIndex", source)
        self.assertIn("layout.nodeIndex", source)
        self.assertIn("layout.styles", source)
        self.assertIn("layout.bounds", source)
        self.assertIn("layout.text", source)
        self.assertIn("function semanticLayoutBoundsVisibility", source)
        self.assertIn("function semanticLayoutBoundsWithinDocument", source)
        self.assertIn("document.contentWidth", source)
        self.assertIn("document.contentHeight", source)
        self.assertIn("parsed.box.width >= 0.5 && parsed.box.height >= 0.5", source)
        self.assertNotIn("function boundedSemanticDomText", source)
        self.assertIn("'input', 'textarea', 'select', 'option', 'optgroup', 'output', 'meter', 'progress'", source)
        self.assertIn("'textbox', 'searchbox', 'combobox', 'listbox', 'option', 'slider', 'spinbutton'", source)
        self.assertIn("'scrollbar', 'progressbar', 'meter'", source)
        self.assertIn("contentEditable.value.trim().toLowerCase() !== 'false'", source)
        self.assertIn(".toLowerCase().trim().split(/\\s+/).filter(Boolean)", source)
        self.assertIn("const rawRole = semanticDomRawAttribute(node, 'role', 512)", source)
        self.assertIn("if (!rawRole.valid) return true", source)
        self.assertIn("roleTokens.some((token) => valueBearingRoles.has(token))", source)
        self.assertIn("semanticDomRawAttribute(node, 'hidden', 64)", source)
        self.assertIn("semanticDomRawAttribute(node, 'aria-hidden', 64)", source)
        self.assertIn("semanticDomRawAttribute(node, 'inert', 64)", source)
        self.assertIn("if (semanticDomTextSubtreeBlocked(targetNode))", source)
        self.assertIn("if (semanticDomTextSubtreeBlocked(node))", source)
        self.assertIn("if (!visibility.visible)", source)
        name_reader = source[
            source.index("async function readSemanticElementName") :
            source.index("function sha256Text")
        ]
        self.assertIn("DOM.describeNode", name_reader)
        self.assertIn("depth: 0", name_reader)
        self.assertNotIn("depth: 6", name_reader)
        self.assertIn("node.localName === 'svg'", source)
        self.assertIn("node.backendNodeId !== backendNodeId", name_reader)
        self.assertNotIn("node.backendDOMNodeId !== backendNodeId", name_reader)
        self.assertIn("semanticDomAttribute(node, 'aria-label')", name_reader)
        self.assertIn("semanticDomAttribute(node, 'title')", name_reader)
        self.assertIn("semanticDomAttribute(node, 'placeholder')", name_reader)
        self.assertIn("candidates.find((candidate) => Boolean(candidate))", name_reader)
        self.assertIn("'button', 'link', 'tab', 'menuitem', 'treeitem', 'heading'", name_reader)
        self.assertNotIn("DOM.resolveNode", name_reader)
        self.assertNotIn("Runtime.callFunctionOn", name_reader)
        self.assertNotIn("attr('value')", source)
        self.assertGreaterEqual(source.count("await readSemanticElementName("), 2)
        self.assertNotIn("document.querySelector", source)
        verify = "const objectId = await verifyElementImmediately(expectedElement);"
        effect = "effect = await call('Runtime.callFunctionOn'"
        release = "await call('Runtime.releaseObject', {objectId});"
        self.assertIn(verify, source)
        self.assertIn(effect, source)
        self.assertIn(release, source)
        scroll_section = source.index("request.op === 'scroll_into_view'")
        verify_index = source.index(verify, scroll_section)
        effect_index = source.index(effect, scroll_section)
        release_index = source.index(release, scroll_section)
        self.assertLess(verify_index, effect_index)
        self.assertLess(effect_index, release_index)

    def test_browser_semantic_act_read_state_performs_no_separate_effect_call(self) -> None:
        worker = self._running_browser(port=9368)
        payload = self._semantic_state_payload(title="Read only")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        snapshot_id = observation["snapshot_id"]

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"], snapshot_id, "read_state"
            )
        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["effect_class"], "read")
        self.assertIsNone(outcome["requested_element_id"])
        self.assertEqual(outcome["post_action_snapshot_id"], snapshot_id)
        run.assert_called_once()

    def test_browser_semantic_activate_requires_link_role_before_effect(self) -> None:
        worker = self._running_browser(port=9386)
        before = self._semantic_state_payload(title="Button page")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "activate",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "element_contract")
        self.assertEqual(outcome["effect_class"], "network_navigation")
        self.assertEqual(outcome["effect_state"], "not_started")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_activate_link_uses_correlated_adapter_roundtrip(self) -> None:
        worker = self._running_browser(port=9387)
        link = self._semantic_link(name="Issues 20", target="https://github.com/heimgewebe/grabowski/issues")
        before = self._semantic_state_payload(
            title="Repository", loader_id="loader-before", elements=[link]
        )
        after = self._semantic_state_payload(
            origin="https://github.com",
            title="Issues",
            loader_id="loader-after",
            navigation_entry_id="entry-after",
            elements=[link],
        )
        after["navigation_correlation"] = "new-document"
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, after]
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "activate",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["effect_class"], "network_navigation")
        self.assertEqual(outcome["effect_state"], "observed")
        self.assertEqual(outcome["requested_element_id"], observation["elements"][0]["element_id"])
        self.assertIsNone(outcome["target_hmac_sha256"])
        self.assertNotEqual(outcome["post_action_snapshot_id"], observation["snapshot_id"])
        self.assertEqual([call.args[1]["op"] for call in run.call_args_list], ["read_state", "activate"])
        activation_request = run.call_args_list[1].args[1]
        self.assertNotIn("navigation_target", activation_request)
        self.assertEqual(activation_request["expected_element"]["role"], "link")
        self.assertEqual(activation_request["expected_state"], workers._bounded_browser_state(before["state"]))

    def test_browser_semantic_activate_adapter_stale_guard_is_not_started(self) -> None:
        worker = self._running_browser(port=9388)
        link = self._semantic_link()
        before = self._semantic_state_payload(elements=[link])
        stale = {
            "schema_version": 1,
            "ok": False,
            "result_code": "stale-snapshot",
            "state": None,
        }
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, stale]
        ):
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "activate",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "stale_snapshot")
        self.assertEqual(outcome["effect_state"], "not_started")

    def test_browser_semantic_activate_uncorrelated_is_outcome_unknown(self) -> None:
        worker = self._running_browser(port=9389)
        link = self._semantic_link()
        before = self._semantic_state_payload(elements=[link])
        uncorrelated = {
            "schema_version": 1,
            "ok": False,
            "result_code": "navigation-uncorrelated",
            "state": None,
        }
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, uncorrelated]
        ):
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "activate",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "outcome_unknown")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertIsNone(outcome["post_action_snapshot_id"])

    def test_browser_semantic_node_activate_is_anchor_navigation_not_click(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("request.op === 'activate'", source)
        self.assertIn("expected.role !== 'link'", source)
        self.assertIn("DOM.getDocument", source)
        self.assertIn("DOM.describeNode", source)
        self.assertIn("createHash", source)
        self.assertIn("navigation_target_sha256", source)
        self.assertIn("rawHref.includes(String.fromCharCode(92))", source)
        self.assertIn("performCorrelatedNavigation", source)
        link_start = source.index("async function readLinkNavigationTarget")
        link_end = source.index("async function performCorrelatedNavigation", link_start)
        link_source = source[link_start:link_end]
        self.assertNotIn("this.href", link_source)
        self.assertNotIn("Runtime.callFunctionOn", link_source)
        link_section = source[
            source.index("} else if (request.op === 'activate')"):
            source.index("} else if (request.op === 'scroll_into_view')")
        ]
        self.assertNotIn("this.click()", link_section)
        self.assertNotIn("dispatchEvent(new MouseEvent", link_section)

    def test_browser_semantic_navigate_requires_a_conservative_target(self) -> None:
        snapshot_id = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        invalid_targets = (
            None,
            "",
            " example.com",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user:password@example.invalid/private",
            "https://example.invalid/path\nnext",
            "https://example.invalid:0/",
        )
        for target in invalid_targets:
            with self.subTest(target=target), self.assertRaises(ValueError):
                workers.browser_semantic_act(
                    "0" * 20,
                    snapshot_id,
                    "navigate",
                    navigation_target=target,
                )

    def test_browser_semantic_navigation_target_digest_is_worker_keyed(self) -> None:
        worker_a = self._running_browser(port=9384)
        worker_b = self._running_browser(port=9385)
        target = "https://private.invalid/path?secret=must-not-leak"
        record_a = workers._row(worker_a["worker_id"])
        record_b = workers._row(worker_b["worker_id"])

        digest_a = workers._browser_navigation_target_digest(
            worker_a["worker_id"],
            target,
            workers._browser_semantic_handle_key(record_a),
        )
        digest_b = workers._browser_navigation_target_digest(
            worker_b["worker_id"],
            target,
            workers._browser_semantic_handle_key(record_b),
        )

        self.assertRegex(digest_a, r"^[0-9a-f]{64}$")
        self.assertRegex(digest_b, r"^[0-9a-f]{64}$")
        self.assertNotEqual(digest_a, digest_b)
        self.assertNotIn(target, digest_a)
        self.assertNotIn(target, digest_b)

    def test_browser_semantic_adapter_selects_chrome_cdp_boundary(self) -> None:
        worker = self._running_browser(port=9382)
        record = workers._row(worker["worker_id"])

        adapter = workers._browser_semantic_adapter(record, timeout_seconds=10)

        self.assertIsInstance(adapter, workers.CDPAdapter)
        self.assertIsInstance(adapter, workers.ChromeCDPAdapter)

    def test_browser_semantic_navigate_uses_one_correlated_adapter_roundtrip(self) -> None:
        worker = self._running_browser(port=9378)
        before = self._semantic_state_payload(title="Before", loader_id="loader-before")
        after = self._semantic_state_payload(
            origin="https://example.invalid",
            title="After",
            loader_id="loader-after",
            navigation_entry_id="entry-after",
        )
        after["navigation_correlation"] = "new-document"
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[before, after],
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "navigate",
                navigation_target="https://example.invalid/path?view=semantic",
            )

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["result_code"], "ok")
        self.assertEqual(outcome["effect_class"], "network_navigation")
        self.assertEqual(outcome["effect_state"], "observed")
        self.assertEqual(outcome["pre_action_snapshot_id"], observation["snapshot_id"])
        self.assertNotEqual(
            outcome["post_action_snapshot_id"], observation["snapshot_id"]
        )
        self.assertEqual(
            outcome["post_action_snapshot_id"], outcome["observation"]["snapshot_id"]
        )
        self.assertEqual(
            [call.args[1]["op"] for call in run.call_args_list],
            ["read_state", "navigate"],
        )
        self.assertEqual(
            run.call_args_list[1].args[1]["navigation_target"],
            "https://example.invalid/path?view=semantic",
        )
        self.assertEqual(
            run.call_args_list[1].args[1]["expected_state"],
            workers._bounded_browser_state(before["state"]),
        )
        self.assertNotIn("navigation_target", json.dumps(outcome, sort_keys=True))

    def test_browser_semantic_navigate_ack_without_readback_fails_closed(self) -> None:
        worker = self._running_browser(port=9379)
        before = self._semantic_state_payload(title="Before")
        observation_failure = {
            "schema_version": 1,
            "ok": False,
            "result_code": "transport",
            "state": None,
        }
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[before, observation_failure],
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "navigate",
                navigation_target="https://example.invalid/",
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "outcome_unknown")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertIsNone(outcome["post_action_snapshot_id"])
        self.assertEqual(outcome["observation"]["snapshot_id"], observation["snapshot_id"])
        self.assertEqual(run.call_count, 2)

    def test_browser_semantic_navigate_error_text_is_unknown_with_fresh_readback(self) -> None:
        worker = self._running_browser(port=9380)
        before = self._semantic_state_payload(title="Before")
        navigation_error = {
            "schema_version": 1,
            "ok": False,
            "result_code": "navigation-error",
            "state": None,
        }
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[before, navigation_error],
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "navigate",
                navigation_target="https://example.invalid/",
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "navigation_failed")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertIsNone(outcome["post_action_snapshot_id"])
        self.assertEqual(outcome["observation"]["snapshot_id"], observation["snapshot_id"])
        self.assertEqual(run.call_count, 2)

    def test_visible_text_observation_is_explicit_origin_bound_and_rendered(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        execution, payload = self._run_browser_semantic_node("read-visible-text")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(payload["state"]["elements"], [])
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text", observation_filter=selection
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        rows = payload["state"]["elements"]
        self.assertEqual([row["role"] for row in rows], ["text", "text"])
        self.assertEqual(rows[0]["name"], "Bitte bis Montag anrufen")
        self.assertTrue(rows[1]["name"].startswith("Termin Dienstag "))
        self.assertEqual(len(rows[1]["name"]), 160)
        self.assertNotIn("secret", json.dumps(rows))
        self.assertTrue(all(row["navigation_target_sha256"] is None for row in rows))
        self.assertEqual(payload["state"]["text_coverage"], {
            "inspected": 7, "unverified": 0, "truncated": False
        })
        self.assertEqual(payload["state"]["text_frame_coverage"], {
            "captured_documents": 2, "scanned_documents": 1,
            "omitted_same_origin": 1, "omitted_other_origin": 0,
            "omitted_unknown_origin": 0,
        })
        for scenario in ("read-visible-text-ax-unavailable", "read-visible-text-child-unavailable"):
            with self.subTest(scenario=scenario):
                execution, payload = self._run_browser_semantic_node(scenario, observation_filter=selection)
                self.assertEqual(execution.returncode, 0, execution.stderr)
                self.assertEqual([r["name"] for r in payload["state"]["elements"]],
                                 [r["name"] for r in rows])
                self.assertEqual(payload["state"]["text_coverage"]["unverified"], 0)
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text-partial", observation_filter=selection
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual([r["name"] for r in payload["state"]["elements"]], [rows[1]["name"]])
        self.assertEqual(payload["state"]["text_coverage"]["unverified"], 1)
        self.assertNotIn("secret", json.dumps(payload["state"]["elements"]))
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text-empty-element-style", observation_filter=selection
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(payload["state"]["elements"], [])
        self.assertGreater(payload["state"]["text_coverage"]["unverified"], 0)
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text", observation_filter={**selection, "name_contains": "MONTAG"}
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual([r["name"] for r in payload["state"]["elements"]], ["Bitte bis Montag anrufen"])
        for scenario, scope in (
            ("read-visible-text", {**selection, "expected_origin": "https://other.invalid"}),
            ("read-visible-text-wrong-root", selection),
            ("read-visible-text-wrong-frame", selection),
            ("read-visible-text-root-editable", selection),
            ("read-visible-text-invalid-layout", selection),
            ("read-visible-text-navigation-drift", selection),
        ):
            with self.subTest(scenario=scenario, scope=scope):
                execution, payload = self._run_browser_semantic_node(scenario, observation_filter=scope)
                self.assertNotEqual(execution.returncode, 0)
                self.assertFalse(payload["ok"])
                self.assertIsNone(payload["state"])

    def test_visible_text_snapshot_attributes_only_require_proof_values(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text-empty-class", observation_filter=selection
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        state = payload["state"]
        self.assertEqual(len(state["elements"]), 2)
        self.assertEqual(state["elements"][0]["name"], "Bitte bis Montag anrufen")
        self.assertTrue(state["elements"][1]["name"].startswith("Termin Dienstag "))
        self.assertEqual(state["text_coverage"]["unverified"], 0)
        self.assertNotIn("secret", json.dumps(state["elements"]))
        for attribute in ("hidden", "inert", "editable"):
            with self.subTest(attribute=attribute):
                execution, payload = self._run_browser_semantic_node(
                    "read-visible-text-empty-" + attribute, observation_filter=selection
                )
                self.assertEqual(execution.returncode, 0, execution.stderr)
                self.assertEqual(payload["state"]["elements"], [])
                self.assertEqual(payload["state"]["text_coverage"]["unverified"], 0)
        for malformed in ("malformed-proof", "malformed-name", "duplicate-proof"):
            with self.subTest(malformed=malformed):
                execution, payload = self._run_browser_semantic_node(
                    "read-visible-text-" + malformed, observation_filter=selection
                )
                self.assertEqual(execution.returncode, 0, execution.stderr)
                self.assertEqual(payload["state"]["elements"], [])
                self.assertGreater(payload["state"]["text_coverage"]["unverified"], 0)

    def test_visible_text_duplicate_layout_rows_are_local_failures(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        for scenario, expected_count, expected_unverified in (
            ("read-visible-text-duplicate-unrelated", 2, 0),
            ("read-visible-text-duplicate-target", 1, 1),
            ("read-visible-text-duplicate-ancestor", 0, 3),
        ):
            with self.subTest(scenario=scenario):
                execution, payload = self._run_browser_semantic_node(
                    scenario, observation_filter=selection
                )
                self.assertEqual(execution.returncode, 0, execution.stderr)
                state = payload["state"]
                self.assertEqual(len(state["elements"]), expected_count)
                self.assertEqual(state["text_coverage"]["unverified"], expected_unverified)
                self.assertEqual(state["text_coverage"]["inspected"], 7)
                self.assertNotIn("secret", json.dumps(state["elements"]))
                if expected_count == 1:
                    self.assertTrue(state["elements"][0]["name"].startswith("Termin Dienstag "))

    def test_visible_text_coverage_reports_both_bounds(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text-capped", observation_filter=selection
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(len(payload["state"]["elements"]), 80)
        self.assertEqual(payload["state"]["text_coverage"], {
            "inspected": 80, "unverified": 0, "truncated": True
        })
        execution, payload = self._run_browser_semantic_node(
            "read-visible-text-capped",
            observation_filter={**selection, "name_contains": "unmatched"},
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(payload["state"]["elements"], [])
        self.assertEqual(payload["state"]["text_coverage"], {
            "inspected": 512, "unverified": 0, "truncated": True
        })
        for scenario, expected in (
            ("read-visible-text-root-editable", "text-snapshot-unavailable"),
            ("read-visible-text-wrong-frame", "text-root-unavailable"),
            ("read-visible-text-invalid-layout", "text-layout-unavailable"),
        ):
            with self.subTest(scenario=scenario):
                execution, payload = self._run_browser_semantic_node(
                    scenario, observation_filter=selection
                )
                self.assertNotEqual(execution.returncode, 0)
                self.assertEqual(payload["result_code"], expected)
                self.assertIsNone(payload["state"])

    def test_visible_text_coverage_public_contract(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        coverage = {"inspected": 7, "unverified": 2, "truncated": True}
        raw = {
            "origin": "https://before.invalid", "ready_state": "complete",
            "title": "Synthetic", "main_frame_id": "main-frame", "loader_id": "loader",
            "navigation_entry_id": "1", "elements": [],
            "observation_filter": selection, "text_coverage": coverage,
        }
        state = workers._bounded_browser_state(raw)
        self.assertEqual(state["text_coverage"], coverage)
        observation = workers._browser_observation("a" * 20, state, b"k" * 32)
        public = workers._browser_public_observation(observation)
        self.assertEqual(public["text_coverage"], coverage)
        self.assertNotIn("origin", public)
        self.assertNotIn("title", public)
        for malformed in (None, {}, {"inspected": 1, "unverified": 2, "truncated": False},
                          {"inspected": 513, "unverified": 0, "truncated": False},
                          {"inspected": True, "unverified": 0, "truncated": False},
                          {"inspected": 1, "unverified": 0, "truncated": 1}):
            with self.subTest(coverage=malformed), self.assertRaises(workers._BrowserSemanticError):
                workers._bounded_browser_state({**raw, "text_coverage": malformed})
        with self.assertRaises(workers._BrowserSemanticError):
            workers._bounded_browser_state({**raw, "observation_filter": None})

    def test_visible_text_frame_coverage_public_contract(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        coverage = {
            "captured_documents": 4, "scanned_documents": 1,
            "omitted_same_origin": 1, "omitted_other_origin": 1,
            "omitted_unknown_origin": 1,
        }
        raw = {
            "origin": "https://before.invalid", "ready_state": "complete",
            "title": "Synthetic", "main_frame_id": "main-frame", "loader_id": "loader",
            "navigation_entry_id": "1", "elements": [], "observation_filter": selection,
            "text_coverage": {"inspected": 1, "unverified": 0, "truncated": False},
            "text_frame_coverage": coverage,
        }
        state = workers._bounded_browser_state(raw)
        observation = workers._browser_observation("a" * 20, state, b"k" * 32)
        public = workers._browser_public_observation(observation)
        self.assertEqual(public["text_frame_coverage"], coverage)
        self.assertNotIn("https://before.invalid", repr(public))
        for malformed in (None, {}, {**coverage, "scanned_documents": 2},
                          {**coverage, "omitted_same_origin": True},
                          {**coverage, "captured_documents": 33},
                          {**coverage, "omitted_unknown_origin": 0},
                          {**coverage, "origin": "https://private.invalid"}):
            with self.subTest(coverage=malformed), self.assertRaises(workers._BrowserSemanticError):
                workers._bounded_browser_state({**raw, "text_frame_coverage": malformed})
        with self.assertRaises(workers._BrowserSemanticError):
            workers._bounded_browser_state({
                **raw, "observation_filter": None, "text_coverage": None,
            })

    def test_visible_text_scope_cannot_authorize_actions(self) -> None:
        selection = {"role": "text", "expected_origin": "https://before.invalid"}
        self.assertEqual(workers._normalize_browser_observation_filter(selection), selection)
        for bad in ({"role": "text"}, {**selection, "expected_origin": "https://before.invalid/path"},
                    {**selection, "expected_origin": "https://name:password@before.invalid"},
                    {"role": "button", "expected_origin": "https://before.invalid"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                workers._normalize_browser_observation_filter(bad)
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers, "browser_semantic_act"
        ) as act:
            with self.assertRaisesRegex(ValueError, "read-only"):
                workers.browser_semantic_gateway("a" * 20, "act", observation_filter=selection)
            act.assert_not_called()

    def test_selected_ax_observation_reaches_late_searchbox_and_link(self) -> None:
        execution, unfiltered = self._run_browser_semantic_node("read-large-selection")
        self.assertEqual(execution.returncode, 0)
        self.assertEqual(len(unfiltered["state"]["elements"]), 80)
        self.assertTrue(all(x["role"] == "heading" for x in unfiltered["state"]["elements"]))
        for selection, expected_role, expected_name, expected_id in (
            ({"role": "textbox"}, "textbox", "Quellen durchsuchen", "301"),
            ({"role": "link", "name_contains": "titan"}, "link", "Titan in Benin", "302"),
        ):
            with self.subTest(selection=selection):
                execution, payload = self._run_browser_semantic_node(
                    "read-large-selection", observation_filter=selection
                )
                self.assertEqual(execution.returncode, 0, execution.stderr)
                state = payload["state"]
                self.assertEqual(state["observation_filter"], selection)
                self.assertEqual(len(state["elements"]), 1)
                row = state["elements"][0]
                self.assertEqual((row["role"], row["name"], row["backend_node_id"]),
                                 (expected_role, expected_name, expected_id))
                self.assertNotIn("credential-value-must-not-leak", json.dumps(state))
                self.assertNotIn("secret-value", json.dumps(state))
                self.assertNotIn("Titan hidden", json.dumps(state))
        execution, payload = self._run_browser_semantic_node(
            "scroll-large-selection", observation_filter={"role": "textbox"}
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(payload["ok"])

    def test_selected_enter_readback_requires_visible_effect_in_scope(self) -> None:
        # Enter changes only a result link, not the selected textbox or page identity.
        # A dispatch ACK is not sufficient to certify an observed effect.
        for selection, observed in (
            ({"role": "textbox"}, False),
            (None, True),
            ({"name_contains": "Quellen"}, True),
        ):
            with self.subTest(selection=selection):
                execution, payload = self._run_browser_semantic_node(
                    "enter-selection-readback", observation_filter=selection
                )
                counts = json.loads(execution.stderr.strip().splitlines()[-1])
                self.assertEqual(counts["enterDown"], 1)
                self.assertEqual(counts["enterUp"], 1)
                self.assertGreaterEqual(counts["resultReads"], 1)
                self.assertEqual(payload["ok"], observed)
                if observed:
                    self.assertEqual(execution.returncode, 0)
                    self.assertEqual(payload["result_code"], "ok")
                    self.assertEqual(
                        [(row["role"], row["name"]) for row in payload["state"]["elements"]],
                        [("textbox", "Quellen durchsuchen"), ("link", "Quellen Ergebnis")],
                    )
                else:
                    self.assertNotEqual(execution.returncode, 0)
                    self.assertEqual(payload["result_code"], "navigation-uncorrelated")
                    self.assertIsNone(payload["state"])

    def test_selected_enter_unknown_allows_fresh_readback_not_retry(self) -> None:
        worker = self._running_browser(port=9783)
        worker_id = worker["worker_id"]
        target = {"role": "textbox"}
        result_filter = {"role": "link", "name_contains": "Quellen"}
        before = self._semantic_state_payload(elements=[{
            "backend_node_id": "301", "role": "textbox", "name": "Quellen durchsuchen",
        }])
        before["state"]["observation_filter"] = target
        unknown = {
            "schema_version": 1, "ok": False,
            "result_code": "navigation-uncorrelated", "state": None,
        }
        after = self._semantic_state_payload(elements=[self._semantic_link(
            name="Quellen Ergebnis", target="https://example.invalid/research",
            backend_node_id="302",
        )])
        after["state"]["observation_filter"] = result_filter
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, before, unknown, after]
        ) as transport, patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64):
            first = workers.browser_semantic_observe(worker_id, observation_filter=target)
            outcome = workers.grabowski_browser_worker_semantic(
                worker_id, "act", snapshot_id=first["snapshot_id"], action_kind="press_enter",
                element_id=first["elements"][0]["element_id"], observation_filter=target,
            )
            fresh = workers.browser_semantic_observe(worker_id, observation_filter=result_filter)
        self.assertEqual(
            [call.args[1]["op"] for call in transport.call_args_list],
            ["read_state", "read_state", "press_enter", "read_state"],
        )
        self.assertEqual(
            [call.args[1].get("observation_filter") for call in transport.call_args_list],
            [target, target, target, result_filter],
        )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "outcome_unknown")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertIsNone(outcome["post_action_snapshot_id"])
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertTrue(outcome["retry_readback"]["authoritative_readback_required"])
        self.assertFalse(outcome["retry_readback"]["readback_grants_retry_authority"])
        self.assertEqual(fresh["elements"][0]["role"], "link")
        self.assertEqual(fresh["elements"][0]["name"], "Quellen Ergebnis")
        self.assertNotEqual(first["snapshot_id"], fresh["snapshot_id"])

    def test_name_filter_accepts_unrelated_layout_fragments_only(self) -> None:
        for location, needle, expected_count in (
            ("unrelated", "onboarding", 1),
            ("unrelated", "absent", 0),
            ("target", "onboarding", None),
            ("ancestor", "onboarding", None),
            ("descendant", "onboarding", None),
        ):
            with self.subTest(location=location, needle=needle):
                execution, payload = self._run_browser_semantic_node(
                    f"read-name-duplicate-{location}",
                    observation_filter={"role": "button", "name_contains": needle},
                )
                if expected_count is None:
                    self.assertNotEqual(execution.returncode, 0)
                    self.assertEqual(payload["result_code"], "name-incomplete")
                    self.assertIsNone(payload["state"])
                else:
                    self.assertEqual(execution.returncode, 0, execution.stderr)
                    names = [e["name"] for e in payload["state"]["elements"]]
                    self.assertEqual(len(names), expected_count)
                    if names:
                        self.assertTrue(names[0].startswith("Dismiss onboarding "))
                        self.assertNotIn("secret", names[0])

    def test_selected_ax_name_lookup_failure_is_not_an_empty_match(self) -> None:
        selection = {"role": "button", "name_contains": "onboarding"}
        for scenario in ("read-name-lookup-failure", "read-name-snapshot-failure"):
            with self.subTest(scenario=scenario):
                execution, payload = self._run_browser_semantic_node(
                    scenario, observation_filter=selection
                )
                self.assertNotEqual(execution.returncode, 0)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["result_code"], "name-incomplete")
                self.assertIsNone(payload["state"])
        execution, payload = self._run_browser_semantic_node(
            "read-name-fallback", observation_filter={"role": "button", "name_contains": "absent"}
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertEqual(payload["state"]["elements"], [])

    def test_crop_and_navigation_binding(self):
        normalize = workers._normalize_browser_observation_filter
        origin = "https://example.org"
        link = {"role": "link", "expected_origin": origin, "name_contains": "Back"}
        self.assertEqual(normalize(link), link)
        crop = {"role": "visual", "expected_origin": origin, "x": "16", "y": "35",
                "left": "220", "top": "100"}
        self.assertEqual(normalize(crop), {"role": "visual", "expected_origin": origin,
                                           "x": "236", "y": "135"})
        for invalid in (dict(crop, x="640"), dict(crop, y="400"), dict(crop, left="32767"),
                        dict(crop, top="-1"), dict(crop, x=1), {k:v for k,v in crop.items() if k != "left"}):
            with self.assertRaises(ValueError):
                normalize(invalid)

    def test_observation_filter_validation_and_snapshot_scope(self) -> None:
        for bad in ({}, {"selector": "#password"}, {"role": "password"},
                    {"name_contains": ""}, {"name_contains": "x" * 161},
                    {"name_contains": "x" + chr(0) + "y"}, {"role": 10}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                workers._normalize_browser_observation_filter(bad)
        self.assertEqual(
            workers._normalize_browser_observation_filter({"name_contains": "  Titan   in Benin "}),
            {"name_contains": "Titan in Benin"},
        )
        state = workers._bounded_browser_state(self._semantic_state_payload()["state"])
        key = b"k" * 32
        selected = {**state, "observation_filter": {"role": "button"}}
        self.assertNotEqual(
            workers._browser_snapshot_id("worker", state, key),
            workers._browser_snapshot_id("worker", selected, key),
        )

    def test_partial_button_labels_are_positive_read_only_evidence(self) -> None:
        worker = self._running_browser(port=9782)
        origin = "https://example.org"
        query = {"role": "button", "name_contains": "Target", "expected_origin": origin}
        failure = {"ok": False, "result_code": "name-incomplete", "state": None}
        rows = [{"backend_node_id": str(i), "role": "button", "name": label}
                for i, label in enumerate(["", "Target", "Private sibling", "Target 2"], 1)]

        def response(items, scope):
            payload = self._semantic_state_payload(elements=items, origin=origin)
            payload["state"]["observation_filter"] = scope
            return payload

        def read(items, selection=query, code="name-incomplete"):
            with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                workers, "_run_node_browser_semantic",
                side_effect=[dict(failure, result_code=code), response(items, {"role": "button"})],
            ) as transport:
                observation = workers.browser_semantic_observe(
                    worker["worker_id"], observation_filter=selection
                )
                self.assertEqual(transport.call_args.args[1]["observation_filter"], {"role": "button"})
                return workers._browser_public_observation(observation)

        heading = dict(query, role="heading")
        self.assertEqual(workers._normalize_browser_observation_filter(heading), heading)
        self.assertEqual(workers._browser_outcome_code_from_node("name-incomplete"), "name_incomplete")
        view = read(rows)
        self.assertEqual([e["name"] for e in view["elements"]], ["Target", "Target 2"])
        self.assertEqual(view["name_coverage"], {"inspected": 4, "unnamed": 1, "read_only": True})
        self.assertNotIn("Private sibling", json.dumps(view))
        one = read(rows[:2])
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=response(rows[1:2], query)
        ) as transport:
            outcome = workers.browser_semantic_act(
                worker["worker_id"], one["snapshot_id"], "click_button",
                element_id=one["elements"][0]["element_id"], observation_filter=query,
            )
            self.assertEqual(outcome["result_code"], "stale_snapshot")
            transport.assert_called_once()
        for items, selection, code, expected in (
            (rows[:1], query, "name-incomplete", "name-incomplete"),
            (rows[1:], query, "name-incomplete", "name-incomplete"),
            (rows, dict(query, expected_origin="https://other.invalid"), "name-incomplete", "name-incomplete"),
            (rows, dict(query, context_scope_role="group", context_text_exact="Group"), "name-incomplete", "name-incomplete"),
            (rows, query, "protocol", "protocol"),
            (rows, query, "transport", "transport"),
            ([dict(rows[i % 4], backend_node_id=str(i+1)) for i in range(80)], query, "name-incomplete", "name-incomplete"),
        ):
            with self.subTest(expected=expected, size=len(items)), self.assertRaises(
                workers._BrowserSemanticError
            ) as error:
                read(items, selection, code)
            self.assertEqual(error.exception.result_code, expected)

    def test_scoped_handle_requires_same_filter_and_adapter_readback(self) -> None:
        worker = self._running_browser(port=9782)
        selection = {"role": "textbox", "name_contains": "Quellen"}
        payload = self._semantic_state_payload(elements=[{
            "backend_node_id": "301", "role": "textbox", "name": "Quellen durchsuchen",
            "value": "credential-value-must-not-leak",
        }])
        scoped = {**payload, "state": {**payload["state"], "observation_filter": selection}}
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=scoped
        ) as transport:
            observed = workers.browser_semantic_observe(
                worker["worker_id"], observation_filter=selection
            )
            self.assertEqual(transport.call_args.args[1]["observation_filter"], selection)
        self.assertNotIn("observation_filter", observed)
        self.assertNotIn("credential-value-must-not-leak", json.dumps(observed))
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as transport:
            wrong = workers.browser_semantic_act(
                worker["worker_id"], observed["snapshot_id"], "fill_text",
                element_id=observed["elements"][0]["element_id"], text_value="Titan"
            )
            self.assertFalse(wrong["ok"])
            self.assertEqual(wrong["result_code"], "stale_snapshot")
            transport.assert_called_once()
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            with self.assertRaises(workers._BrowserSemanticError):
                workers.browser_semantic_observe(worker["worker_id"], observation_filter=selection)
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[scoped, scoped]
        ) as transport:
            outcome = workers.browser_semantic_act(
                worker["worker_id"], observed["snapshot_id"], "fill_text",
                element_id=observed["elements"][0]["element_id"], text_value="Titan",
                observation_filter=selection,
            )
            self.assertTrue(outcome["ok"])
            self.assertEqual(transport.call_count, 2)
            for call in transport.call_args_list:
                self.assertEqual(call.args[1]["observation_filter"], selection)

    def test_browser_semantic_node_uses_bounded_dom_name_fallback_for_empty_ax_name(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-name-fallback")

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertTrue(element["name"].startswith("Dismiss onboarding "))
        self.assertEqual(len(element["name"]), 160)

    def test_browser_semantic_node_fails_closed_on_overlong_descendant_role_tokens(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-long-role-token-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["name"], "Proceed")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_excludes_aria_meter_descendant_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-meter-role-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["name"], "Continue")
        self.assertNotIn("73", element["name"])

    def test_browser_semantic_node_excludes_hidden_descendant_subtrees(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-hidden-descendant-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["name"], "Continue")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_excludes_css_hidden_layout_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-css-hidden-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "Continue")

    def test_browser_semantic_node_excludes_inherited_contenteditable_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-inherited-contenteditable-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_honors_contenteditable_false_boundary(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-contenteditable-false-boundary-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "Continue")

    def test_browser_semantic_node_excludes_inherited_value_role_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-inherited-value-role-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_excludes_inherited_value_tag_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-inherited-value-tag-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_excludes_opacity_hidden_target_ancestor(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-ancestor-opacity-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_excludes_filter_opacity_hidden_target_ancestor(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-ancestor-filter-opacity-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_url_backed_filter_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-url-filter-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_aria_hidden_target_ancestor(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-ancestor-aria-hidden-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_inert_target_ancestor(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-ancestor-inert-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_counts_only_target_subtree_text_limit(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-text-heavy-page-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "Continue")

    def test_browser_semantic_node_ignores_overlong_unrelated_layout_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-long-unrelated-text-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "Continue")

    def test_browser_semantic_node_excludes_transform_collapsed_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-transform-zero-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_filters_transform_collapsed_descendant_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-transform-zero-descendant-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "Continue")

    def test_browser_semantic_node_excludes_off_canvas_descendant_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-off-canvas-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["name"], "Continue")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_excludes_clip_path_hidden_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-clip-path-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_masked_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-mask-image-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_paint_containment_clipped_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-paint-containment-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_backface_hidden_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-backface-hidden-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_hidden_embedding_frame_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-embedding-opacity-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_overflow_clipped_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-overflow-clipped-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_preserves_fully_contained_overflow_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-overflow-contained-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "Continue")

    def test_browser_semantic_node_excludes_transparent_color_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-transparent-color-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_transparent_text_fill(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-transparent-fill-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_svg_text_from_dom_fallback(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-svg-text-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["name"], "Continue")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_preserves_visibility_override(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-visibility-override-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "Continue")

    def test_browser_semantic_node_excludes_design_mode_editable_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-design-mode-fallback")
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_child_frame_design_mode_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-child-design-mode-fallback"
        )
        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["state"]["elements"][0]["name"], "")

    def test_browser_semantic_node_excludes_value_bearing_root_text(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-sensitive-root-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_resolves_value_bearing_role_tokens(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-role-token-descendant-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "Proceed")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_excludes_value_bearing_descendant_subtrees(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "read-sensitive-descendant-fallback"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "button")
        self.assertEqual(element["name"], "Continue")
        self.assertNotIn("secret", element["name"])

    def test_browser_semantic_node_keeps_dom_text_out_of_value_bearing_aria_role(self) -> None:
        execution, receipt = self._run_browser_semantic_node("read-value-role-fallback")

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "textbox")
        self.assertEqual(element["name"], "")

    def test_browser_semantic_node_fails_closed_when_fallback_revalidation_fails(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "scroll-fallback-revalidation-failure"
        )

        self.assertNotEqual(execution.returncode, 0)
        self.assertFalse(receipt["ok"])
        self.assertEqual(receipt["result_code"], "stale-snapshot")

    def test_browser_semantic_node_navigate_uses_page_navigate_and_error_text(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("await call('Page.navigate'", source)
        self.assertIn("request.navigation_target", source)
        self.assertIn("navigation.errorText", source)
        self.assertNotIn("location.assign", source)
        self.assertNotIn("window.location", source)

    def test_browser_semantic_node_blocks_stale_drift_immediately_before_navigate(self) -> None:
        execution, receipt = self._run_browser_semantic_node("stale-before-navigate")

        self.assertNotEqual(execution.returncode, 0)
        self.assertFalse(receipt["ok"])
        self.assertEqual(receipt["result_code"], "stale-snapshot")

    def test_browser_semantic_node_rejects_identical_ack_readback_without_correlation(self) -> None:
        execution, receipt = self._run_browser_semantic_node("identical-ack-readback")

        self.assertNotEqual(execution.returncode, 0)
        self.assertFalse(receipt["ok"])
        self.assertEqual(receipt["result_code"], "navigation-uncorrelated")
        self.assertIsNone(receipt["state"])

    def test_browser_semantic_node_binds_new_document_navigation_to_loader(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "correlated-new-document"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["navigation_correlation"], "new-document")
        self.assertEqual(receipt["state"]["loader_id"], "loader-after")

    def test_browser_semantic_node_activate_binds_link_target_and_navigation(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "activate-correlated-new-document"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["navigation_correlation"], "new-document")
        self.assertEqual(receipt["state"]["loader_id"], "loader-after")
        element = receipt["state"]["elements"][0]
        self.assertEqual(element["role"], "link")
        self.assertRegex(element["navigation_target_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotIn("private.invalid/issues", json.dumps(receipt, sort_keys=True))

    def test_browser_semantic_node_exit_is_bounded_after_receipt(self) -> None:
        for scenario, expected_status, expected_code in (
            ("activate-correlated-new-document", 0, "ok"),
            ("activate-target-drift", 1, "stale-snapshot"),
        ):
            with self.subTest(scenario=scenario):
                try:
                    execution, receipt = self._run_browser_semantic_node(
                        scenario, drop_stdout_callback=True
                    )
                except subprocess.TimeoutExpired as exc:
                    output = exc.stdout or b""
                    if isinstance(output, bytes):
                        output = output.decode("utf-8")
                    lines = [line for line in output.splitlines() if line.strip()]
                    self.assertEqual(len(lines), 1)
                    self.assertEqual(json.loads(lines[0])["result_code"], expected_code)
                    self.fail("helper did not exit after complete receipt")
                self.assertEqual(execution.returncode, expected_status, execution.stderr)
                self.assertEqual(receipt["result_code"], expected_code)
                self.assertEqual(receipt["ok"], expected_status == 0)
                self.assertEqual(len(execution.stdout.splitlines()), 1)
                if expected_status == 0:
                    self.assertEqual(receipt["navigation_correlation"], "new-document")
                else:
                    self.assertIsNone(receipt["state"])

    def test_browser_semantic_node_activate_target_drift_stops_before_navigation(self) -> None:
        execution, receipt = self._run_browser_semantic_node("activate-target-drift")

        self.assertNotEqual(execution.returncode, 0)
        self.assertFalse(receipt["ok"])
        self.assertEqual(receipt["result_code"], "stale-snapshot")
        self.assertIsNone(receipt["state"])

    def test_browser_semantic_node_activate_rejects_backslash_target_before_navigation(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "activate-backslash-target"
        )

        self.assertNotEqual(execution.returncode, 0)
        self.assertFalse(receipt["ok"])
        self.assertEqual(receipt["result_code"], "stale-snapshot")
        self.assertIsNone(receipt["state"])

    def test_browser_semantic_node_binds_same_document_navigation_to_backend_event(self) -> None:
        execution, receipt = self._run_browser_semantic_node(
            "correlated-same-document"
        )

        self.assertEqual(execution.returncode, 0, execution.stderr)
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["navigation_correlation"], "same-document")
        self.assertEqual(receipt["state"]["navigation_entry_id"], "8")

    def test_browser_semantic_node_emits_exactly_one_correlated_receipt(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("if (receiptEmitted) return;", source)
        for scenario in ("correlated-new-document", "correlated-same-document"):
            with self.subTest(scenario=scenario):
                execution, receipt = self._run_browser_semantic_node(scenario)
                lines = [
                    line for line in execution.stdout.splitlines() if line.strip()
                ]
                self.assertEqual(len(lines), 1, execution.stdout)
                self.assertEqual(execution.returncode, 0, execution.stderr)
                self.assertTrue(receipt["ok"])

    def test_browser_semantic_node_navigation_failures_never_claim_observation(self) -> None:
        for scenario, result_code in (
            ("navigation-error", "navigation-error"),
            ("transport-loss", "transport"),
            ("readback-failure", "protocol"),
        ):
            with self.subTest(scenario=scenario):
                execution, receipt = self._run_browser_semantic_node(scenario)
                self.assertNotEqual(execution.returncode, 0)
                self.assertFalse(receipt["ok"])
                self.assertEqual(receipt["result_code"], result_code)
                self.assertIsNone(receipt["state"])

    def test_browser_semantic_act_rejects_unsupported_action_kind(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported browser action kind"):
            workers.browser_semantic_act(
                "0" * 20,
                workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64,
                "not_supported",
            )

    def test_browser_semantic_act_fails_closed_for_unimplemented_effect_classes(self) -> None:
        worker = self._running_browser(port=9369)
        payload = self._semantic_state_payload(title="Unimplemented")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        snapshot_id = observation["snapshot_id"]

        fake_catalog = dict(workers.BROWSER_ACTION_CATALOG)
        fake_catalog["submit_generic"] = {
            "effect_class": "external_mutation",
            "requires_element": False,
        }
        with patch.object(workers, "BROWSER_ACTION_CATALOG", fake_catalog), patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"], snapshot_id, "submit_generic"
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "effect_not_implemented")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_observe_returns_catalog_reference_unless_requested(self) -> None:
        worker = self._running_browser(port=9371)
        payload = self._semantic_state_payload(
            origin="https://example.invalid/",
            title="Form",
            elements=[{"backend_node_id": "101", "role": "button", "name": "Save"}],
        )
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ), patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ):
            compact = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "observe"
            )
            full = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "observe", include_catalog=True
            )

        catalog = workers._browser_semantic_catalog()
        self.assertTrue(compact["ok"])
        self.assertNotIn("semantic_catalog", compact)
        reference = compact["semantic_catalog_ref"]
        self.assertEqual(reference["intents"], sorted(catalog["intents"]))
        self.assertEqual(reference["schema_version"], catalog["schema_version"])
        self.assertEqual(reference, full["semantic_catalog_ref"])
        self.assertEqual(full["semantic_catalog"], catalog)
        self.assertEqual(
            reference["sha256"],
            workers.hashlib.sha256(
                workers.json.dumps(
                    catalog, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).hexdigest(),
        )
        # Retry/readback and effect contracts stay on every result.
        self.assertIn("retry_readback", compact)
        self.assertIn("effect_contract", compact)
        self.assertLess(
            len(workers.json.dumps(compact)),
            len(workers.json.dumps(full)) - 8000,
        )

    def test_browser_semantic_include_catalog_is_observe_only_and_boolean(self) -> None:
        worker = self._running_browser(port=9372)
        with patch.object(workers.operator, "_require_operator_capability"):
            with self.assertRaisesRegex(ValueError, "only accepted with observe"):
                workers.browser_semantic_gateway(
                    worker["worker_id"], "act", action_kind="read_state",
                    snapshot_id="s", include_catalog=True,
                )
            with self.assertRaisesRegex(ValueError, "must be a boolean"):
                workers.browser_semantic_gateway(
                    worker["worker_id"], "observe", include_catalog="yes",
                )

    def test_browser_semantic_gateway_observe_exposes_bounded_name_but_audit_does_not(self) -> None:
        worker = self._running_browser(port=9370)
        accessibility_name = "Transfer all funds " + "x" * 200
        payload = self._semantic_state_payload(
            origin="https://user:password@example.invalid/private?token=secret",
            title="Private account dashboard",
            elements=[
                {
                    "backend_node_id": "101",
                    "role": "button",
                    "name": accessibility_name,
                    "selector": "#dangerous-private-selector",
                }
            ],
        )
        with patch.object(
            workers.operator, "_require_operator_capability"
        ) as require_capability, patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ), patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ) as append_audit:
            result_payload = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "observe", include_catalog=True
            )

        self.assertTrue(result_payload["ok"])
        self.assertEqual(result_payload["operation"], "observe")
        self.assertEqual(result_payload["effect_class"], "read")
        self.assertEqual(
            result_payload["semantic_catalog_ref"],
            workers._browser_semantic_catalog_reference(
                result_payload["semantic_catalog"]
            ),
        )
        self.assertFalse(result_payload["retry_readback"]["retry_authorized"])
        self.assertEqual(
            result_payload["retry_readback"]["authoritative_readback_state"],
            "authoritative_fresh_observation",
        )
        self.assertEqual(
            set(result_payload["observation"]["elements"][0]),
            {"element_id", "role", "name"},
        )
        self.assertEqual(
            result_payload["observation"]["elements"][0]["name"],
            accessibility_name[: workers.BROWSER_ELEMENT_NAME_MAX],
        )
        self.assertLessEqual(
            len(result_payload["observation"]["elements"][0]["name"]),
            workers.BROWSER_ELEMENT_NAME_MAX,
        )
        require_capability.assert_called_with("browser_worker")
        require_mutation.assert_not_called()
        self.assertTrue(
            result_payload["semantic_catalog"]["intents"]["navigate"]
            ["requires_navigation_target"]
        )
        activate = result_payload["semantic_catalog"]["intents"]["activate"]
        self.assertEqual(activate["effect_class"], "network_navigation")
        self.assertTrue(activate["requires_element"])
        self.assertFalse(activate["requires_navigation_target"])
        self.assertTrue(activate["requires_bound_navigation_target"])
        self.assertEqual(activate["admission"], "implemented")
        bounded = result_payload["semantic_catalog"]["intents"][
            "submit_maulwurfx_proposal_e2e"
        ]
        self.assertEqual(bounded["effect_class"], "bounded_external_submit")
        self.assertTrue(bounded["requires_element"])
        self.assertFalse(bounded["requires_navigation_target"])
        self.assertFalse(bounded["requires_bound_navigation_target"])
        self.assertEqual(bounded["admission"], "fail_closed")
        self.assertEqual(
            bounded["fixed_server_payload_sha256"],
            workers.BROWSER_MAULWURFX_E2E_PROMPT_SHA256,
        )
        self.assertEqual(
            result_payload["semantic_catalog"]["intents"]["navigate"][
                "effect_class"
            ],
            "network_navigation",
        )
        navigation_effect = result_payload["semantic_catalog"]["effect_classes"][
            "network_navigation"
        ]
        self.assertEqual(navigation_effect["admission"], "implemented")
        self.assertTrue(navigation_effect["requires_operator_mutation"])
        self.assertFalse(
            navigation_effect["ambiguous_outcome"]["retry_authorized"]
        )
        self.assertTrue(
            navigation_effect["ambiguous_outcome"][
                "authoritative_readback_required"
            ]
        )
        self.assertFalse(
            navigation_effect["ambiguous_outcome"][
                "readback_grants_retry_authority"
            ]
        )
        for effect_class in (
            "reversible_external",
            "external_mutation",
            "high_impact",
        ):
            effect = result_payload["semantic_catalog"]["effect_classes"][
                effect_class
            ]
            self.assertEqual(effect["admission"], "fail_closed")
            self.assertFalse(effect["ambiguous_outcome"]["retry_authorized"])
            self.assertTrue(
                effect["ambiguous_outcome"]["authoritative_readback_required"]
            )
            self.assertFalse(
                effect["ambiguous_outcome"]["readback_grants_retry_authority"]
            )

        rendered = json.dumps(result_payload, sort_keys=True)
        audit_rendered = json.dumps(append_audit.call_args.args[0], sort_keys=True)
        for forbidden in (
            "password",
            "token=secret",
            "Private account dashboard",
            "#dangerous-private-selector",
            "backend_node_id",
            "Runtime.evaluate",
            "Accessibility.getFullAXTree",
        ):
            self.assertNotIn(forbidden, rendered)
            self.assertNotIn(forbidden, audit_rendered)
        self.assertIn(accessibility_name[:160], rendered)
        self.assertNotIn(accessibility_name[:160], audit_rendered)
        self.assertNotIn('"name"', audit_rendered)
        self.assertEqual(append_audit.call_count, 1)
        audit_record = append_audit.call_args.args[0]
        self.assertEqual(audit_record["operation"], "browser-semantic-outcome")
        self.assertEqual(audit_record["worker_id"], worker["worker_id"])
        self.assertEqual(audit_record["intent"], "observe")
        self.assertEqual(audit_record["effect_class"], "read")
        self.assertTrue(audit_record["ok"])
        self.assertEqual(audit_record["result_code"], "ok")
        self.assertFalse(audit_record["retry_authorized"])
        self.assertEqual(result_payload["audit"]["outcome"]["record_sha256"], "a" * 64)

    def test_worker_database_connections_close_after_use(self) -> None:
        opened = []
        connect = sqlite3.connect

        def track(database, *args, **kwargs):
            connection = connect(database, *args, **kwargs)
            if database == workers.WORKER_DB:
                opened.append(connection)
            return connection

        with patch.object(sqlite3, "connect", side_effect=track):
            worker = self._running_browser(port=9766)
            workers._row(worker["worker_id"])
            with self.assertRaises(sqlite3.IntegrityError):
                workers._insert(workers._row(worker["worker_id"]))
            self.assertTrue(opened)
            broken = workers.WORKER_STATE / "broken.db"
            broken.write_bytes(b"not a database" * 32)
            before = len(opened)
            with patch.object(workers, "WORKER_DB", broken), self.assertRaises(sqlite3.DatabaseError):
                workers._row(worker["worker_id"])
            self.assertEqual(len(opened), before + 1)
        for connection in opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                connection.execute("SELECT 1")

    def test_native_handles_do_not_replace_origin_binding(self) -> None:
        selection = {"role": "combobox", "name_contains": "Visibility"}
        for action in ("set_native_value", "verify_native_value"):
            with self.subTest(action=action), patch.object(
                workers.operator, "_require_operator_capability"
            ), patch.object(workers, "browser_semantic_act") as act, patch.object(
                workers, "browser_semantic_observe"
            ) as observe:
                with self.assertRaisesRegex(ValueError, "exact origin, role and field name"):
                    workers.browser_semantic_gateway(
                        "a" * 20, "act", action_kind=action, observation_filter=selection,
                        snapshot_id="bsid2_" + "b" * 64, element_id="beid1_" + "c" * 64,
                        text_value="Private",
                    )
                observe.assert_not_called()
                act.assert_not_called()

    def test_browser_exact_control_name_limit(self):
        for name in ("x" * 159, "😀" * 79, "Download"):
            workers._require_exact_browser_control_name({"name_contains": name})
        for name in ("x" * 160, "😀" * 80):
            base = {"name_contains": name, "expected_origin": "https://fixture.test"}
            # Ordinary bounded substring observations must remain available.
            self.assertEqual(workers._normalize_browser_observation_filter(
                {**base, "role": "button"})["name_contains"], name)
            for action, role, context in (
                ("set_native_value", "textbox", {}),
                ("verify_native_value", "textbox", {}),
                ("download_audio", "button", {}),
                ("click_gridcell", "gridcell", {}),
                ("hover_button", "button", {}),
                ("hover_button", "button", {
                    "context_scope_role": "group", "context_text_exact": "Fixture A"}),
                ("click_button", "button", {
                    "context_scope_role": "group", "context_text_exact": "Fixture A"}),
            ):
                selection = {**base, "role": role, **context}
                with self.subTest(action=action, name=name), patch.object(
                    workers.operator, "_require_operator_capability"
                ), patch.object(workers, "browser_semantic_observe") as observe, patch.object(
                    workers, "browser_semantic_act"
                ) as act:
                    with self.assertRaisesRegex(ValueError, "exact browser control name"):
                        workers.browser_semantic_gateway(
                            "a" * 20, "act", action_kind=action, observation_filter=selection)
                    observe.assert_not_called()
                    act.assert_not_called()

    def test_browser_context_filter_and_private_binding(self):
        selection = {"role": "button", "name_contains": "Download",
                     "expected_origin": "https://fixture.test",
                     "context_scope_role": "group", "context_text_exact": "Private anchor"}
        self.assertEqual(workers._normalize_browser_observation_filter(selection), selection)
        for changes in ({"context_scope_role": "region"}, {"context_scope_role": []},
                        {"context_text_exact": ""}, {"context_text_exact": "x"*160},
                        {"context_text_exact": "😀"*80},
                        {"role": "textbox"}, {"expected_origin": "https://fixture.test/path"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                workers._normalize_browser_observation_filter({**selection, **changes})
        for key in ("context_scope_role", "context_text_exact", "expected_origin", "name_contains"):
            with self.subTest(missing=key), self.assertRaises(ValueError):
                workers._normalize_browser_observation_filter({k:v for k,v in selection.items() if k != key})
        element = {"backend_node_id": "101", "role": "button", "name": "Download",
                   "context_binding": {"scope": "201", "text": "301"}}
        raw = self._semantic_state_payload(origin=selection["expected_origin"], elements=[element])["state"]
        raw["observation_filter"] = selection
        first = workers._bounded_browser_state(raw)
        second = workers._bounded_browser_state({**raw, "elements": [{**element,
            "context_binding": {"scope": "201", "text": "302"}}]})
        key = b"k"*32
        self.assertNotEqual(workers._browser_snapshot_id("worker-a", first, key),
                            workers._browser_snapshot_id("worker-a", second, key))
        public = workers._browser_public_observation(workers._browser_observation("worker-a",first,key))
        self.assertNotIn("context_binding", json.dumps(public))
        self.assertNotIn("Private anchor", json.dumps(public))
        for binding in (None, {}, {"scope": "101", "text": "301"},
                        {"scope": "201", "text": "301", "extra": "x"}):
            with self.subTest(binding=binding), self.assertRaises(workers._BrowserSemanticError):
                workers._bounded_browser_state({**raw, "elements": [{**element,"context_binding":binding}]})
        with self.assertRaises(workers._BrowserSemanticError):
            workers._bounded_browser_state({**raw, "elements": [{k:v for k,v in element.items() if k!="context_binding"}]})
        with self.assertRaises(workers._BrowserSemanticError):
            workers._bounded_browser_state({k:v for k,v in raw.items() if k!="observation_filter"})

    def test_browser_context_binding_change_refuses_effect(self):
        worker = self._running_browser(port=9484)
        identifier = worker["worker_id"]
        selection = {"role":"button","name_contains":"Download","expected_origin":"https://fixture.test",
                     "context_scope_role":"group","context_text_exact":"Fixture A"}
        element = {"backend_node_id":"101","role":"button","name":"Download",
                   "context_binding":{"scope":"201","text":"301"}}
        first = self._semantic_state_payload(origin=selection["expected_origin"],elements=[element])
        first["state"]["observation_filter"] = selection
        changed = self._semantic_state_payload(origin=selection["expected_origin"],elements=[
            {**element,"context_binding":{"scope":"201","text":"302"}}])
        changed["state"]["observation_filter"] = selection
        with patch.object(workers,"_observe",return_value=self._running_observation()), patch.object(
            workers,"_run_node_browser_semantic",side_effect=[first,changed]
        ) as transport:
            observed = workers.browser_semantic_observe(identifier,observation_filter=selection)
            outcome = workers.browser_semantic_act(identifier,observed["snapshot_id"],"download_audio",
                element_id=observed["elements"][0]["element_id"],observation_filter=selection)
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"],"stale_snapshot")
        self.assertEqual(outcome["effect_state"],"not_started")
        self.assertEqual([c.args[1]["op"] for c in transport.call_args_list],["read_state","read_state"])

    def _audio_download_fixture(self):
        # A synthetic Ogg BOS page with Opus identification header. Decoder
        # validity is tested separately using real encoded local audio.
        return b"OggS" + bytes([0, 2]) + bytes(20) + bytes([1, 19]) + b"OpusHead" + bytes(11)

    def test_browser_audio_download_artifact_checks_owner_type_and_exact_slot(self) -> None:
        directory = self.root / "audio-slot"
        directory.mkdir(mode=0o700)
        guid = "12345678-1234-1234-1234-123456789abc"
        payload = self._audio_download_fixture()
        target = directory / guid
        target.write_bytes(payload)
        target.chmod(0o600)
        expected = workers._browser_audio_artifact(directory, guid, len(payload))
        self.assertEqual(expected["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(expected["path"], str(target))
        self.assertEqual(expected["lifetime"], "until_worker_stop")
        for bad in ("../escape", "", "not-a-guid"):
            with self.subTest(bad=bad), self.assertRaises(workers._BrowserSemanticError):
                workers._browser_audio_artifact(directory, bad, len(payload))
        for size in (0, len(payload) + 1, workers.BROWSER_AUDIO_DOWNLOAD_MAX_BYTES + 1):
            with self.subTest(size=size), self.assertRaises(workers._BrowserSemanticError):
                workers._browser_audio_artifact(directory, guid, size)
        target.chmod(0o644)
        with self.assertRaises(workers._BrowserSemanticError):
            workers._browser_audio_artifact(directory, guid, len(payload))
        target.chmod(0o600)
        extra = directory / "extra"
        extra.touch()
        with self.assertRaises(workers._BrowserSemanticError):
            workers._browser_audio_artifact(directory, guid, len(payload))
        extra.unlink()
        alias = self.root / "outside-hardlink"
        os.link(target, alias)
        with self.assertRaises(workers._BrowserSemanticError):
            workers._browser_audio_artifact(directory, guid, len(payload))
        alias.unlink()
        target.write_bytes(b"x" * len(payload))
        with self.assertRaises(workers._BrowserSemanticError):
            workers._browser_audio_artifact(directory, guid, len(payload))
        target.unlink()
        target.symlink_to(self.root / "outside")
        with self.assertRaises(OSError):
            workers._browser_audio_artifact(directory, guid, len(payload))

    def test_browser_audio_download_gateway_returns_only_private_verified_artifact(self) -> None:
        worker = self._running_browser(port=9461)
        identifier = worker["worker_id"]
        selection = {"role": "menuitem", "name_contains": "Download audio", "expected_origin": "https://fixture.test"}
        payload = self._semantic_state_payload(origin=selection["expected_origin"], elements=[
            {"backend_node_id": "101", "role": "menuitem", "name": "Download audio"},
        ])
        payload["state"]["observation_filter"] = selection
        guid = "12345678-1234-1234-1234-123456789abc"
        audio = self._audio_download_fixture()
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observed = workers.browser_semantic_observe(identifier, observation_filter=selection)
        def run(record, request, **kwargs):
            if request["op"] == "read_state":
                return payload
            self.assertEqual(request["op"], "download_audio")
            self.assertEqual(request["expected_element"]["backend_node_id"], "101")
            self.assertEqual(request["download_max_bytes"], workers.BROWSER_AUDIO_DOWNLOAD_MAX_BYTES)
            lease = workers.resources.inspect_resource(f"component:browser-action:{identifier}")
            self.assertIsNotNone(lease)
            directory = Path(request["download_directory"])
            self.assertEqual(directory, workers._browser_audio_directory(record))
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            target = directory / guid
            target.write_bytes(audio)
            target.chmod(0o600)
            return {**payload, "audio_download": {"guid": guid, "bytes": len(audio), "disarmed": True}}
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", side_effect=run
        ), patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64) as audit:
            outcome = workers.grabowski_browser_worker_semantic(
                identifier, "act", observed["snapshot_id"], "download_audio",
                observed["elements"][0]["element_id"], observation_filter=selection,
            )
        self.assertTrue(outcome["ok"], outcome)
        artifact = outcome["artifact"]
        self.assertEqual(artifact["sha256"], hashlib.sha256(audio).hexdigest())
        self.assertEqual(artifact["bytes"], len(audio))
        self.assertEqual(Path(artifact["path"]).read_bytes(), audio)
        self.assertNotIn(artifact["path"], json.dumps([c.args[0] for c in audit.call_args_list]))
        self.assertIsNone(workers.resources.inspect_resource(f"component:browser-action:{identifier}"))
        with patch.object(workers.operator, "_run", return_value=result()):
            stopped = workers.worker_stop(identifier, expected_kind="browser")
        self.assertEqual(stopped["worker"]["state"], "stopped")
        self.assertFalse(Path(artifact["path"]).exists())

    def test_terminal_status_reconciles_late_audio_slot(self) -> None:
        for index, state in enumerate(("stopped", "completed", "failed")):
            with self.subTest(state=state):
                worker = self._running_browser(port=9488 + index)
                identifier = worker["worker_id"]
                with patch.object(workers.operator, "_run", side_effect=[result(), inactive_unit_result()]):
                    stopped = workers.worker_stop(identifier, expected_kind="browser")
                self.assertEqual(stopped["worker"]["state"], "stopped")
                record = workers._row(identifier)
                observation = json.loads(record["last_observation_json"])
                self.assertTrue(workers._terminalization_settled(observation), observation)
                workers._update(identifier, state, observation=observation)
                slot = workers._browser_audio_directory(record)
                slot.mkdir(mode=0o700)
                (slot / "late").write_bytes(self._audio_download_fixture())
                reconciled = workers.worker_status(identifier, expected_kind="browser")
                self.assertEqual(reconciled["state"], state)
                self.assertFalse(slot.exists())
                cleanup = reconciled["last_observation"]["terminalization"]
                self.assertIn(str(slot), cleanup["private_session_cleanup"]["removed"])
                self.assertEqual(cleanup["private_session_cleanup"]["status"], "completed")

    def test_browser_audio_download_ambiguous_label_does_not_arm_transfer(self) -> None:
        worker = self._running_browser(port=9462)
        identifier = worker["worker_id"]
        selection = {"role": "button", "name_contains": "Download", "expected_origin": "https://fixture.test"}
        payload = self._semantic_state_payload(origin=selection["expected_origin"], elements=[
            {"backend_node_id": "101", "role": "button", "name": "Download"},
            {"backend_node_id": "102", "role": "button", "name": "Download"},
        ])
        payload["state"]["observation_filter"] = selection
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as transport:
            observed = workers.browser_semantic_observe(identifier, observation_filter=selection)
            outcome = workers.browser_semantic_act(
                identifier, observed["snapshot_id"], "download_audio",
                element_id=observed["elements"][0]["element_id"], observation_filter=selection,
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["effect_state"], "not_started")
        self.assertEqual(outcome["result_code"], "element_contract")
        self.assertEqual([c.args[1]["op"] for c in transport.call_args_list], ["read_state", "read_state"])
        self.assertFalse(workers._browser_audio_directory(workers._row(identifier)).exists())

    def test_browser_audio_download_uses_existing_action_lease_and_retains_on_uncertain_stop(self) -> None:
        worker = self._running_browser(port=9463)
        identifier = worker["worker_id"]
        selection = {"role": "button", "name_contains": "Download", "expected_origin": "https://fixture.test"}
        snapshot = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        element = workers.BROWSER_ELEMENT_ID_PREFIX + "b" * 64
        key = f"component:browser-action:{identifier}"
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64):
            workers.resources.acquire_resources("browser-action:other", [key],
                purpose="existing action", ttl_seconds=60)
            with patch.object(workers, "browser_semantic_act") as act:
                blocked = workers.grabowski_browser_worker_semantic(
                    identifier, "act", snapshot, "download_audio", element,
                    observation_filter=selection,
                )
            act.assert_not_called()
            self.assertEqual(blocked["result_code"], "action_unavailable")
            self.assertEqual(blocked["effect_state"], "not_started")
            workers.resources.release_resources("browser-action:other", [key])
            with patch.object(workers, "browser_semantic_act", side_effect=RuntimeError("lost runner")), patch.object(
                workers, "worker_stop", return_value={"worker": {"state": "running"}}
            ) as stop:
                unknown = workers.grabowski_browser_worker_semantic(
                    identifier, "act", snapshot, "download_audio", element,
                    observation_filter=selection,
                )
            stop.assert_called_once_with(identifier, expected_kind="browser")
            self.assertEqual(unknown["effect_state"], "unknown")
            self.assertFalse(unknown["download_cleanup"]["worker_terminal_confirmed"])
            self.assertNotIn("artifact", unknown)
            self.assertIsNotNone(workers.resources.inspect_resource(key))

    def test_browser_semantic_gateway_act_preserves_post_action_readback(self) -> None:
        worker = self._running_browser(port=9371)
        payload = self._semantic_state_payload(title="Private title")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[payload, payload],
        ), patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=["a" * 64, "b" * 64],
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=observation["snapshot_id"],
                action_kind="scroll_into_view",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["effect_class"], "local_ui")
        self.assertEqual(outcome["effect_state"], "observed")
        self.assertEqual(
            outcome["retry_readback"]["authoritative_readback_state"],
            "authoritative_post_action_observation",
        )
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertFalse(outcome["retry_readback"]["readback_grants_retry_authority"])
        self.assertNotIn("title", json.dumps(outcome))
        require_mutation.assert_called_once_with("browser_worker")
        self.assertEqual(append_audit.call_count, 2)
        audit_records = json.dumps(
            [call.args[0] for call in append_audit.call_args_list], sort_keys=True
        )
        self.assertNotIn('"name"', audit_records)
        self.assertNotIn("Target", audit_records)
        self.assertNotIn("Private title", audit_records)
        self.assertEqual(
            [call.args[0]["operation"] for call in append_audit.call_args_list],
            ["browser-semantic-intent", "browser-semantic-outcome"],
        )
        self.assertEqual(outcome["audit"]["intent"]["record_sha256"], "a" * 64)
        self.assertEqual(outcome["audit"]["outcome"]["record_sha256"], "b" * 64)

    def test_browser_semantic_gateway_activate_preserves_link_binding_and_readback(self) -> None:
        worker = self._running_browser(port=9390)
        link = self._semantic_link(name="Issues 20", target="https://github.com/heimgewebe/grabowski/issues")
        before = self._semantic_state_payload(
            title="Repository", loader_id="loader-before", elements=[link]
        )
        after = self._semantic_state_payload(
            origin="https://github.com",
            title="Issues",
            loader_id="loader-after",
            navigation_entry_id="entry-after",
            elements=[link],
        )
        after["navigation_correlation"] = "new-document"
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        element_id = observation["elements"][0]["element_id"]

        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, after]
        ), patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=["a" * 64, "b" * 64],
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=observation["snapshot_id"],
                action_kind="activate",
                element_id=element_id,
            )

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["intent"], "activate")
        self.assertEqual(outcome["effect_class"], "network_navigation")
        self.assertEqual(outcome["effect_state"], "observed")
        self.assertEqual(outcome["requested_element_id"], element_id)
        self.assertIsNone(outcome["target_hmac_sha256"])
        self.assertEqual(
            outcome["retry_readback"]["authoritative_readback_state"],
            "authoritative_post_action_observation",
        )
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertFalse(outcome["retry_readback"]["readback_grants_retry_authority"])
        self.assertEqual(
            outcome["observation"]["snapshot_id"], outcome["post_action_snapshot_id"]
        )
        require_mutation.assert_called_once_with("browser_worker")
        audit_records = [call.args[0] for call in append_audit.call_args_list]
        self.assertEqual(
            [record["requested_element_id"] for record in audit_records],
            [element_id, element_id],
        )
        self.assertEqual(
            [record["target_hmac_sha256"] for record in audit_records],
            [None, None],
        )
        audit_rendered = json.dumps(audit_records, sort_keys=True)
        self.assertNotIn("Issues 20", audit_rendered)
        self.assertNotIn('"name"', audit_rendered)

    def test_browser_semantic_gateway_navigate_redacts_target_and_requires_readback(self) -> None:
        worker = self._running_browser(port=9381)
        before = self._semantic_state_payload(title="Before", loader_id="loader-before")
        after = self._semantic_state_payload(
            title="After",
            loader_id="loader-after",
            navigation_entry_id="entry-after",
        )
        after["navigation_correlation"] = "new-document"
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=before
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        navigation_target = "https://example.invalid/private?token=must-not-leak"
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers,
            "_run_node_browser_semantic",
            side_effect=[before, after],
        ), patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=["a" * 64, "b" * 64],
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=observation["snapshot_id"],
                action_kind="navigate",
                navigation_target=navigation_target,
            )

        self.assertTrue(outcome["ok"])
        self.assertEqual(outcome["intent"], "navigate")
        self.assertEqual(outcome["effect_class"], "network_navigation")
        self.assertEqual(
            outcome["retry_readback"]["authoritative_readback_state"],
            "authoritative_post_action_observation",
        )
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertFalse(outcome["retry_readback"]["readback_grants_retry_authority"])
        self.assertEqual(
            outcome["observation"]["snapshot_id"], outcome["post_action_snapshot_id"]
        )
        require_mutation.assert_called_once_with("browser_worker")
        target_digest = outcome["target_hmac_sha256"]
        self.assertRegex(target_digest, r"^[0-9a-f]{64}$")
        rendered = json.dumps(outcome, sort_keys=True)
        audit_records = [call.args[0] for call in append_audit.call_args_list]
        audit_rendered = json.dumps(audit_records, sort_keys=True)
        self.assertEqual(
            [record["target_hmac_sha256"] for record in audit_records],
            [target_digest, target_digest],
        )
        self.assertNotIn(navigation_target, rendered)
        self.assertNotIn("must-not-leak", rendered)
        self.assertNotIn(navigation_target, audit_rendered)
        self.assertNotIn("must-not-leak", audit_rendered)

    def test_browser_semantic_gateway_stale_snapshot_returns_fresh_safe_handles(self) -> None:
        worker = self._running_browser(port=9372)
        initial = self._semantic_state_payload(title="Before")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=initial
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        changed = self._semantic_state_payload(title="After private navigation")
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=changed
        ) as run, patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ):
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=observation["snapshot_id"],
                action_kind="scroll_into_view",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "stale_snapshot")
        self.assertEqual(outcome["effect_state"], "not_started")
        self.assertNotEqual(
            outcome["observation"]["snapshot_id"], observation["snapshot_id"]
        )
        self.assertEqual(
            outcome["retry_readback"]["authoritative_readback_state"],
            "pre_action_observation_only",
        )
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertNotIn("After private navigation", json.dumps(outcome))
        run.assert_called_once()

    def test_browser_semantic_gateway_external_effects_remain_fail_closed(self) -> None:
        worker = self._running_browser(port=9373)
        payload = self._semantic_state_payload()
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        fake_catalog = dict(workers.BROWSER_ACTION_CATALOG)
        fake_catalog["submit_generic"] = {
            "effect_class": "external_mutation",
            "requires_element": False,
        }
        with patch.object(
            workers, "BROWSER_ACTION_CATALOG", fake_catalog
        ), patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as require_mutation, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run, patch.object(
            workers.base, "_append_audit_with_digest", return_value="a" * 64
        ) as append_audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=observation["snapshot_id"],
                action_kind="submit_generic",
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "effect_not_implemented")
        self.assertEqual(outcome["effect_contract"]["admission"], "fail_closed")
        self.assertFalse(
            outcome["effect_contract"]["ambiguous_outcome"]["retry_authorized"]
        )
        self.assertTrue(
            outcome["effect_contract"]["ambiguous_outcome"][
                "authoritative_readback_required"
            ]
        )
        require_mutation.assert_not_called()
        run.assert_called_once()
        self.assertEqual(append_audit.call_count, 1)

    def test_browser_semantic_gateway_intent_audit_failure_blocks_effect(self) -> None:
        worker = self._running_browser(port=9374)
        snapshot_id = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        element_id = workers.BROWSER_ELEMENT_ID_PREFIX + "b" * 64
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=OSError("audit unavailable"),
        ), patch.object(workers, "browser_semantic_act") as semantic_act:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=snapshot_id,
                action_kind="scroll_into_view",
                element_id=element_id,
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "audit_unavailable")
        self.assertEqual(outcome["effect_state"], "not_started")
        self.assertFalse(outcome["audit"]["intent"]["recorded"])
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        semantic_act.assert_not_called()

    def test_browser_semantic_gateway_ambiguous_effect_and_audit_failure_forbid_retry(self) -> None:
        worker = self._running_browser(port=9375)
        snapshot_id = workers.BROWSER_SNAPSHOT_ID_PREFIX + "a" * 64
        element_id = workers.BROWSER_ELEMENT_ID_PREFIX + "b" * 64
        with patch.object(
            workers.operator, "_require_operator_capability"
        ), patch.object(
            workers.operator, "_require_operator_mutation"
        ), patch.object(
            workers.base,
            "_append_audit_with_digest",
            side_effect=["a" * 64, OSError("outcome audit unavailable")],
        ), patch.object(
            workers, "browser_semantic_act", side_effect=RuntimeError("lost response")
        ):
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"],
                "act",
                snapshot_id=snapshot_id,
                action_kind="scroll_into_view",
                element_id=element_id,
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "outcome_unknown")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertTrue(outcome["audit"]["intent"]["recorded"])
        self.assertFalse(outcome["audit"]["outcome"]["recorded"])
        self.assertFalse(outcome["retry_readback"]["retry_authorized"])
        self.assertTrue(
            outcome["retry_readback"]["authoritative_readback_required"]
        )
        self.assertFalse(
            outcome["retry_readback"]["readback_grants_retry_authority"]
        )
        self.assertEqual(
            outcome["retry_readback"]["next_action_after_ambiguous_effect"],
            "perform_authoritative_readback_then_form_a_new_explicit_intent",
        )

    def test_browser_semantic_maulwurfx_submit_stays_fail_closed_until_contract_promotion(self) -> None:
        worker = self._running_browser(port=9395)
        textbox = {
            "backend_node_id": "101",
            "role": "textbox",
            "name": workers.BROWSER_MAULWURFX_E2E_TEXTBOX_NAME,
            "navigation_target_sha256": None,
        }
        payload = self._semantic_state_payload(
            origin=workers.BROWSER_MAULWURFX_E2E_ORIGIN, elements=[textbox]
        )
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "submit_maulwurfx_proposal_e2e",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["effect_class"], "bounded_external_submit")
        self.assertEqual(outcome["result_code"], "effect_not_implemented")
        self.assertEqual(outcome["effect_state"], "not_started")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_maulwurfx_submit_is_fixed_bounded_and_ambiguous(self) -> None:
        worker = self._running_browser(port=9396)
        textbox = {
            "backend_node_id": "101",
            "role": "textbox",
            "name": workers.BROWSER_MAULWURFX_E2E_TEXTBOX_NAME,
            "navigation_target_sha256": None,
        }
        payload = self._semantic_state_payload(
            origin=workers.BROWSER_MAULWURFX_E2E_ORIGIN, elements=[textbox]
        )
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers,
            "BROWSER_EFFECT_CLASSES_IMPLEMENTED",
            frozenset({*workers.BROWSER_EFFECT_CLASSES_IMPLEMENTED, "bounded_external_submit"}),
        ), patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[payload, payload]
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "submit_maulwurfx_proposal_e2e",
                element_id=observation["elements"][0]["element_id"],
            )

        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["effect_class"], "bounded_external_submit")
        self.assertEqual(outcome["result_code"], "outcome_unknown")
        self.assertEqual(outcome["effect_state"], "unknown")
        self.assertEqual(len(run.call_args_list), 2)
        request = run.call_args_list[1].args[1]
        self.assertEqual(request["op"], "submit_maulwurfx_proposal_e2e")
        self.assertEqual(request["fixed_text"], workers.BROWSER_MAULWURFX_E2E_PROMPT)
        self.assertEqual(
            request["fixed_text_sha256"],
            workers.BROWSER_MAULWURFX_E2E_PROMPT_SHA256,
        )
        self.assertNotIn("prompt", workers._browser_intent(
            "submit_maulwurfx_proposal_e2e",
            element_id=observation["elements"][0]["element_id"],
            navigation_target=None,
        ))

    def test_browser_semantic_maulwurfx_submit_rejects_wrong_origin_before_effect(self) -> None:
        worker = self._running_browser(port=9397)
        textbox = {
            "backend_node_id": "101",
            "role": "textbox",
            "name": workers.BROWSER_MAULWURFX_E2E_TEXTBOX_NAME,
            "navigation_target_sha256": None,
        }
        payload = self._semantic_state_payload(
            origin="https://example.invalid", elements=[textbox]
        )
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "submit_maulwurfx_proposal_e2e",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "element_contract")
        self.assertEqual(outcome["effect_state"], "not_started")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_maulwurfx_submit_rejects_wrong_textbox_name_before_effect(self) -> None:
        worker = self._running_browser(port=9398)
        textbox = {
            "backend_node_id": "101",
            "role": "textbox",
            "name": "Search",
            "navigation_target_sha256": None,
        }
        payload = self._semantic_state_payload(
            origin=workers.BROWSER_MAULWURFX_E2E_ORIGIN, elements=[textbox]
        )
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            observation = workers.browser_semantic_observe(worker["worker_id"])
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ) as run:
            outcome = workers.browser_semantic_act(
                worker["worker_id"],
                observation["snapshot_id"],
                "submit_maulwurfx_proposal_e2e",
                element_id=observation["elements"][0]["element_id"],
            )
        self.assertFalse(outcome["ok"])
        self.assertEqual(outcome["result_code"], "element_contract")
        self.assertEqual(outcome["effect_state"], "not_started")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[1]["op"], "read_state")

    def test_browser_semantic_maulwurfx_node_guards_empty_textbox_before_submit(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        start = source.index("request.op === 'submit_maulwurfx_proposal_e2e'")
        end = source.index("} else {\n    throw new Error('unsupported-op');", start)
        section = source[start:end]
        self.assertLess(
            section.index("before.origin !== request.required_origin"),
            section.index("Input.insertText"),
        )
        self.assertLess(
            section.index("current.trim() !== ''"),
            section.index("Input.insertText"),
        )
        insert_index = section.index("Input.insertText")
        focus_recheck_index = section.index("document.activeElement === this", insert_index)
        dispatch_index = section.index("Input.dispatchKeyEvent")
        self.assertLess(insert_index, focus_recheck_index)
        self.assertLess(focus_recheck_index, dispatch_index)
        self.assertIn("verifyElementImmediately(expectedElement)", section)
        self.assertNotIn("querySelector", section)

    def test_browser_semantic_contract_does_not_change_stored_form_action_safety(self) -> None:
        worker = self._running_browser(port=9366)
        payload = self._semantic_state_payload(title="Unrelated")
        with patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", return_value=payload
        ):
            workers.browser_semantic_observe(worker["worker_id"])

        with patch.object(
            workers,
            "_canonical_local_origin",
            return_value=("http://device.home.arpa", "b" * 64, ["192.168.1.1"]),
        ), patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(workers, "_run_node_form_action") as action:
            with self.assertRaisesRegex(PermissionError, "confirmation mismatch"):
                workers.browser_stored_form_action(
                    worker["worker_id"],
                    expected_origin="http://device.home.arpa",
                    identity_selector="#identity",
                    protected_selector="#protected",
                    submit_selector="button",
                    confirmation="wrong",
                )
        action.assert_not_called()

        public_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        with patch.object(workers.socket, "getaddrinfo", return_value=public_answer):
            with self.assertRaisesRegex(PermissionError, "outside local"):
                workers._canonical_local_origin("http://example.invalid")

        signature = inspect.signature(workers.browser_stored_form_action)
        self.assertIn("confirmation", signature.parameters)
        self.assertNotIn("snapshot_id", signature.parameters)
        self.assertEqual(len(workers.BROWSER_FORM_RESULT_CODES), 13)

    def test_worker_list_cursor_is_bound_to_kind_and_view(self) -> None:
        with self.assertRaisesRegex(ValueError, "bound to another worker view"):
            workers.worker_list(
                "gui",
                view="history",
                cursor="browser:history:1:" + "0" * 20,
            )

    def test_bidi_record_adapter_projects_qualified_fallback(self) -> None:
        record = {
            "executable": str(self.binary),
            "port": 9555,
            "argv_json": json.dumps([
                str(self.root / "chromedriver"),
                "--port=9555",
                "--allowed-ips=127.0.0.1",
                "--verbose",
            ]),
        }
        adapter = workers._browser_record_adapter(record)
        self.assertEqual(adapter["adapter_id"], workers.BROWSER_BIDI_ADAPTER_ID)
        self.assertEqual(adapter["protocol"], "webdriver-bidi")
        self.assertEqual(adapter["selection_role"], "qualified-pre-effect-fallback")

    def test_bidi_fallback_requires_ephemeral_profile_and_effect_free_start_args(self) -> None:
        driver = self.root / "chromedriver"
        driver.write_text("#!/bin/sh\nexit 0\n")
        driver.chmod(0o755)
        with patch.object(workers, "_executable", return_value=self.binary.resolve()):
            with self.assertRaisesRegex(ValueError, "ephemeral primary and standby"):
                workers.browser_start(
                    str(self.binary),
                    port=9556,
                    persistent_profile=str(self.root / "profile"),
                    chromedriver_executable=str(driver),
                    runtime_seconds=60,
                )
            with self.assertRaisesRegex(PermissionError, "effect-free Chrome startup"):
                workers.browser_start(
                    str(self.binary),
                    port=9556,
                    args=["https://example.com"],
                    chromedriver_executable=str(driver),
                    runtime_seconds=60,
                )

    def test_bidi_fallback_returns_cdp_when_primary_is_ready(self) -> None:
        primary = {"worker": {"worker_id": "a" * 20, "state": "running"}}
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers, "_chromedriver_executable", return_value=self.root / "chromedriver"
        ), patch.object(workers, "_browser_start_cdp_worker", return_value=primary) as start_cdp, patch.object(
            workers.browser_bidi, "cdp_endpoint_ready", return_value=True
        ), patch.object(workers, "_browser_start_bidi_worker") as start_bidi:
            result_value = workers.browser_start(
                str(self.binary),
                port=9557,
                args=["--headless=new"],
                chromedriver_executable=str(self.root / "chromedriver"),
                runtime_seconds=60,
            )
        start_cdp.assert_called_once()
        start_bidi.assert_not_called()
        self.assertIs(result_value, primary)
        self.assertFalse(result_value["fallback"]["selected"])
        self.assertEqual(result_value["fallback"]["selected_adapter"], "chrome-cdp")

    def test_bidi_fallback_selects_bidi_only_after_private_primary_terminalization(self) -> None:
        primary = {"worker": {"worker_id": "b" * 20, "state": "running"}}
        fallback = {"worker": {"worker_id": "c" * 20}}
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers, "_chromedriver_executable", return_value=self.root / "chromedriver"
        ), patch.object(workers, "_browser_start_cdp_worker", return_value=primary), patch.object(
            workers.browser_bidi, "cdp_endpoint_ready", side_effect=[False, False]
        ), patch.object(
            workers, "worker_stop", return_value={"worker": {"state": "stopped"}}
        ) as stop_primary, patch.object(
            workers.resources, "inspect_resource", return_value=None
        ), patch.object(
            workers, "_browser_start_bidi_worker", return_value=fallback
        ) as start_bidi:
            result_value = workers.browser_start(
                str(self.binary),
                port=9558,
                args=["--headless=new"],
                chromedriver_executable=str(self.root / "chromedriver"),
                runtime_seconds=60,
            )
        self.assertIs(result_value, fallback)
        stop_primary.assert_called_once_with("b" * 20, expected_kind="browser")
        kwargs = start_bidi.call_args.kwargs
        self.assertEqual(kwargs["port"], 9558)
        evidence = kwargs["fallback_evidence"]
        self.assertTrue(evidence["selected"])
        self.assertFalse(evidence["effect_started"])
        self.assertEqual(evidence["effect_state"], "not_started")
        self.assertEqual(evidence["primary_worker_id"], "b" * 20)

    def test_bidi_fallback_blocks_when_private_primary_cannot_terminalize(self) -> None:
        primary = {"worker": {"worker_id": "d" * 20, "state": "running"}}
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers, "_chromedriver_executable", return_value=self.root / "chromedriver"
        ), patch.object(workers, "_browser_start_cdp_worker", return_value=primary), patch.object(
            workers.browser_bidi, "cdp_endpoint_ready", return_value=False
        ), patch.object(
            workers, "worker_stop", return_value={"worker": {"state": "running"}}
        ), patch.object(workers, "_browser_start_bidi_worker") as start_bidi:
            with self.assertRaisesRegex(RuntimeError, "could not be terminalized"):
                workers.browser_start(
                    str(self.binary),
                    port=9559,
                    args=["--headless=new"],
                    chromedriver_executable=str(self.root / "chromedriver"),
                    runtime_seconds=60,
                )
        start_bidi.assert_not_called()

    def test_bidi_fallback_blocks_when_primary_port_lease_remains(self) -> None:
        primary = {"worker": {"worker_id": "e" * 20, "state": "running"}}
        with patch.object(workers, "_executable", return_value=self.binary.resolve()), patch.object(
            workers, "_chromedriver_executable", return_value=self.root / "chromedriver"
        ), patch.object(workers, "_browser_start_cdp_worker", return_value=primary), patch.object(
            workers.browser_bidi, "cdp_endpoint_ready", return_value=False
        ), patch.object(
            workers, "worker_stop", return_value={"worker": {"state": "stopped"}}
        ), patch.object(
            workers.resources, "inspect_resource", return_value={"owner_id": "worker:other"}
        ), patch.object(workers, "_browser_start_bidi_worker") as start_bidi:
            with self.assertRaisesRegex(RuntimeError, "port lease remains active"):
                workers.browser_start(
                    str(self.binary),
                    port=9560,
                    args=["--headless=new"],
                    chromedriver_executable=str(self.root / "chromedriver"),
                    runtime_seconds=60,
                )
        start_bidi.assert_not_called()

    def test_bidi_record_adapter_accepts_configured_driver_name(self) -> None:
        record = {
            "executable": str(self.binary),
            "port": 9566,
            "argv_json": json.dumps([
                str(self.root / "chromedriver-150-custom"),
                "--port=9566",
                "--allowed-ips=127.0.0.1",
                "--verbose",
            ]),
        }
        adapter = workers._browser_record_adapter(record)
        self.assertEqual(adapter["adapter_id"], workers.BROWSER_BIDI_ADAPTER_ID)
        self.assertEqual(adapter["protocol"], "webdriver-bidi")

    def test_bidi_record_adapter_rejects_noncanonical_driver_argv(self) -> None:
        record = {
            "executable": str(self.binary),
            "port": 9567,
            "argv_json": json.dumps([
                str(self.root / "chromedriver"),
                "--port=9999",
                "--allowed-ips=127.0.0.1",
                "--verbose",
            ]),
        }
        adapter = workers._browser_record_adapter(record)
        self.assertEqual(adapter["adapter_id"], "chrome-cdp")
        self.assertEqual(adapter["protocol"], "cdp")

    def test_bidi_session_setup_failure_requires_verified_compensation(self) -> None:
        driver = self.root / "chromedriver"
        driver.write_text("#!/bin/sh\nexit 0\n")
        driver.chmod(0o755)
        evidence = {
            "schema_version": 1,
            "armed": True,
            "selected": True,
            "primary_worker_id": "9" * 20,
            "effect_started": False,
            "effect_state": "not_started",
        }
        with patch.object(workers.operator, "_run", return_value=result()), patch.object(
            workers.browser_bidi, "driver_ready"
        ), patch.object(
            workers.browser_bidi, "create_chrome_session", side_effect=RuntimeError("session failed")
        ):
            with self.assertRaisesRegex(RuntimeError, "session failed"):
                workers._browser_start_bidi_worker(
                    binary=self.binary.resolve(),
                    driver=driver.resolve(),
                    port=9568,
                    extra=["--headless=new"],
                    runtime=60,
                    fallback_evidence=evidence,
                )
        self.assertIsNone(workers.resources.inspect_resource("port:9568"))
        self.assertFalse(any((workers.WORKER_STATE / "profiles").glob("*")))

    def test_bidi_session_setup_failure_surfaces_incomplete_compensation(self) -> None:
        driver = self.root / "chromedriver"
        driver.write_text("#!/bin/sh\nexit 0\n")
        driver.chmod(0o755)
        evidence = {"schema_version": 1, "armed": True, "selected": True}
        with patch.object(workers.operator, "_run", return_value=result()), patch.object(
            workers.browser_bidi, "driver_ready"
        ), patch.object(
            workers.browser_bidi, "create_chrome_session", side_effect=RuntimeError("session failed")
        ), patch.object(
            workers, "worker_stop", side_effect=RuntimeError("stop failed")
        ):
            with self.assertRaisesRegex(RuntimeError, "compensation could not be verified"):
                workers._browser_start_bidi_worker(
                    binary=self.binary.resolve(),
                    driver=driver.resolve(),
                    port=9569,
                    extra=["--headless=new"],
                    runtime=60,
                    fallback_evidence=evidence,
                )

    def test_bidi_fallback_start_binds_private_session_and_control_plane(self) -> None:
        driver = self.root / "chromedriver"
        driver.write_text("#!/bin/sh\nexit 0\n")
        driver.chmod(0o755)
        evidence = {
            "schema_version": 1,
            "armed": True,
            "selected": True,
            "primary_worker_id": "f" * 20,
            "primary_adapter": "chrome-cdp",
            "primary_state": "stopped",
            "effect_started": False,
            "effect_state": "not_started",
            "fallback_authorized": True,
        }
        session = {
            "session_id": "session-1",
            "websocket_url": "ws://127.0.0.1:9561/session/session-1",
            "browser_version": "151.0",
            "driver_version": "150.0",
        }
        with patch.object(workers.operator, "_run", return_value=result()), patch.object(
            workers.browser_bidi, "driver_ready"
        ), patch.object(
            workers.browser_bidi, "create_chrome_session", return_value=session
        ):
            started = workers._browser_start_bidi_worker(
                binary=self.binary.resolve(),
                driver=driver.resolve(),
                port=9561,
                extra=["--headless=new"],
                runtime=60,
                fallback_evidence=evidence,
            )
        worker = started["worker"]
        self.assertEqual(worker["control_plane"]["adapter"]["id"], workers.BROWSER_BIDI_ADAPTER_ID)
        self.assertEqual(worker["control_plane"]["adapter"]["protocol"], "webdriver-bidi")
        self.assertEqual(worker["control_plane"]["browser"]["selection_role"], "qualified-pre-effect-fallback")
        self.assertIn("Firefox availability", worker["control_plane"]["does_not_establish"])
        self.assertNotIn("Firefox or WebDriver BiDi availability", worker["control_plane"]["does_not_establish"])
        self.assertTrue(started["fallback"]["session_ready"])
        record = workers._row(worker["worker_id"])
        private = Path(record["config_path"]).parent / workers.BROWSER_BIDI_SESSION_NAME
        self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
        self.assertNotIn(session["session_id"], json.dumps(worker))
        self.assertNotIn(session["websocket_url"], json.dumps(worker))

    def test_semantic_adapter_selects_chrome_webdriver_bidi_record(self) -> None:
        worker_id = "e" * 20
        directory = workers.WORKER_STATE / "instances" / worker_id
        directory.mkdir(parents=True, mode=0o700)
        config = directory / "worker.json"
        config.write_text("{}")
        driver = self.root / "chromedriver"
        record = {
            "worker_id": worker_id,
            "kind": "browser",
            "executable": str(self.binary.resolve()),
            "argv_json": json.dumps([
                str(driver),
                "--port=9560",
                "--allowed-ips=127.0.0.1",
                "--verbose",
            ]),
            "config_path": str(config),
            "port": 9560,
        }
        workers._write_private_worker_json(
            directory,
            workers.BROWSER_BIDI_SESSION_NAME,
            {
                "schema_version": 1,
                "session_id": "session-2",
                "websocket_url": "ws://127.0.0.1:9560/session/session-2",
                "browser_version": "151.0",
                "driver_version": "150.0",
            },
        )
        adapter = workers._browser_semantic_adapter(record, timeout_seconds=10)
        self.assertIsInstance(adapter, workers.ChromeWebDriverBidiAdapter)

    def test_bidi_activation_target_drift_fails_before_navigation(self) -> None:
        expected = {
            "origin": "https://example.com",
            "ready_state": "complete",
            "title": "Example",
            "main_frame_id": "ctx",
            "loader_id": "loader",
            "navigation_entry_id": "entry",
            "elements": [],
        }
        original = "https://example.com/issues"
        element = {
            "backend_node_id": "1",
            "role": "link",
            "name": "Issues",
            "navigation_target_sha256": hashlib.sha256(original.encode()).hexdigest(),
        }
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=None)
        with patch.object(
            workers, "_read_browser_bidi_session", return_value={"websocket_url": "ws://127.0.0.1:9561/session/x"}
        ), patch.object(workers.browser_bidi, "BidiJsonConnection", return_value=connection), patch.object(
            workers, "_browser_bidi_context", return_value="ctx"
        ), patch.object(workers, "_browser_bidi_decode_state", return_value=expected), patch.object(
            workers, "_browser_bidi_evaluate", return_value=json.dumps("https://example.com/changed")
        ):
            adapter = workers.ChromeWebDriverBidiAdapter({}, timeout_seconds=10)
            with self.assertRaisesRegex(RuntimeError, "stale-snapshot"):
                adapter.activate_link(expected_state=expected, expected_element=element)
        self.assertFalse(
            any(call.args and call.args[0] == "browsingContext.navigate" for call in connection.call.call_args_list)
        )


    def test_bidi_session_rejects_websocket_port_drift(self) -> None:
        from grabowski_browser_bidi import BrowserBidiError, _validate_chrome_ws
        with patch("grabowski_browser_bidi.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9563))
        ]):
            with self.assertRaisesRegex(BrowserBidiError, "identity mismatch"):
                _validate_chrome_ws(
                    "ws://127.0.0.1:9563/session/session-3",
                    expected_session_id="session-3",
                    expected_port=9562,
                )

    def test_bidi_scroll_element_drift_fails_closed(self) -> None:
        expected = {
            "origin": "https://example.com",
            "ready_state": "complete",
            "title": "Example",
            "main_frame_id": "ctx",
            "loader_id": "loader",
            "navigation_entry_id": "entry",
            "elements": [],
        }
        element = {
            "backend_node_id": "7",
            "role": "heading",
            "name": "Expected heading",
            "navigation_target_sha256": None,
        }
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=None)
        with patch.object(
            workers, "_read_browser_bidi_session", return_value={"websocket_url": "ws://127.0.0.1:9565/session/x"}
        ), patch.object(workers.browser_bidi, "BidiJsonConnection", return_value=connection), patch.object(
            workers, "_browser_bidi_context", return_value="ctx"
        ), patch.object(workers, "_browser_bidi_decode_state", return_value=expected), patch.object(
            workers, "_browser_bidi_evaluate", return_value=json.dumps({"role": "heading", "name": "Changed heading"})
        ):
            adapter = workers.ChromeWebDriverBidiAdapter({}, timeout_seconds=10)
            with self.assertRaisesRegex(RuntimeError, "stale-snapshot"):
                adapter.perform_local_ui_effect(
                    {"action_kind": "scroll_into_view"},
                    expected_state=expected,
                    expected_element=element,
                )


    def test_browser_semantic_ui_intents_validate_text_before_io(self) -> None:
        element = workers.BROWSER_ELEMENT_ID_PREFIX + "a" * 64
        for value in (None, "", "A" * 2049, "hidden\x00character", 100):
            with self.subTest(value=str(value)[:15]), self.assertRaises(ValueError):
                workers._browser_intent(
                    "fill_text", element_id=element,
                    navigation_target=None, text_value=value,
                )
        allowed = workers._browser_intent(
            "fill_text", element_id=element,
            navigation_target=None, text_value="Test entry",
        )
        self.assertEqual(allowed["effect_class"], "local_ui")
        self.assertEqual(allowed["text_value"], "Test entry")
        for action in ("click_button", "press_enter", "navigate", "activate"):
            with self.subTest(action=action), self.assertRaises(ValueError):
                workers._browser_intent(
                    action, element_id=None if action == "navigate" else element,
                    navigation_target="https://example.org/" if action == "navigate" else None,
                    text_value="must not accept",
                )
        catalog = workers._browser_semantic_catalog()["intents"]
        self.assertTrue(catalog["fill_text"]["requires_text_value"])
        self.assertEqual(catalog["click_button"]["effect_class"], "network_navigation")
        self.assertFalse(catalog["press_enter"]["requires_text_value"])

    def test_fill_text_receipt_codes_stay_on_semantic_gateway(self):
        for code in ("field-invalid", "field-unchanged"):
            self.assertNotIn(code, workers.BROWSER_FORM_RESULT_CODES)
            result = {"schema_version": 1, "ok": False, "result_code": code, "state": None}
            receipt = workers._validate_node_browser_semantic_receipt(
                {"returncode": 1, "stdout": json.dumps(result)}, {"op": "fill_text"})
            self.assertEqual(workers._browser_outcome_code_from_node(receipt["result_code"]),
                             code.replace("-", "_"))

    def test_browser_semantic_fill_text_binds_secret_to_worker_hmac_without_echo(self) -> None:
        worker = self._running_browser(port=9761)
        text = "unique-nonpublic-example-no-echo"
        before = self._semantic_state_payload(elements=[{
            "backend_node_id": "201",
            "role": "textbox",
            "name": "Todo entry",
        }])
        with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", return_value=before,
        ):
            observed = workers.browser_semantic_observe(worker["worker_id"])
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation",
        ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, before],
        ) as run, patch.object(workers.base, "_append_audit_with_digest",
                        side_effect=["a" * 64, "b" * 64]) as audit:
            result_payload = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "act",
                snapshot_id=observed["snapshot_id"], action_kind="fill_text",
                element_id=observed["elements"][0]["element_id"],
                text_value=text,
            )
        self.assertTrue(result_payload["ok"])
        self.assertEqual(result_payload["effect_class"], "local_ui")
        self.assertRegex(result_payload["target_hmac_sha256"], r"^[0-9a-f]{64}$")
        private = run.call_args_list[1].args[1]
        self.assertEqual(private["text_value"], text)
        self.assertEqual(private["op"], "fill_text")
        serialized = json.dumps(result_payload) + json.dumps(
            [call.args[0] for call in audit.call_args_list]
        )
        self.assertNotIn(text, serialized)
        self.assertNotIn('"text_value"', serialized)
        self.assertFalse(result_payload["retry_readback"]["retry_authorized"])

    def test_native_form_gateway_resolves_target_and_separates_read_authority(self) -> None:
        worker = self._running_browser(port=9766)
        selection = {"role": "combobox", "name_contains": "Visibility",
                     "expected_origin": "https://example.invalid"}
        value = "Private-unique-no-echo"
        before = self._semantic_state_payload(
            origin=selection["expected_origin"], elements=[{
                "backend_node_id": "201", "role": "combobox", "name": "Visibility",
            }],
        )
        before["state"]["observation_filter"] = selection
        for action, effect, mutation in [
            ("set_native_value", "form_field_mutation", True),
            ("verify_native_value", "read", False),
        ]:
            with self.subTest(action=action), patch.object(
                workers.operator, "_require_operator_capability"
            ), patch.object(
                workers.operator, "_require_operator_mutation"
            ) as require_mutation, patch.object(
                workers, "_observe", return_value=self._running_observation()
            ), patch.object(
                workers, "_run_node_browser_semantic", side_effect=[before, before, before]
            ) as run, patch.object(
                workers.base, "_append_audit_with_digest", return_value="a" * 64
            ) as audit:
                outcome = workers.grabowski_browser_worker_semantic(
                    worker["worker_id"], "act", action_kind=action,
                    observation_filter=selection, text_value=value,
                )
            self.assertTrue(outcome["ok"], outcome)
            self.assertEqual(outcome["effect_class"], effect)
            self.assertEqual(outcome["effect_state"], "observed" if mutation else "not_applicable")
            self.assertEqual(require_mutation.call_count, int(mutation))
            self.assertEqual([call.args[1]["op"] for call in run.call_args_list],
                             ["read_state", "read_state", action])
            self.assertEqual(run.call_args_list[-1].args[1]["text_value"], value)
            self.assertFalse(outcome["retry_readback"]["retry_authorized"])
            self.assertNotIn(value, json.dumps(outcome))
            self.assertNotIn(value, json.dumps([call.args[0] for call in audit.call_args_list]))

    def test_diagnose_fill_gateway_private_read_only(self):
        worker = self._running_browser(port=9766)
        before = self._semantic_state_payload(elements=[{
            "backend_node_id": "201", "role": "textbox", "name": "Private label",
        }])
        detail = dict(reason="binding", binding="missing_label", kind="text",
                      widget="row", focus="selected", mode="unchecked",
                      editability="editable", decimalHint=True, patternHint=False)
        self.assertIn("diagnose_fill", workers.PERSONAL_ATTACHMENT_OPERATIONS)
        self.assertTrue(workers._valid_fill_diagnostic({"reason": "bind_exception"}))
        for bad in (dict(detail, value="secret"), dict(detail, reason="secret"),
                    dict(detail, focus="raw"), dict(detail, decimalHint=1), {"reason": "eligible"}):
            self.assertFalse(workers._valid_fill_diagnostic(bad))
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as mutate, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, before, dict(before, detail=detail)]
        ) as node, patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64) as audit:
            snap = workers.browser_semantic_observe(worker["worker_id"])
            result = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "act", action_kind="diagnose_fill",
                snapshot_id=snap["snapshot_id"], element_id=snap["elements"][0]["element_id"],
                text_value="candidate-marker")
        self.assertEqual(node.call_args.args[1]["op"], "diagnose_fill")
        self.assertEqual(result["target_detail"], detail)
        self.assertEqual(result["effect_state"], "not_applicable")
        mutate.assert_not_called()
        for token in ("candidate-marker", "Private label", "backend_node_id"):
            self.assertNotIn(token, repr(result) + repr(audit.call_args_list))

    def test_browser_target_value_is_complete_and_absent_from_audit(self) -> None:
        worker = self._running_browser(port=9766)
        selection = {"role": "textbox", "name_contains": "Memo",
                     "expected_origin": "https://example.invalid"}
        before = self._semantic_state_payload(
            origin=selection["expected_origin"], elements=[{
                "backend_node_id": "201", "role": "textbox", "name": "Memo",
            }],
        )
        before["state"]["observation_filter"] = selection
        detail = {"value": "A  B\n" * 200}
        with patch.object(workers.operator, "_require_operator_capability"), patch.object(
            workers.operator, "_require_operator_mutation"
        ) as mutate, patch.object(
            workers, "_observe", return_value=self._running_observation()
        ), patch.object(
            workers, "_run_node_browser_semantic", side_effect=[before, before, dict(before, detail=detail)]
        ), patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64) as audit:
            outcome = workers.grabowski_browser_worker_semantic(
                worker["worker_id"], "act", action_kind="read_value", observation_filter=selection)
        self.assertTrue(outcome["ok"], outcome)
        self.assertEqual(outcome.pop("target_detail"), detail)
        self.assertEqual(outcome["effect_state"], "not_applicable")
        mutate.assert_not_called()
        self.assertNotIn("A  B", repr(outcome))
        self.assertNotIn("A  B", repr(audit.call_args_list))
        with self.assertRaises(ValueError):
            workers._normalize_browser_observation_filter(
                {"role": "visual", "expected_origin": selection["expected_origin"], "x": "-1", "y": "2"})

    def test_exact_pointer_gateway_resolves_and_revalidates_target(self) -> None:
        for index, (action, role, effect) in enumerate((
            ("click_gridcell", "gridcell", "network_navigation"),
            ("click_treeitem", "treeitem", "network_navigation"),
            ("hover_button", "button", "local_ui"),
        )):
            with self.subTest(action=action):
                worker = self._running_browser(port=9770 + index)
                selection = {"role": role, "name_contains": "Exact target",
                             "expected_origin": "https://example.invalid"}
                before = self._semantic_state_payload(
                    origin=selection["expected_origin"], elements=[{
                        "backend_node_id": "201", "role": role, "name": "Exact target",
                    }])
                before["state"]["observation_filter"] = selection
                with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                    workers.operator, "_require_operator_mutation"
                ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                    workers, "_run_node_browser_semantic", side_effect=[before, before, before]
                ) as run, patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64):
                    outcome = workers.grabowski_browser_worker_semantic(
                        worker["worker_id"], "act", action_kind=action, observation_filter=selection)
                self.assertTrue(outcome["ok"], outcome)
                self.assertEqual(outcome["effect_class"], effect)
                self.assertFalse(outcome["retry_readback"]["retry_authorized"])
                self.assertEqual([x.args[1]["op"] for x in run.call_args_list],
                                 ["read_state", "read_state", action])
                with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                    workers.operator, "_require_operator_mutation"
                ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                    workers, "_run_node_browser_semantic",
                    side_effect=[before, before, {"ok": False, "result_code": "element-contract"}]
                ), patch.object(workers.base, "_append_audit_with_digest", return_value="b" * 64):
                    rejected = workers.grabowski_browser_worker_semantic(
                        worker["worker_id"], "act", action_kind=action, observation_filter=selection)
                self.assertFalse(rejected["ok"])
                self.assertEqual(rejected["effect_state"], "not_started")
                for invalid in (None, {"role": role, "name_contains": "Exact target"},
                                {**selection, "role": "textbox"}):
                    with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                        workers, "browser_semantic_observe"
                    ) as observe, self.assertRaises(ValueError):
                        workers.browser_semantic_gateway(
                            worker["worker_id"], "act", action_kind=action, observation_filter=invalid)
                    observe.assert_not_called()

    def test_filtered_click_feedback_is_diagnostic_only(self):
        worker = self._running_browser(port=9782)
        selection = {"role": "button", "name_contains": "Target",
                     "expected_origin": "http://device.home.arpa"}
        before = self._semantic_state_payload()
        before["state"]["observation_filter"] = selection
        for roles in (["dialog", "status"], ["dialog", "private"], [{"secret": 1}], []):
            failure = {"schema_version": 1, "ok": False, "result_code": "navigation-uncorrelated",
                       "state": None, "new_ax_roles": roles}
            with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                workers.operator, "_require_operator_mutation",
            ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                workers, "_run_node_browser_semantic", side_effect=[before, before, failure],
            ) as run, patch.object(workers.base, "_append_audit_with_digest",
                                   return_value="b" * 64):
                obs = workers.browser_semantic_observe(worker["worker_id"], observation_filter=selection)
                result = workers.grabowski_browser_worker_semantic(
                    worker["worker_id"], "act", action_kind="click_button",
                    observation_filter=selection, snapshot_id=obs["snapshot_id"],
                    element_id=obs["elements"][0]["element_id"])
            self.assertEqual(run.call_count, 3)
            self.assertFalse(result["ok"])
            self.assertEqual(result["result_code"], "outcome_unknown")
            self.assertIsNone(result["post_action_snapshot_id"])
            self.assertFalse(result["retry_readback"]["retry_authorized"])
            audit = workers._browser_semantic_audit_record(result, phase="outcome")
            for receipt in (result, audit):
                self.assertEqual(receipt.get("new_ax_roles"), roles if roles == ["dialog", "status"] else None)

    def test_browser_semantic_button_and_enter_require_right_role_and_readback(self) -> None:
        cases = (("click_button", "button"), ("press_enter", "textbox"))
        for index, (action, role) in enumerate(cases):
            with self.subTest(action=action):
                worker = self._running_browser(port=9763 + index)
                before = self._semantic_state_payload(elements=[{
                    "backend_node_id": "201", "role": role, "name": "Input",
                }])
                after = self._semantic_state_payload(title="Changed", elements=[{
                    "backend_node_id": "202", "role": "heading", "name": "Result",
                }])
                with patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                    workers, "_run_node_browser_semantic", return_value=before,
                ):
                    observed = workers.browser_semantic_observe(worker["worker_id"])
                with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                    workers.operator, "_require_operator_mutation",
                ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                    workers, "_run_node_browser_semantic", side_effect=[before, after],
                ) as run, patch.object(workers.base, "_append_audit_with_digest",
                                side_effect=["a" * 64, "b" * 64]):
                    outcome = workers.grabowski_browser_worker_semantic(
                        worker["worker_id"], "act", snapshot_id=observed["snapshot_id"],
                        action_kind=action, element_id=observed["elements"][0]["element_id"],
                    )
                self.assertTrue(outcome["ok"])
                self.assertEqual(outcome["effect_state"], "observed")
                self.assertNotEqual(outcome["post_action_snapshot_id"], observed["snapshot_id"])
                self.assertEqual(run.call_args_list[1].args[1]["op"], action)
                with patch.object(workers.operator, "_require_operator_capability"), patch.object(
                    workers.operator, "_require_operator_mutation",
                ), patch.object(workers, "_observe", return_value=self._running_observation()), patch.object(
                    workers, "_run_node_browser_semantic", return_value=before,
                ) as fail_run, patch.object(workers.base, "_append_audit_with_digest", return_value="a" * 64):
                    wrong = workers.grabowski_browser_worker_semantic(
                        worker["worker_id"], "act", snapshot_id=observed["snapshot_id"],
                        action_kind="fill_text" if role == "button" else "click_button",
                        element_id=observed["elements"][0]["element_id"],
                        **({"text_value": "hello"} if role == "button" else {}),
                    )
                self.assertFalse(wrong["ok"])
                self.assertEqual(wrong["result_code"], "element_contract")
                self.assertEqual(fail_run.call_count, 1)

    def test_browser_semantic_ui_node_keeps_roles_and_effects_private(self) -> None:
        source = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("['click_button', 'fill_text', 'press_enter']", source)
        self.assertIn("verifyElementImmediately(expectedElement)", source)
        self.assertIn("Input.insertText", source)
        self.assertIn("Input.dispatchKeyEvent", source)
        self.assertIn("request.text_value", source)
        self.assertIn("Runtime.releaseObject", source)
        self.assertIn("root.activeElement", source)
        self.assertIn("this.getRootNode()", source)
        self.assertNotIn("document.querySelector", source)


    def test_semantic_toggle_button_state_changes_private_snapshot_identity(self) -> None:
        """ARIA-only toggle effects must give a new snapshot, without public raw state."""
        before_raw = [{
            "backend_node_id": "201", "role": "button", "name": "Mute",
            "navigation_target_sha256": None,
            "interaction_state": {"pressed": False, "expanded": False, "alien": "secret"},
        }]
        after_raw = [{**before_raw[0], "interaction_state": {
            "pressed": True, "expanded": False, "alien": "secret",
        }}]
        before_elements = workers._bounded_browser_elements(before_raw)
        after_elements = workers._bounded_browser_elements(after_raw)
        self.assertEqual(before_elements[0]["interaction_state"], {
            "pressed": False, "expanded": False,
        })
        self.assertEqual(after_elements[0]["interaction_state"], {
            "pressed": True, "expanded": False,
        })
        self.assertNotIn("alien", str(before_elements))
        base = self._semantic_state_payload(elements=before_elements)["state"]
        updated = {**base, "elements": after_elements}
        key = b"toggle-probe-key" * 3
        before = workers._browser_observation("0" * 20, base, key)
        after = workers._browser_observation("0" * 20, updated, key)
        self.assertNotEqual(before["snapshot_id"], after["snapshot_id"])
        self.assertNotEqual(before["elements"][0]["element_id"], after["elements"][0]["element_id"])
        self.assertEqual(before["elements"][0]["role"], "button")
        self.assertEqual(before["elements"][0]["name"], "Mute")
        self.assertNotIn("interaction_state", before["elements"][0])
        self.assertNotIn("interaction_state", after["elements"][0])
        public = workers._browser_public_observation(after)["elements"][0]
        self.assertIs(public["expanded"], False)
        self.assertNotIn("pressed", public)

    def test_semantic_toggle_state_is_bounded_and_compared_by_cdp(self) -> None:
        raw = [{
            "backend_node_id": "101", "role": "button", "name": "Mute",
            "interaction_state": {"pressed": "mixed", "expanded": True},
        }, {
            "backend_node_id": "102", "role": "textbox", "name": "Name",
            "interaction_state": {"pressed": True, "expanded": True},
        }, {
            "backend_node_id": "103", "role": "button", "name": "Other",
            "interaction_state": {"pressed": "invalid", "expanded": "true"},
        }]
        bounded = workers._bounded_browser_elements(raw)
        self.assertEqual(bounded[0]["interaction_state"], {"pressed": "mixed", "expanded": True})
        self.assertNotIn("interaction_state", bounded[1])
        self.assertNotIn("interaction_state", bounded[2])
        node = workers.BROWSER_SEMANTIC_NODE_SOURCE
        self.assertIn("Array.isArray(properties)", node)
        self.assertIn("['pressed', 'expanded']", node)
        self.assertIn("readButtonInteractionState(node.backendDOMNodeId, node.properties)", node)
        self.assertIn("aria-pressed", node)
        self.assertIn("aria-expanded", node)
        self.assertIn("DOM.describeNode", node)
        self.assertIn("JSON.stringify(element.interaction_state || null)", node)
        self.assertIn("JSON.stringify(expected.interaction_state || null)", node)


    def test_personal_attachment_is_exclusive_with_launch_parameters(self) -> None:
        for arguments in (
            {"executable": str(self.binary)}, {"port": 9222}, {"args": []},
            {"persistent_profile": str(self.root / "other")},
            {"operator_profile": "wiso-nicole"}, {"chromedriver_executable": "driver"},
        ):
            with self.subTest(arguments=arguments), patch.object(workers, "_start_personal_attachment") as start:
                with self.assertRaisesRegex(ValueError, "exclusive"):
                    workers.browser_start(attach_origin="https://example.test", **arguments)
                start.assert_not_called()

    def test_personal_profile_is_reserved_and_never_owned_by_worker(self) -> None:
        with patch.object(workers.operator, "HOME", self.root):
            profile = workers.worker_process.personal_chrome_profile(self.root)
            profile.mkdir(mode=0o700, parents=True)
            marker = profile / "owner-file"
            marker.write_text("owner-controlled")
            for candidate in (profile, profile.parent, profile / "nested"):
                with self.assertRaisesRegex(PermissionError, "owner-launched"):
                    workers._browser_profile("a" * 20, str(candidate))
            identity = {"profile": str(profile), "launcher": str(self.binary.resolve()), "port": 9239}
            with patch.object(workers, "_configured_canonical_chrome", return_value=self.binary.resolve()), patch.object(
                workers.worker_process, "personal_chrome_identity", return_value=identity
            ), patch.object(workers.shutil, "which", return_value=str(self.binary)), patch.object(
                workers.operator, "_run", return_value=result()
            ) as run, patch.object(workers, "_start_personal_identity_verifier") as verifier:
                public = workers.browser_start(attach_origin="https://example.test", runtime_seconds=60)["worker"]
                verifier.assert_called_once()
                record = workers._row(public["worker_id"])
                config = json.loads(Path(record["config_path"]).read_text())
                self.assertEqual(config["kind"], "browser-attachment")
                self.assertIsNone(public["port"])
                self.assertFalse(workers._browser_native_close(record))
                self.assertEqual(public["control_plane"]["intent"]["browser_owned_by_worker"], False)
                self.assertIn("--property=KillMode=control-group", run.call_args.args[0])
                self.assertNotIn(f"--property=ReadWritePaths={profile}", run.call_args.args[0])
                self.assertNotIn(str(profile), json.loads(record["ephemeral_paths_json"]))
            terminal = inactive_unit_result()
            with patch.object(workers.operator, "_run", return_value=terminal), patch.object(
                workers, "_browser_native_listener_closed", side_effect=AssertionError("personal listener is not owned")
            ):
                stopped = workers.worker_stop(public["worker_id"], expected_kind="browser")
            self.assertEqual(stopped["worker"]["state"], "stopped")
            self.assertEqual(marker.read_text(), "owner-controlled")
            self.assertTrue(profile.is_dir())
            for key in public["lease_keys"]:
                self.assertIsNone(workers.resources.inspect_resource(key))

    def test_personal_attachment_locator_rejects_noncanonical_data(self) -> None:
        wp = workers.worker_process
        valid = b"9239\n/devtools/browser/12345678-1234-1234-1234-123456789abc\n"
        self.assertEqual(wp._personal_devtools_locator(valid)[0], 9239)
        for raw in (b"80\n/devtools/browser/12345678-1234-1234-1234-123456789abc\n",
                    b"9239\nws://example.test/\n", b"9239\n/devtools/page/12345678-1234-1234-1234-123456789abc\n",
                    valid + b"third-line\n"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, PermissionError)):
                wp._personal_devtools_locator(raw)

    def test_personal_attachment_missing_locator_is_fail_closed(self) -> None:
        with patch.object(workers.operator, "HOME", self.root), patch.object(
            workers, "_configured_canonical_chrome", return_value=self.binary.resolve()
        ), patch.object(workers.worker_process, "personal_chrome_identity", side_effect=RuntimeError("no approved endpoint")), patch.object(workers, "_start") as start:
            with self.assertRaisesRegex(RuntimeError, "no approved endpoint"):
                workers.browser_start(attach_origin="https://example.test")
            start.assert_not_called()


    def test_personal_attachment_process_and_listener_identity(self) -> None:
        wp = workers.worker_process
        proc_root = self.root / "proc-fixture"
        proc = proc_root / "123"
        (proc / "fd").mkdir(parents=True)
        (proc_root / "net").mkdir()
        profile = self.root / "personal-profile"
        executable = self.binary.resolve()
        (proc / "exe").symlink_to(executable)
        base_argv = [os.fsencode(executable), os.fsencode("--user-data-dir=" + str(profile))]

        def write_argv(args, *, start=None):
            raw = b"\0".join(args) + b"\0"
            (proc / "cmdline").write_bytes(raw)
            page = os.sysconf("SC_PAGE_SIZE")
            start = page if start is None else start
            end = start + len(raw)
            fields = ["0"] * 49
            fields[0], fields[19] = "S", "42"
            fields[45:49] = list(map(str, (start, end, end, end + page)))
            (proc / "stat").write_text("123 (chrome) " + " ".join(fields) + "\n")

        write_argv(base_argv)
        port = 9239
        tcp = proc_root / "net/tcp"
        header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

        def listener(address, inode):
            return f"0: {address}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 {os.getuid()} 0 {inode}\n"

        tcp.write_text(header + listener("0100007F", "12345"))
        fd = proc / "fd/7"
        fd.symlink_to("socket:[12345]")
        real_path = Path

        def proc_path(value):
            if str(value) == "/proc":
                return proc_root
            if str(value) == "/proc/net":
                return proc_root / "net"
            return real_path(value)

        with patch.object(wp, "Path", side_effect=proc_path):
            self.assertEqual(wp._personal_chrome_process(profile, executable), (proc, "42"))
            self.assertEqual(wp._personal_listener_inode(proc, port), "12345")
            for address, inode in (("00000000", "12345"), ("0100007F", "54321")):
                tcp.write_text(header + listener(address, inode))
                with self.assertRaises(PermissionError):
                    wp._personal_listener_inode(proc, port)
            tcp.write_text(header + listener("0100007F", "12345") + listener("0100007F", "54321"))
            with self.assertRaises(PermissionError):
                wp._personal_listener_inode(proc, port)
            for forbidden in (b"--remote-debugging-port=9239", b"--enable-automation", b"--headless"):
                write_argv(base_argv + [forbidden])
                with self.assertRaisesRegex(PermissionError, "automation/debugging overrides"):
                    wp._personal_chrome_process(profile, executable)
            # A mixed rewritten title with an untouched argv tail must never
            # be treated as trustworthy original argv.
            write_argv([base_argv[0] + b" --remote-debugging-port=9239", base_argv[1]])
            with self.assertRaisesRegex(PermissionError, "ambiguous.*argv"):
                wp._personal_chrome_process(profile, executable)
            write_argv([base_argv[0], b"", base_argv[1]])
            with self.assertRaisesRegex(PermissionError, "ambiguous.*argv"):
                wp._personal_chrome_process(profile, executable)
            write_argv(base_argv, start=2 * os.sysconf("SC_PAGE_SIZE") - 8)
            with self.assertRaisesRegex(PermissionError, "ambiguous.*argv"):
                wp._personal_chrome_process(profile, executable)
            write_argv(base_argv + [b"--type=renderer"])
            with self.assertRaises(RuntimeError):
                wp._personal_chrome_process(profile, executable)

    def test_personal_attachment_flattened_linux_title_requires_native_singleton(self) -> None:
        # A real Chrome on Linux may expose a single space-rendered title
        # rather than its original NUL argv. Do not recover argv by splitting
        # spaces: verify the independent native singleton ownership as well.
        wp = workers.worker_process
        proc_root = self.root / "proc-title-fixture"
        proc = proc_root / "123"
        (proc / "fd").mkdir(parents=True)
        (proc / "net").mkdir()
        profile = self.root / "personal-title-profile"
        profile.mkdir(mode=0o700)
        executable = self.binary.resolve()
        (proc / "exe").symlink_to(executable)
        wanted = os.fsencode("--user-data-dir=" + str(profile))
        title = os.fsencode(executable) + b" --simulate-outdated-no-au=Tue, 31 Dec 2099 23:59:59 GMT " + wanted
        cmdline = proc / "cmdline"
        cmdline.write_bytes(title + b"\0")
        fields = ["0"] * 49
        fields[0], fields[19] = "S", "42"
        fields[45:49] = ["10000", "10300", "10300", "18000"]

        def write_stat():
            (proc / "stat").write_text("123 (chrome) " + " ".join(fields) + "\n")

        write_stat()
        real_path = Path

        def proc_path(value):
            return proc_root if str(value) == "/proc" else real_path(value)

        with tempfile.TemporaryDirectory(prefix="pa-socket-", dir="/tmp") as raw_dir:
            # The caller's /tmp need not expose the Chrome singleton:
            # reproduce a separate browser mount view with a real socket.
            browser_root = Path(raw_dir) / "root"
            endpoint = Path("/tmp") / "native-singleton-fixture" / "SingletonSocket"
            socket_view = browser_root / endpoint.relative_to("/")
            socket_view.parent.mkdir(parents=True, mode=0o700)
            profile_view = browser_root / profile.relative_to("/")
            profile_view.parent.mkdir(parents=True, exist_ok=True)
            profile_view.symlink_to(profile, target_is_directory=True)
            (proc / "root").symlink_to(browser_root, target_is_directory=True)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(socket_view))
                listener.listen(1)
                lock = profile / "SingletonLock"
                lock.symlink_to(os.uname().nodename + "-123")
                (profile / "SingletonSocket").symlink_to(endpoint)
                (profile / "SingletonCookie").symlink_to("fixture-singleton-nonce")
                nonce = socket_view.parent / "SingletonCookie"
                nonce.symlink_to("fixture-singleton-nonce")
                table = proc / "net/unix"
                header = "Num RefCount Protocol Flags Type St Inode Path\n"
                row = f"0000: 00000002 00000000 00010000 0001 01 98765 {endpoint}\n"
                table.write_text(header + row)
                fd = proc / "fd/7"
                fd.symlink_to("socket:[98765]")

                with patch.object(wp, "Path", side_effect=proc_path):
                    self.assertEqual(wp._personal_chrome_process(profile, executable), (proc, "42"))
                    for suffix in (
                        b" --user-data-dir=/other", b" -user-data-dir=/other",
                        b" --remote-debugging-port=9239", b" -remote-debugging-pipe",
                        b" --remote-allow-origins=*", b" --headless",
                        b" --enable-automation", b" --no-sandbox", b" --",
                    ):
                        with self.subTest(suffix=suffix):
                            cmdline.write_bytes(title + suffix + b"\0")
                            with self.assertRaises(PermissionError):
                                wp._personal_chrome_process(profile, executable)
                    for invalid in (
                        title.replace(wanted, wanted + b"-other"),
                        title + b" --type=renderer",
                        title.replace(wanted, b"--other=" + wanted),
                    ):
                        cmdline.write_bytes(invalid + b"\0")
                        with self.assertRaises(RuntimeError):
                            wp._personal_chrome_process(profile, executable)
                    cmdline.write_bytes(title + b"\0")
                    fields[48] = str(10000 + len(title) + 2)
                    fields[46:48] = ["10010", "10010"]
                    write_stat()
                    with self.assertRaisesRegex(PermissionError, "truncated"):
                        wp._personal_chrome_process(profile, executable)
                    fields[45:49] = ["10000", "10300", "10300", "18000"]
                    write_stat()
                    page = os.sysconf("SC_PAGE_SIZE")
                    raw_title = title + b"\0"
                    start = 2 * page - len(raw_title)
                    fields[45:49] = list(map(str, (start, start + 10, start + 10, start + 2 * page)))
                    write_stat()
                    with self.assertRaisesRegex(PermissionError, "truncated"):
                        wp._personal_chrome_process(profile, executable)
                    fields[45:49] = ["10000", "10300", "10300", "18000"]
                    write_stat()
                    # Unrelated non-UTF-8 kernel socket paths do not change
                    # the exact native singleton path or its ownership.
                    table.write_bytes((header + row).encode() +
                                      b"0001: 00000002 00000000 00010000 0001 01 98766 /tmp/other-\xff\n")
                    self.assertEqual(wp._personal_chrome_process(profile, executable), (proc, "42"))
                    for contents in (header, header + row + row,
                                     header + row.replace("00010000", "00000000")):
                        table.write_text(contents)
                        with self.assertRaisesRegex(PermissionError, "unique native listener"):
                            wp._personal_chrome_process(profile, executable)
                    table.write_text(header + row)
                    fd.unlink()
                    fd.symlink_to("socket:[98766]")
                    with self.assertRaisesRegex(PermissionError, "another process"):
                        wp._personal_chrome_process(profile, executable)
                    fd.unlink()
                    fd.symlink_to("socket:[98765]")
                    lock.unlink()
                    lock.symlink_to(os.uname().nodename + "-124")
                    with self.assertRaisesRegex(PermissionError, "process differs"):
                        wp._personal_chrome_process(profile, executable)
                    lock.unlink()
                    lock.symlink_to(os.uname().nodename + "-123")
                    nonce.unlink()
                    nonce.symlink_to("different-fixture-nonce")
                    with self.assertRaisesRegex(PermissionError, "binding differs"):
                        wp._personal_chrome_process(profile, executable)
                    nonce.unlink()
                    nonce.symlink_to("fixture-singleton-nonce")
                    socket_view.parent.chmod(0o755)
                    try:
                        with self.assertRaisesRegex(PermissionError, "private and user-owned"):
                            wp._personal_chrome_process(profile, executable)
                    finally:
                        socket_view.parent.chmod(0o700)
                    profile_view.unlink()
                    other_profile = self.root / "other-title-profile"
                    other_profile.mkdir(mode=0o700)
                    profile_view.symlink_to(other_profile, target_is_directory=True)
                    with self.assertRaisesRegex(PermissionError, "profile mount identity"):
                        wp._personal_chrome_process(profile, executable)
                    profile_view.unlink()
                    profile_view.symlink_to(profile, target_is_directory=True)
                    self.assertEqual(wp._personal_chrome_process(profile, executable), (proc, "42"))

    def test_personal_attachment_canonical_launcher_resolves_alias(self) -> None:
        alias = self.root / "chrome-alias"
        alias.symlink_to(self.binary)
        with patch.dict(os.environ, {"GRABOWSKI_BROWSER_EXECUTABLES": str(alias)}):
            self.assertEqual(workers._configured_canonical_chrome(), self.binary.resolve())


    def test_personal_attachment_executes_only_validated_connector(self) -> None:
        wp = workers.worker_process
        home = self.root
        directory = home / "connector"
        script = directory / wp.PERSONAL_ATTACHMENT_SCRIPT
        binding = directory / wp.PERSONAL_ATTACHMENT_BINDING
        argv = [str(self.binary), str(script), "--personal-attach", str(binding)]
        config = {"argv": argv, "environment": {"HOME": str(home)}}
        peer, channel = socket.socketpair()
        with peer, channel, patch.object(wp.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_dir=str(home))), patch.object(
            wp, "_read_personal_attachment_binding_file", return_value=({"identity": {}}, b"binding")
        ) as validate, patch.object(wp, "_read_owner_file", return_value=b"connector") as read, patch.object(
            wp, "_connect_personal_verifier", return_value=channel
        ) as connect, patch.object(wp.os, "set_inheritable") as inherit, patch.object(wp.os, "execvpe") as execute:
            descriptor = channel.fileno()
            self.assertEqual(wp._browser_attachment(config), 127)
            validate.assert_called_once_with(binding, home)
            read.assert_called_once_with(script, 512 * 1024, private=True)
            connect.assert_called_once_with(binding, {"identity": {}}, b"binding")
            inherit.assert_called_once_with(descriptor, True)
            self.assertEqual(execute.call_args.args[:2], (argv[0], argv))
            self.assertEqual(execute.call_args.args[2][wp.PERSONAL_VERIFIER_FD_ENV], str(descriptor))
            execute.reset_mock()
            connect.side_effect = PermissionError("stale binding")
            with self.assertRaises(PermissionError):
                wp._browser_attachment(config)
            execute.assert_not_called()

    def test_personal_verifier_reads_live_leases_without_wal_mutation(self) -> None:
        record = {"worker_id": "a" * 20, "port": 9239,
                  "profile_path": str(self.root / "personal-chrome")}
        owner = "worker:" + record["worker_id"]
        keys = ["port:9239", "browser-profile:" + record["profile_path"]]
        workers.resources.acquire_resources(owner, keys, purpose="personal verifier", ttl_seconds=60)
        # Keep a real WAL open. The verifier must see committed revocation
        # without requiring mutation admission or a full audit on each read.
        db = sqlite3.connect(self.resource_db)
        self.addCleanup(db.close)
        self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("BEGIN")
        db.execute("SELECT COUNT(*) FROM leases").fetchone()
        with patch.object(workers.resources.operator, "_require_operator_mutation",
                          side_effect=AssertionError("unexpected WAL mutation admission")):
            workers._personal_attachment_leases(record)
        workers.resources.release_resources(owner, [keys[1]])
        workers.resources.acquire_resources("foreign-owner", [keys[1]], purpose="replacement", ttl_seconds=60)
        with patch.object(workers.resources.operator, "_require_operator_mutation",
                          side_effect=AssertionError("unexpected WAL mutation admission")):
            with self.assertRaises(PermissionError):
                workers._personal_attachment_leases(record)

    def test_personal_identity_verifier_exact_peer_binding_and_revocation(self) -> None:
        # Use the actual kernel Unix peer credentials and real socket framing.
        # Only the native Chrome observation is substituted here; its full
        # executable/profile/listener checks have separate regression coverage.
        wp = workers.worker_process
        import time

        with tempfile.TemporaryDirectory(prefix="pa-verify-", dir="/tmp") as raw_dir:
            directory = Path(raw_dir)
            endpoint = directory / wp.PERSONAL_VERIFIER_SOCKET
            binding_path = directory / wp.PERSONAL_ATTACHMENT_BINDING
            peer_identity = wp.personal_verifier_identity()
            cgroup = Path("/proc/self/cgroup").read_text().splitlines()
            components = [name for row in cgroup for name in row.rsplit(":", 1)[-1].split("/") if name]
            if not components:
                self.skipTest("native cgroup component unavailable in test runner")
            with patch.object(workers.operator, "HOME", self.root):
                profile = wp.personal_chrome_profile(self.root)
                record = {"kind": "browser", "worker_id": "a" * 20,
                          "unit": components[-1], "port": 9239,
                          "profile_path": str(profile), "runtime_seconds": 10,
                          "config_path": str(directory / "worker.json")}
                identity = {"profile": str(profile)}
                binding = {"schema_version": 2, "identity": identity,
                           "origin": "https://example.test", "verifier": peer_identity}
                raw = (workers._canonical_json(binding) + "\n").encode()
                digest = hashlib.sha256(raw).hexdigest()
                binding_path.write_bytes(raw)
                binding_path.chmod(0o600)
                with patch.object(workers, "_personal_attachment_binding", return_value=binding) as native, patch.object(
                    workers.resources, "inspect_resource", return_value={"owner_id": "worker:" + "a" * 20}
                ) as lease, patch.object(wp, "_personal_visible_identity"):
                    workers._start_personal_identity_verifier(record, binding)
                    self.assertEqual(stat.S_IMODE(endpoint.lstat().st_mode), 0o600)
                    # Exercise actual framing and repeated verification on
                    # the admitted connection. Separate-process negative
                    # peer authentication is covered by the next test.
                    with wp._connect_personal_verifier(binding_path, binding, raw) as conn:
                        self.assertEqual(native.call_count, 1)
                        wp._personal_verifier_line(conn, digest)
                        self.assertEqual(native.call_count, 2)
                        lease.return_value = {"owner_id": "another-owner"}
                        with self.assertRaises((OSError, PermissionError)):
                            wp._personal_verifier_line(conn, digest)
                    self.assertEqual(native.call_count, 2)
                # Wrong digest is not a request for arbitrary observation.
                endpoint.unlink()
                with patch.object(workers, "_personal_attachment_binding", return_value=binding) as native, patch.object(
                    workers.resources, "inspect_resource", return_value={"owner_id": "worker:" + "a" * 20}
                ):
                    workers._start_personal_identity_verifier(record, binding)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                        conn.settimeout(4)
                        conn.connect(str(endpoint))
                        with self.assertRaises((OSError, PermissionError)):
                            wp._personal_verifier_line(conn, "0" * 64)
                    native.assert_not_called()

    def test_personal_identity_verifier_rejects_foreign_peers(self) -> None:
        # Distinct native processes, actual SO_PEERCRED and cgroup
        # observations. A copied binding or same-UID socket is insufficient.
        import select
        import threading
        import time

        wp = workers.worker_process
        with tempfile.TemporaryDirectory(prefix="pa-peer-", dir="/tmp") as raw_dir:
            directory = Path(raw_dir)
            endpoint = directory / wp.PERSONAL_VERIFIER_SOCKET
            binding_path = directory / wp.PERSONAL_ATTACHMENT_BINDING
            peer = wp.personal_verifier_identity()
            binding = {"schema_version": 2, "identity": {
                "profile": str(wp.personal_chrome_profile(self.root)),
            }, "origin": "https://example.test", "verifier": peer}
            raw = (workers._canonical_json(binding) + "\n").encode()
            binding_path.write_bytes(raw)
            binding_path.chmod(0o600)
            digest = hashlib.sha256(raw).hexdigest()

            # An actual same-UID child outside the declared unit submits a
            # syntactically valid request for precisely the bound digest.
            # The host must refuse it before native identity/lease checks.
            record = {"kind": "browser", "worker_id": "a" * 20,
                      "unit": "grabowski-unrelated-verifier-test.service",
                      "port": 9239, "profile_path": binding["identity"]["profile"],
                      "runtime_seconds": 10, "config_path": str(directory / "worker.json")}
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                server.bind(str(endpoint))
                endpoint.chmod(0o600)
                server.listen(1)
                with patch.object(workers, "_personal_attachment_binding") as native, patch.object(
                    workers, "_personal_attachment_leases"
                ) as leases:
                    thread = threading.Thread(target=workers._serve_personal_identity,
                        args=(server, endpoint, endpoint.lstat(), record, binding, time.monotonic() + 8),
                        daemon=True)
                    thread.start()
                    try:
                        child = subprocess.run([sys.executable, "-I", "-B", "-c", """
import os, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
    conn.settimeout(4)
    conn.connect(sys.argv[1])
    try:
        conn.sendall(("verify " + sys.argv[2] + " " + "1" * 32 + "\\n").encode())
        data = conn.recv(128)
    except (BrokenPipeError, ConnectionResetError):
        data = b""
    print("connected-and-refused" if not data else "unexpected-proof")
""", str(endpoint), digest], capture_output=True, text=True, timeout=6, check=True)
                        self.assertEqual(child.stdout.strip(), "connected-and-refused")
                        native.assert_not_called()
                        leases.assert_not_called()
                    finally:
                        endpoint.unlink(missing_ok=True)
                        thread.join(timeout=3)
                        self.assertFalse(thread.is_alive())

            # The worker must also reject the reverse impersonation. The
            # listener is created by a different native process, not by a
            # mocked SO_PEERCRED implementation.
            child = subprocess.Popen([sys.executable, "-I", "-B", "-c", """
import os, socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
    server.bind(sys.argv[1])
    os.chmod(sys.argv[1], 0o600)
    attempts = 4
    server.listen(attempts)  # Parent can connect all peers before accept runs.
    server.settimeout(8)
    print("ready", flush=True)
    for _ in range(attempts):
        conn, _ = server.accept()
        with conn:
            conn.settimeout(5)
            data = conn.recv(128)
            print("no-challenge" if not data else "unexpected-challenge", flush=True)
""", str(endpoint)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertTrue(select.select([child.stdout], [], [], 5)[0],
                                "foreign verifier did not publish readiness")
                self.assertEqual(child.stdout.readline().strip(), "ready")
                actual = wp.personal_verifier_identity(child.pid)
                # Refusal must happen before any challenge is transmitted.
                # A valid same-UID peer with a wrong bound PID, start time,
                # boot identity, or cgroup is independently insufficient.
                wrong = (peer, {**actual, "start_time": "0"},
                         {**actual, "boot_id": "stale-boot"},
                         {**actual, "cgroup_sha256": "0" * 64})
                endpoint.chmod(0o660)
                with self.assertRaisesRegex(PermissionError, "socket identity"):
                    wp._connect_personal_verifier(binding_path, {**binding, "verifier": actual}, raw)
                endpoint.chmod(0o600)
                for verifier in wrong:
                    with self.subTest(verifier_field_mismatch=verifier):
                        with self.assertRaisesRegex(PermissionError, "peer identity"):
                            wp._connect_personal_verifier(binding_path, {**binding, "verifier": verifier}, raw)
                stdout, stderr = child.communicate(timeout=6)
                self.assertEqual(child.returncode, 0, stderr)
                self.assertEqual(stdout.splitlines(), ["no-challenge"] * 4)
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.communicate(timeout=5)
                endpoint.unlink(missing_ok=True)

            # A stale verifier binding after a host restart must not be
            # accepted merely because the browser/profile is unchanged.
            binding_path.write_text(workers._canonical_json({
                **binding, "verifier": {**peer, "start_time": "0"},
            }) + "\n")
            with patch.object(wp, "personal_chrome_identity") as native:
                with self.assertRaisesRegex(RuntimeError, "verifier binding is stale"):
                    wp.read_personal_attachment_binding(binding_path, self.root)
                native.assert_not_called()

    def test_personal_attachment_pending_reuse_and_terminal_reconciliation(self) -> None:
        origin = "https://example.test"
        record = {"kind": "browser", "worker_id": "a" * 20, "port": 9239,
                  "profile_path": str(workers.worker_process.personal_chrome_profile(workers.operator.HOME)),
                  "created_at_unix": 50, "runtime_seconds": 200}
        pending = {"state": "running", "launcher": {},
                   "control_plane": {"outcome": {"control_state": "pending-handshake"}}}
        with patch.object(workers.resources, "inspect_resource", return_value={"owner_id": "worker:" + "a" * 20}), \
                patch.object(workers, "_row", return_value=record), \
                patch.object(workers, "worker_status", return_value=pending) as status, \
                patch.object(workers, "_personal_attachment_binding", return_value={"origin": origin}) as binding, \
                patch.object(workers, "_now", return_value=120), patch.object(workers, "_start") as start:
            result = workers._start_personal_attachment(origin, 3600)
            self.assertTrue(result["reused"])
            self.assertEqual(result["remaining_seconds"], 130)
            self.assertEqual(result["worker"], pending)
            with self.assertRaisesRegex(ValueError, "different origin"):
                workers._start_personal_attachment("https://elsewhere.test", 3600)
            status.return_value = {"state": "failed"}
            binding.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "terminal status"):
                workers._start_personal_attachment(origin, 3600)
            binding.assert_not_called()
            start.assert_not_called()

    def test_personal_attachment_transport_consent_and_revocation_fixture(self) -> None:
        # Exercise the actual persistent Node transport with controlled CDP
        # messages. This is a protocol regression, not live Chrome consent.
        import hmac
        import threading
        import time

        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required for attachment transport regression")
        terminal_reasons = {
            "origin-drift": "target-identity",
            "interrupted-client": "client-transport",
            "command-timeout": "cdp-timeout",
            "websocket-close": "browser-transport",
        }
        for scenario in ("denied", "http403", "timeout", "pending", "pending-revoke", "origin-drift", "interrupted-client", "command-timeout",
                         "response-limit", "websocket-close", "verifier-loss", "verifier-client-abort"):
            denied = scenario in {"denied", "http403", "timeout"}
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(prefix="pa-", dir="/tmp") as raw_dir:
                root = Path(raw_dir)
                profile = root / "profile"
                profile.mkdir(mode=0o700)
                locator = b"9239\n/devtools/browser/12345678-1234-1234-1234-123456789abc\n"
                (profile / "DevToolsActivePort").write_bytes(locator)
                (profile / "DevToolsActivePort").chmod(0o600)
                metadata = profile.stat()
                key = bytes.fromhex("ab" * 32)
                (root / ".semantic-handle-key").write_text(key.hex())
                (root / ".semantic-handle-key").chmod(0o600)
                # The protocol fixture does not own a real Chrome process.
                # Bind to the actual connector child instead of inspecting
                # its parent from Node (which depends on host proc policy).
                # The production cross-process identity checks are unchanged.
                identity = {"profile": str(profile), "profile_dev": str(metadata.st_dev),
                            "profile_ino": str(metadata.st_ino),
                            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                            "locator_sha256": hashlib.sha256(locator).hexdigest(),
                            "port": 9239, "launcher": "/nix/store/fake-google-chrome-159.0.8154.58/bin/google-chrome-stable"}
                binding = root / ".personal-attach.json"
                script = root / "helper.mjs"
                script.write_text(workers.BROWSER_SEMANTIC_NODE_SOURCE)
                preload = root / "fixture.mjs"
                preload.write_text("""
import fs from 'node:fs';
import * as dc from 'node:diagnostics_channel';
const root = process.env.PA_FIXTURE_ROOT;
// Observe the former parent-proc assumption without making it an admission
// prerequisite. A restricted CI host can still exercise the real protocol.
try {
  fs.readlinkSync('/proc/' + process.ppid + '/exe');
  fs.writeFileSync(root+'/parent-exe-probe','readable');
} catch (error) {
  fs.writeFileSync(root+'/parent-exe-probe',['EACCES','EPERM','ENOENT'].includes(error?.code)?error.code:'other');
}
const bindingDeadline = Date.now() + 10000;
while (!fs.existsSync(root+'/.personal-attach.json')) {
  if (Date.now() >= bindingDeadline) throw Error('fixture binding unavailable');
  await new Promise(resolve => setTimeout(resolve,10));
}
// Delay the first CDP response past the former 10-second deadline.
const info = () => ({targetId:'tab-1',type:'page',url: fs.existsSync(root+'/revoke')?'https://elsewhere.test/':'https://example.test/'});
class FixtureWebSocket {
  static OPEN = 1;
  constructor(url) {
    if (url !== 'ws://127.0.0.1:9239/devtools/browser/12345678-1234-1234-1234-123456789abc') throw Error('endpoint');
    fs.writeFileSync(root+'/consent-requested','1',{flag:'wx'});
    this.listeners = new Map(); this.readyState=0;
    const replyToUpgrade = () => {
      if(process.env.PA_SCENARIO.startsWith('pending') && !fs.existsSync(root+'/approve'))
        return setTimeout(replyToUpgrade, 10);
      if(process.env.PA_DENIED==='1') {
        const request={origin:'http://127.0.0.1:9239',path:new URL(url).pathname,upgrade:'websocket'};
        const error={code:'UND_ERR_HEADERS_TIMEOUT'};
        dc.channel('undici:request:error').publish({request:{...request,path:'/other'},error});
        if(process.env.PA_SCENARIO==='timeout')
          dc.channel('undici:request:error').publish({request,error});
        if(process.env.PA_SCENARIO==='http403')
          dc.channel('undici:request:headers').publish({request,response:{statusCode:403}});
        fs.writeFileSync(root+'/consent-denied','1');
        this.readyState=3;this.emit('close',{});
      }
      else {this.readyState=1;this.emit('open',{});}
    };
    setTimeout(replyToUpgrade, 30);
  }
  addEventListener(name, fn) {let list=this.listeners.get(name)||[];list.push(fn);this.listeners.set(name,list);}
  emit(name,event){for(const fn of this.listeners.get(name)||[])fn(event);}
  close(){this.readyState=3;this.emit('close',{});}
  send(raw){
    const c=JSON.parse(raw);
    fs.appendFileSync(root+'/commands', c.method+'\\n');
    let r={};
    if(c.method==='Browser.getVersion') r={product:'Chrome/159.0.8154.58'};
    else if(c.method==='Target.getTargets') r={targetInfos:[info(),{targetId:'other',type:'page',url:'https://other.test/'}]};
    else if(c.method==='Target.attachToTarget') {
      if(c.params.targetId!=='tab-1'||c.params.flatten!==true)throw Error('wrong target');
      r={sessionId:'selected'};
    }
    else if(c.method==='Target.getTargetInfo') {
      r={targetInfo:info()};
      if (fs.existsSync(root+'/transition')) {
        fs.unlinkSync(root+'/transition');
        r.targetInfo.url='about:blank';
      }
    }
    else {
      if(c.sessionId!=='selected') throw Error('page session not pinned');
      if(c.method==='Page.getFrameTree')r={frameTree:{frame:{id:'main',loaderId:'loader'}}};
      else if(c.method==='Page.getNavigationHistory')r={currentIndex:0,entries:[{id:1}]};
      else if(c.method==='Runtime.evaluate')r={result:{value:{origin:'https://example.test',ready_state:'complete',title:fs.existsSync(root+'/large-response')?'x'.repeat(65536):'Fixture'}}};
      else if(c.method==='Accessibility.getFullAXTree')r={nodes:[]};
      else if(c.method==='Page.navigate') {
        if(c.params.url!=='https://example.test/next')throw Error('wrong navigation');
        if (['interrupted-client','command-timeout'].includes(process.env.PA_SCENARIO)) return;
        if(process.env.PA_SCENARIO==='websocket-close'){queueMicrotask(()=>this.close());return;}
        fs.writeFileSync(root+'/revoke','1');
        r={frameId:'main',loaderId:'next-loader'};
      }
      else if(!['Runtime.enable','Page.enable','DOM.enable','Accessibility.enable'].includes(c.method))throw Error('unexpected command');
    }
    const reply=()=>this.emit('message',{data:JSON.stringify({id:c.id,result:r,...(c.sessionId?{sessionId:c.sessionId}:{})})});
    if (c.method==='Browser.getVersion' && process.env.PA_SCENARIO==='origin-drift') setTimeout(reply, 11000);
    else queueMicrotask(reply);
  }
}
globalThis.WebSocket=FixtureWebSocket;
""")
                # The actual Node connector requires a previously authenticated
                # connected descriptor. This fixture supplies only the proof
                # protocol peer, never a production verifier or browser.
                verifier_host, verifier_child = socket.socketpair()
                proof_count = []
                delay_next_proof = threading.Event()
                proof_pending = threading.Event()
                release_proof = threading.Event()
                process = subprocess.Popen(
                    [node, "--import", str(preload), str(script), "--personal-attach", str(binding)],
                    env={**os.environ, "PA_FIXTURE_ROOT": str(root), "PA_DENIED": "1" if denied else "0",
                         "PA_SCENARIO": scenario,
                         workers.worker_process.PERSONAL_VERIFIER_FD_ENV: str(verifier_child.fileno())},
                    pass_fds=(verifier_child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                verifier_child.close()

                def proof_peer():
                    try:
                        with verifier_host.makefile("rb") as stream:
                            while True:
                                request = stream.readline(129)
                                match = workers.worker_process._PERSONAL_VERIFIER_REQUEST.fullmatch(request)
                                if not match or match[1] != hashlib.sha256(binding.read_bytes()).hexdigest().encode():
                                    return
                                proof_count.append(match[2])
                                if delay_next_proof.is_set():
                                    delay_next_proof.clear()
                                    proof_pending.set()
                                    if not release_proof.wait(5):
                                        return
                                verifier_host.sendall(b"verified " + match[2] + b"\n")
                    except OSError:
                        pass

                proof_thread = threading.Thread(target=proof_peer, daemon=True)
                proof_thread.start()
                endpoint = root / ".personal-attach.sock"

                def exchange(request, timeout=4):
                    data = json.dumps(request, separators=(",", ":"), sort_keys=True)
                    mac = hmac.new(key, b"personal-attachment-v1:" + data.encode(), hashlib.sha256).hexdigest()
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                        conn.settimeout(timeout)
                        conn.connect(str(endpoint))
                        conn.sendall((json.dumps({"request": data, "mac": mac}) + "\n").encode())
                        with conn.makefile("rb") as stream:
                            line = stream.readline(65537)
                    return json.loads(line) if line else None

                try:
                    # Popen has completed exec; the child waits for the
                    # atomically published binding before loading the helper.
                    proc = Path("/proc") / str(process.pid)
                    identity.update(pid=process.pid, executable=os.readlink(proc / "exe"),
                                    start_time=(proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
                    pending_binding = root / ".personal-attach.pending"
                    pending_binding.write_text(json.dumps({"schema_version": 2, "identity": identity,
                        "origin": "https://example.test", "verifier": {"fixture": True}}))
                    pending_binding.chmod(0o600)
                    os.replace(pending_binding, binding)
                    deadline = time.monotonic() + 25
                    # The socket is available for authenticated progress before
                    # any page action. Only a verified target is ready.
                    phases = set()
                    progress = None
                    while not denied and process.poll() is None and time.monotonic() < deadline:
                        if endpoint.exists() and stat.S_IMODE(endpoint.stat().st_mode) == 0o600:
                            progress = exchange({"op": "attachment_status"})
                            if progress == {"ready": True}:
                                break
                            self.assertIs(progress["ready"], False)
                            phases.add(progress["phase"])
                            if scenario.startswith("pending") and progress["phase"] == "handshake":
                                if not (root / "consent-requested").exists():
                                    time.sleep(0.01)
                                    continue
                                blocked = exchange({"schema_version": 1, "port": 9239, "timeout_ms": 5000,
                                                    "op": "navigate", "navigation_target": "https://example.test/next"})
                                self.assertFalse(blocked["ok"])
                                self.assertFalse((root / "commands").exists())
                                if scenario == "pending-revoke":
                                    verifier_host.shutdown(socket.SHUT_RDWR)
                                    self.assertEqual(process.wait(timeout=5), 1)
                                    self.assertFalse((root / "commands").exists())
                                    break
                                (root / "approve").touch()
                        time.sleep(0.1)
                    if scenario.startswith("pending"):
                        self.assertIn("handshake", phases)
                    if scenario == "pending-revoke":
                        continue
                    if not denied and process.poll() is None:
                        self.assertEqual(progress, {"ready": True})
                    if scenario == "origin-drift":
                        self.assertIn("version", phases)
                    if denied:
                        self.assertEqual(process.wait(timeout=5), 1)
                        self.assertTrue((root / "consent-requested").is_file(), "fixture did not reach consent")
                        self.assertTrue((root / "consent-denied").is_file(), "fixture did not exercise denial")
                        self.assertFalse((root / "commands").exists())
                    else:
                        if not endpoint.exists() or process.poll() is not None:
                            if process.poll() is None:
                                process.terminate()
                            _, diagnostic = process.communicate(timeout=5)
                            probe = root / "parent-exe-probe"
                            self.fail(f"connector socket unavailable (exit {process.returncode}, "
                                      f"parent-exe={probe.read_text() if probe.is_file() else 'unobserved'}, "
                                      f"consent-requested={(root / 'consent-requested').is_file()}): "
                                      f"{diagnostic.decode(errors='replace')[-1000:]}")
                        probe = (root / "parent-exe-probe").read_text()
                        if probe != "readable":
                            print(f"Personal attachment fixture parent proc observation: {probe}")
                        self.assertEqual(stat.S_IMODE(endpoint.stat().st_mode), 0o600)
                        # Real Python-to-Node transport, including kernel peer
                        # credentials and HMAC. The fixture supplies the role
                        # binding and cgroup text; it is not Chrome approval.
                        record = {"worker_id": "a" * 20, "config_path": str(root / "config.json"),
                                  "unit": "fixture.service", "port": 9239, "profile_path": str(profile)}
                        cgroup = root / "cgroup-fixture"
                        cgroup.write_text("0::/fixture.slice/fixture.service\n")
                        real_path = Path

                        def peer_path(value):
                            return cgroup if str(value) == f"/proc/{process.pid}/cgroup" else real_path(value)

                        with patch.object(workers, "_personal_attachment_binding", return_value={"identity": identity}), patch.object(
                            workers, "_browser_semantic_handle_key", return_value=key
                        ), patch.object(workers, "Path", side_effect=peer_path), patch.object(
                            workers.resources, "inspect_resource", return_value={"owner_id": "worker:" + "a" * 20}
                        ) as lease:
                            self.assertEqual(workers._personal_attachment_request(
                                record, {"op": "attachment_status"}, timeout_seconds=4), {"ready": True})
                            cgroup.write_text("0::/fixture.slice/unrelated.service\n")
                            with self.assertRaisesRegex(PermissionError, "native worker unit"):
                                workers._personal_attachment_request(record, {"op": "attachment_status"}, timeout_seconds=4)
                            cgroup.write_text("0::/fixture.slice/fixture.service\n")
                            lease.return_value = {"owner_id": "another-owner"}
                            with self.assertRaisesRegex(PermissionError, "lease"):
                                workers._personal_attachment_request(record, {"op": "attachment_status"}, timeout_seconds=4)
                        common = {"schema_version": 1, "port": 9239, "timeout_ms": 5000}
                        answer = exchange({**common, "op": "read_state"})
                        self.assertTrue(answer["ok"], answer)
                        self.assertEqual(answer["state"]["origin"], "https://example.test")
                        observed_state = answer["state"]
                        (root / "transition").touch()
                        self.assertEqual(exchange({"op": "attachment_status"}), {"ready": True})
                        self.assertFalse((root / "transition").exists())
                        blocked_navigation = exchange({**common, "op": "navigate", "expected_state": answer["state"],
                                                       "navigation_target": "https://elsewhere.test/"})
                        self.assertFalse(blocked_navigation["ok"], blocked_navigation)
                        self.assertEqual(blocked_navigation["result_code"], "element-contract")
                        answer = exchange({**common, "op": "download_audio"})
                        self.assertFalse(answer["ok"], answer)
                        if scenario == "response-limit":
                            # Inject an oversized provider response into the actual
                            # semantic/framing path; not a claim about live page size.
                            (root / "large-response").write_text("1")
                            self.assertEqual(exchange({**common, "op": "read_state"}), {
                                "schema_version": 1, "ok": False, "result_code": "protocol", "state": None})
                            (root / "large-response").unlink()
                            self.assertEqual(exchange({"op": "attachment_status"}), {"ready": True})
                            self.assertEqual(exchange({**common, "op": "read_state"})["state"], observed_state)
                            self.assertIsNone(process.poll())
                            commands = (root / "commands").read_text().splitlines()
                            self.assertNotIn("Page.navigate", commands)
                            self.assertNotIn("Browser.close", commands)
                            self.assertEqual((profile / "DevToolsActivePort").read_bytes(), locator)
                            continue
                        if scenario == "pending":
                            commands = (root / "commands").read_text().splitlines()
                            self.assertEqual(commands.count("Browser.getVersion"), 1)
                            self.assertEqual(commands.count("Target.attachToTarget"), 1)
                            self.assertNotIn("Page.navigate", commands)
                            continue
                        if scenario == "verifier-loss":
                            # EOF fences even an otherwise idle connected
                            # connector without dispatching a browser effect.
                            verifier_host.shutdown(socket.SHUT_RDWR)
                            self.assertEqual(process.wait(timeout=5), 1)
                            self.assertGreater(len(proof_count), 3)
                            commands = (root / "commands").read_text().splitlines()
                            self.assertNotIn("Page.navigate", commands)
                            self.assertNotIn("Browser.close", commands)
                            self.assertEqual((profile / "DevToolsActivePort").read_bytes(), locator)
                            continue
                        # An origin drift during a dispatched same-origin
                        # navigation must terminate the connector without
                        # claiming success or retrying the command.
                        navigation = {**common, "op": "navigate", "expected_state": observed_state,
                                      "navigation_target": "https://example.test/next"}
                        if scenario == "verifier-client-abort":
                            data = json.dumps(navigation, separators=(",", ":"), sort_keys=True)
                            mac = hmac.new(key, b"personal-attachment-v1:" + data.encode(), hashlib.sha256).hexdigest()
                            delay_next_proof.set()
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                                conn.settimeout(4)
                                conn.connect(str(endpoint))
                                conn.sendall((json.dumps({"request": data, "mac": mac}) + "\n").encode())
                                self.assertTrue(proof_pending.wait(4), "request did not await native verification")
                                # Wait for the server to observe EOF before
                                # supplying the postponed verification.
                                conn.shutdown(socket.SHUT_WR)
                                self.assertEqual(conn.recv(1), b"")
                            release_proof.set()
                            self.assertEqual(exchange({"op": "attachment_status"}), {"ready": True})
                            commands = (root / "commands").read_text().splitlines()
                            self.assertNotIn("Page.navigate", commands)
                            self.assertNotIn("Browser.close", commands)
                            self.assertEqual((profile / "DevToolsActivePort").read_bytes(), locator)
                            continue
                        if scenario == "interrupted-client":
                            data = json.dumps(navigation, separators=(",", ":"), sort_keys=True)
                            mac = hmac.new(key, b"personal-attachment-v1:" + data.encode(), hashlib.sha256).hexdigest()
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                                conn.settimeout(4)
                                conn.connect(str(endpoint))
                                conn.sendall((json.dumps({"request": data, "mac": mac}) + "\n").encode())
                                deadline = time.monotonic() + 4
                                while time.monotonic() < deadline and process.poll() is None:
                                    if "Page.navigate" in (root / "commands").read_text().splitlines():
                                        break
                                    time.sleep(0.01)
                                self.assertIn("Page.navigate", (root / "commands").read_text().splitlines())
                            # The client disappeared with an effect in flight.
                            # No response and no second dispatch are permitted.
                        elif scenario == "command-timeout":
                            # Keep the caller connected beyond the 5s CDP
                            # deadline, but not the outer 8s request watchdog.
                            # The unanswered command must fence the connector,
                            # not return a recoverable protocol failure.
                            self.assertIsNone(exchange(navigation, timeout=7))
                        else:
                            self.assertIsNone(exchange(navigation))
                        self.assertEqual(process.wait(timeout=5), 1)
                        if scenario == "command-timeout":
                            with self.assertRaises(OSError):
                                exchange({"op": "attachment_status"})
                        commands = (root / "commands").read_text().splitlines()
                        self.assertEqual(commands.count("Target.attachToTarget"), 1)
                        self.assertNotIn("Browser.close", commands)
                        self.assertEqual(commands.count("Page.navigate"), 1)
                    self.assertTrue(profile.is_dir())
                    self.assertEqual((profile / "DevToolsActivePort").read_bytes(), locator)
                finally:
                    if process.poll() is None:
                        process.terminate()
                    _, diagnostic = process.communicate(timeout=5)
                    release_proof.set()
                    verifier_host.close()
                    proof_thread.join(timeout=5)
                    if denied:
                        reason = {"http403": "upgrade-forbidden", "timeout": "upgrade-timeout"}.get(
                            scenario, "browser-transport")
                        self.assertEqual(diagnostic.decode().strip(),
                                         f"Personal Chrome connector failed: handshake/{reason}")
                    if scenario in terminal_reasons and process.returncode == 1:
                        self.assertEqual(diagnostic.decode().strip(),
                            "Personal Chrome connector failed: connected/" + terminal_reasons[scenario])





class NativeFormChromiumTests(unittest.TestCase):
    """Exercise the actual semantic CDP program, not a mocked browser."""
    @unittest.skipUnless(os.environ.get("GRABOWSKI_REAL_BROWSER_TEST") == "1",
                         "explicit real Chromium test opt-in")
    def test_native_form_states(self):
        self._native_form_states(typed=False)

    @unittest.skipUnless(os.environ.get("GRABOWSKI_REAL_BROWSER_TEST") == "1",
                         "explicit real Chromium test opt-in")
    def test_typed_fill_states(self):
        self._native_form_states(typed=True)

    def _native_form_states(self, *, typed):
        import functools
        import http.server
        import threading
        import time

        chrome = shutil.which("google-chrome-stable") or shutil.which("chromium")
        node = shutil.which("node")
        self.assertTrue(chrome and node, "real Chrome and Node are required")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fields = """<table><tr><td><input aria-label="Masked cost" type="currency" inputmode="decimal" value="0,00 €"
 onbeforeinput="if(event.data?.length>1)event.preventDefault()"
 onblur="count('Commit');setTimeout(()=>{this.value=this.value+' €'},80)"></td></tr></table>
<input aria-label="Scale trap" inputmode="decimal" value="0,00" onblur="this.value=this.value.replace(',','')">
<input aria-label="Late refusal" inputmode="decimal" value="0,00" onblur="setTimeout(()=>this.setCustomValidity('invalid'),100)">
<input aria-label="Intercept" inputmode="decimal" value="0,00" onbeforeinput="event.preventDefault()">
<input aria-label="Lost field" inputmode="decimal" value="0,00" oninput="this.replaceWith(this.cloneNode())">
<input aria-label="Native quantity" type=number step=0.01 value="0">
<input aria-label="Focus thief" inputmode=decimal oninput="this.nextElementSibling.focus()"><input aria-label="Untouched" value="safe">
<input aria-label="Rate field" inputmode=decimal value="0.00 %" onblur="this.value+=' %'">
<input aria-label="Plain note" value="Keep" oninput="count('Plain')">
<input aria-label="Locked field" readonly value="Keep">
<input aria-label="Label drift" inputmode=decimal oninput="this.setAttribute('aria-label','Reassigned')">
<input aria-label="Item code" pattern="[0-9]+" inputmode=numeric value="00123"
 oninput="this.insertAdjacentHTML('afterend','<input aria-label=&quot;Item code extra&quot;>')">
<div role=textbox aria-label="Shell"><input aria-label="Inner"></div>
<input aria-label="Broken reference" aria-labelledby="absent-id" value="sensitive-marker">
<input aria-label="Short entry" maxlength=3 value="abc">
<input aria-label="Probe count" value="0" readonly id="counter">
<script>
for (const name of ['focus','blur','input','change','select','keydown','keyup','beforeinput'])
  document.addEventListener(name,e=>{
    if(e.target.getAttribute('aria-label')==='Masked cost') document.getElementById('counter').value++;
  },true);
</script>
<input aria-label="Large exact" inputmode=decimal value="9007199254740992.01">
""" if typed else ""
            (root / "index.html").write_text("""<!doctype html><meta charset=utf-8>
<title>Native form fixture</title>""" + fields + """
<div style="position:fixed;right:0;bottom:0" role="status">Existing feedback</div>
<button style="position:fixed;right:0;bottom:24px" type=button onclick="this.dataset.hits=String(1+Number(this.dataset.hits||0));
  const box=document.createElement('div');box.role=this.dataset.hits==='1'?'dialog':'alert';
  box.style.position='fixed';box.textContent='private-feedback';document.body.append(box)">Feedback fixture</button>
<button type=button style="position:fixed;left:120px;top:170px;z-index:30"
 onclick="document.getElementById('gesture-zone').hidden=false;document.getElementById('pad').hidden=false;this.remove()">Show gestures</button>
<form id=gesture-zone hidden style="position:fixed;left:0;top:0;z-index:20">
 <div role=button tabindex=0 aria-label="Detail control" onclick="count('Detail')"
  style="position:fixed;left:0;top:0;width:40px;height:40px"><svg aria-hidden=true width=40 height=40>
  <path d="M0 0H40V40H0Z"></path></svg></div>
 <button type=submit aria-label="Unsafe action" style="position:fixed;left:45px;top:0;width:45px;height:40px">
  <svg width=30 height=30><rect width=30 height=30 /></svg></button>
 <button type=button aria-label="Local key" onclick="count('Key')"
  style="position:fixed;left:100px;top:0;width:45px;height:40px">Key</button>
 <a href="https://elsewhere.test/" style="position:fixed;left:150px;top:0;width:45px;height:40px">Other</a>
 <button type=button onclick="document.getElementById('pad').remove();this.form.remove()" style="position:fixed;left:210px;top:0">Hide gestures</button>
</form>
<canvas id=pad hidden width=120 height=50 style="position:fixed;left:0;top:50px;z-index:19;cursor:pointer"
 ondblclick="count('Double')" onwheel="event.preventDefault();count('Wheel')"
 onmousemove="if(event.buttons===1&&event.offsetX>=65)count('Drag')"></canvas>
<button type=button style="position:fixed;left:0;top:0;width:95px;z-index:2"
 onclick="count('Point');this.remove()">Point test</button>
<label><textarea aria-label="Extended memo" style="position:fixed;right:5px;top:5px;z-index:2"></textarea></label>
<button type=button onclick="for(const el of document.querySelectorAll('.privacy-example'))el.remove();this.remove()">Clear examples</button>
<span class=privacy-example id=indirect style="position:absolute;top:2110px">API token</span>
<input class=privacy-example aria-labelledby=indirect value=fixture-only style="position:absolute;top:2100px">
<button type=button aria-label="Seal widget" onclick="document.getElementById('host').attachShadow({mode:'closed'}).innerHTML='<input autocomplete=one-time-code>';this.remove()">Seal widget</button>
<div id=host></div>
<button type=button onclick="const field=document.getElementById('custom-field');field.hidden=!field.hidden;
 this.textContent=field.hidden?'Show sample':'Hide sample'">Show sample</button>
<div id=custom-field role=textbox aria-label="Secret token display" hidden
 style="position:fixed;left:120px;top:80px">fixture-only</div>
<button type=button onclick="const field=document.getElementById('sample-display');field.hidden=!field.hidden;
 this.textContent=field.hidden?'Show internals':'Hide internals'">Show internals</button>
<button type=button onclick="const field=document.getElementById('outside');field.hidden=!field.hidden;
 this.textContent=field.hidden?'Show overflow':'Hide overflow'">Show overflow</button>
<div id=outside role=textbox aria-label="API token" hidden
 style="position:absolute;left:680px;top:100px;width:10px;text-indent:-200px">fixture-only</div>
<sample-display id=sample-display hidden style="position:fixed;left:120px;top:80px">fixture-only</sample-display>
<script>
customElements.define('sample-display',class extends HTMLElement {
  constructor(){super(); const ax=this.attachInternals();ax.role='textbox';ax.ariaLabel='API key'}
});
</script>
<script>document.querySelector('textarea').value='a  b'.repeat(100)</script>
<style>demo-button,demo-radio{display:block;width:130px;height:25px}</style>
<div role=tree><div role=treeitem tabindex=0 aria-selected=false onclick="count('Tree');this.setAttribute('aria-selected','true')">Tree</div>
<div role=treeitem tabindex=0 aria-expanded=false onclick="count('Branch');this.setAttribute('aria-expanded','true')">Branch</div>
<div role=treeitem aria-expanded=false onclick="count('Closed');this.setAttribute('aria-expanded','true');this.textContent='Opened'">Closed</div>
<div role=treeitem aria-expanded=false onclick="count('Replace');this.textContent='Other';this.setAttribute('aria-expanded','true');this.replaceWith(this.cloneNode(true))">Replace</div>
<a role=treeitem href="#local" onclick="event.preventDefault();count('Section')">Section</a>
<a role=treeitem href="https://elsewhere.invalid/" onclick="event.preventDefault();count('Foreign')">Foreign</a>
<a role=treeitem href="#one" onmouseenter="this.href='#two'" onclick="event.preventDefault();count('Drift')">Drift</a>
<div role=treeitem aria-selected=true aria-expanded=false onclick="count('Current')">Current</div>
<div role=treeitem aria-selected=false aria-disabled=true onclick="count('Blocked')">Blocked</div></div>
<a role=link tabindex=0 onclick="count('Crumb')">Crumb</a>
<a role=link href="javascript:void(0)" onclick="count('Scripted')">Scripted</a>
<demo-button aria-pressed=false aria-label="Implicit" onclick="count('Implicit');this.setAttribute('aria-pressed','true')">Implicit</demo-button>
<demo-button aria-disabled=true aria-label="Forbidden" onclick="count('Forbidden')">Forbidden</demo-button>
<form><demo-button aria-label="FormOnly" onclick="count('FormOnly')">FormOnly</demo-button></form>
<div role=radiogroup><demo-radio role=radio aria-checked=false onclick="count('Delayed');setTimeout(()=>this.setAttribute('aria-checked','true'),160)">Delayed</demo-radio></div>
<div role=radiogroup><demo-radio role=radio aria-checked=false onclick="count('Gone');this.replaceWith(this.cloneNode(true))">Gone</demo-radio></div>
<script>
customElements.define('demo-button',class extends HTMLElement{constructor(){super();this.attachInternals().role='button'}});
function count(id){let p=document.createElement('p');p.role='heading';p.innerText='Effect '+id;document.body.appendChild(p)}
</script>
<form>
<label>Visibility <select required><option>Public</option><option>Private</option>
<option disabled>Restricted</option><optgroup disabled><option>Group restricted</option></optgroup>
<option value="a">Shared</option><option value="b">Shared</option></select></label>
<label>Title <input required></label>
<label>Notes <textarea></textarea></label>
<label>Day <input type=date required></label>
<label>Hour <input type=time required></label>
<label>Count <input type=number min=1 max=10 step=1 required></label>
<label>Confirmed <input type=checkbox></label>
<label>First <input type=radio name=choice checked></label>
<label>Second <input type=radio name=choice></label>
<label>Locked <input disabled></label>
<label>Readonly <input readonly></label>
<label class=privacy-example style="position:absolute;top:2000px">Password <input type=password></label>
<label>Duplicate <input></label><label>Duplicate <input></label>
<label>Changing <input onchange="this.replaceWith(this.cloneNode())"></label>
<label>Moved field <input oninput="this.setAttribute('form','alternate')" onchange="document.getElementById('drift-events').value++"></label>
<label>Changed type <input oninput="this.type='search'" onchange="document.getElementById('drift-events').value++"></label>
<label>Changed label <input oninput="this.setAttribute('aria-label','Different label')" onchange="document.getElementById('drift-events').value++"></label>
<label>Changed option <select oninput="this.selectedOptions[0].value='changed'" onchange="document.getElementById('drift-events').value++"><option>Initial</option><option>Target</option></select></label>
<label>Drift count <input id=drift-events value=0></label>
<label>Mandatory check <input type=checkbox required checked onchange="document.getElementById(\'invalid-events\').value++"></label>
<label>Mandatory choice <select required onchange="document.getElementById(\'invalid-events\').value++"><option value="">Choose</option><option selected>Ready</option></select></label>
<label>Protected <input aria-readonly=true></label>
<label>Invisible <input style="opacity:0"></label>
<label>Invalid events <input id=invalid-events value=0></label>
<label>Select changes <input type=text value=0></label>
<script>
document.querySelector('select').addEventListener('change',()=>{
 document.querySelectorAll('input')[document.querySelectorAll('input').length-1].value++;
});
</script></form><form id=alternate></form>
<div role=radiogroup>
<x-choice role=radio tabindex=0 aria-checked=true>Earlier</x-choice>
<x-choice role=radio tabindex=0 aria-checked=false onclick="this.previousElementSibling.setAttribute('aria-checked','false');this.setAttribute('aria-checked','true');this.dataset.clicked=this.dataset.clicked?'twice':'once';if(this.dataset.clicked==='twice')this.remove()">Later</x-choice>
<x-choice role=radio tabindex=0 aria-checked=false disabled>Unavailable</x-choice>
<x-choice role=radio tabindex=0 aria-checked=false>Unresponsive</x-choice>
<x-choice role=radio tabindex=0 aria-checked=false onclick="this.replaceWith(this.cloneNode(true))">Replaced</x-choice>
<x-choice role=radio aria-checked=false>Duplicate</x-choice>
<x-choice role=radio aria-checked=false>Duplicate</x-choice>
</div>""", encoding="utf-8")
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            profile = root / "profile"
            script = root / "semantic.mjs"
            script.write_text(workers.BROWSER_SEMANTIC_NODE_SOURCE, encoding="utf-8")
            request = root / "request.json"
            browser = None
            try:
                browser = subprocess.Popen(
                    [chrome, "--headless", "--no-first-run", "--no-default-browser-check",
                     "--force-device-scale-factor=1.7", "--window-size=1600,1200",
                     "--disable-background-networking", "--remote-debugging-port=0",
                     "--remote-debugging-address=127.0.0.1", f"--user-data-dir={profile}",
                     origin + "/index.html"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                portfile = profile / "DevToolsActivePort"
                deadline = time.monotonic() + 20
                while not portfile.exists() and time.monotonic() < deadline:
                    self.assertIsNone(browser.poll(), "Chrome exited during startup")
                    time.sleep(.1)
                self.assertTrue(portfile.exists(), "Chrome did not expose CDP")
                port = int(portfile.read_text().splitlines()[0])

                def call(op, role, name, **extra):
                    payload = {"port":port, "timeout_ms":5000, "op":op,
                               "observation_filter":{"role":role, "name_contains":name,
                                                     "expected_origin":origin}, **extra}
                    request.write_text(json.dumps(payload), encoding="utf-8")
                    run = subprocess.run([node, str(script), str(request)],
                                         capture_output=True, text=True, timeout=20)
                    self.assertTrue(run.stdout, run.stderr[-1000:])
                    return json.loads(run.stdout)

                def operation(op, role, name, desired, expected=True):
                    observed = call("read_state", role, name)
                    self.assertTrue(observed["ok"], observed)
                    state = observed["state"]
                    self.assertEqual(len(state["elements"]), 1, (name, state["elements"]))
                    outcome = call(op, role, name, expected_state=state,
                                   expected_element=state["elements"][0], text_value=desired)
                    self.assertEqual(outcome["ok"], expected, (name, op, outcome))

                # A target URL may appear before the document and AX tree are ready.
                ready_deadline = time.monotonic() + 20
                while True:
                    ready = call("read_state", "combobox", "Visibility")
                    if (ready["ok"] and ready["state"]["ready_state"] == "complete"
                            and len(ready["state"]["elements"]) == 1
                            and ready["state"]["elements"][0]["name"] == "Visibility"):
                        break
                    self.assertLess(time.monotonic(), ready_deadline, ready)
                    time.sleep(.1)

                # Read full field contents without copying them to the snapshot.
                def target(op, role, name, **more):
                    observed = call("read_state", role, name)
                    self.assertTrue(observed["ok"], observed)
                    state = observed["state"]
                    self.assertEqual(len(state["elements"]), 1, state)
                    return call(op, role, name, expected_state=state,
                                expected_element=state["elements"][0], **more)

                if not typed:
                    feedback = target("click_button", "button", "Feedback fixture", timeout_ms=1000)
                    self.assertFalse(feedback["ok"], feedback)
                    self.assertEqual(feedback["result_code"], "navigation-uncorrelated")
                    self.assertEqual(feedback["new_ax_roles"], ["dialog"])
                    self.assertNotIn("private-feedback", json.dumps(feedback))

                if typed:
                    def fill(name, value, role="textbox"):
                        return target("fill_text", role, name, text_value=value)

                    def diagnose(name, value="46,25"):
                        result = target("diagnose_fill", "textbox", name, text_value=value)
                        self.assertTrue(result["ok"], result.get("result_code"))
                        self.assertTrue(workers._valid_fill_diagnostic(result["detail"]))
                        return result["detail"]

                    detail = diagnose("Masked cost")
                    self.assertEqual((detail["reason"], detail["mode"], detail["widget"], detail["focus"]),
                                     ("eligible", "masked", "row", "elsewhere"))
                    self.assertEqual(diagnose("Masked cost", "bad")["reason"], "invalid_decimal")
                    self.assertEqual(diagnose("Masked cost", "1.25 %")["reason"], "unit_mismatch")
                    self.assertEqual(diagnose("Short entry")["reason"], "maxlength")
                    self.assertEqual(diagnose("Locked field")["editability"], "readonly")
                    self.assertEqual(diagnose("Shell")["widget"], "nested")
                    broken = diagnose("Broken reference")
                    self.assertEqual(broken["binding"], "missing_label")
                    self.assertNotIn("sensitive-marker", repr(broken))
                    self.assertEqual(target("read_value", "textbox", "Probe count")["detail"], {"value": "0"})
                    self.assertEqual(target("read_value", "textbox", "Masked cost")["detail"], {"value": "0,00 €"})

                    cost = fill("Masked cost", "46,25")
                    self.assertTrue(cost["ok"], cost)
                    self.assertEqual(target("read_value", "textbox", "Masked cost")["detail"], {"value": "46,25 €"})
                    self.assertTrue(fill("Masked cost", "46,25")["already_equal"])
                    self.assertEqual(len(call("read_state", "heading", "Effect Commit")["state"]["elements"]), 1)
                    self.assertEqual(fill("Scale trap", "46,25")["result_code"], "navigation-uncorrelated")
                    self.assertEqual(fill("Late refusal", "46,25")["result_code"], "field-invalid")
                    self.assertEqual(fill("Intercept", "46,25")["result_code"], "field-unchanged")
                    self.assertFalse(fill("Lost field", "46,25")["ok"])
                    self.assertFalse(fill("Focus thief", "46,25")["ok"])
                    self.assertEqual(target("read_value", "textbox", "Untouched")["detail"], {"value": "safe"})
                    self.assertTrue(fill("Native quantity", "46,25", "spinbutton")["ok"])
                    self.assertEqual(target("read_value", "spinbutton", "Native quantity")["detail"], {"value": "46.25"})

                    self.assertFalse(fill("Item code", "123")["already_equal"])
                    self.assertEqual(len(call("read_state", "textbox", "Item code")["state"]["elements"]), 2)
                    self.assertTrue(fill("Rate field", "12.5")["ok"])
                    self.assertTrue(fill("Plain note", "any € text")["ok"])
                    self.assertTrue(fill("Plain note", "any € text")["already_equal"])
                    self.assertFalse(fill("Locked field", "new")["ok"])
                    self.assertFalse(fill("Label drift", "25.6")["ok"])
                    self.assertFalse(fill("Large exact", "1,234")["ok"])
                    self.assertFalse(fill("Large exact", "9007199254740993.01")["already_equal"])
                    self.assertEqual(target("read_value", "textbox", "Large exact")["detail"],
                                     {"value": "9007199254740993.01"})
                    return

                self.assertEqual(target("read_value", "textbox", "Extended memo")["detail"],
                                 {"value": "a  b" * 100})
                self.assertFalse(target("read_value", "textbox", "Password")["ok"])
                private = target("read_value", "textbox", "API token")
                self.assertFalse(private["ok"])
                self.assertNotIn("fixture-only", json.dumps(private))
                self.assertEqual(target("read_value", "combobox", "Visibility")["detail"],
                                 {"selected": [{"label": "Public", "value": "Public"}]})
                operation("set_native_value", "textbox", "Password", "dummy", False)
                self.assertTrue(target("click_button", "button", "Clear examples")["ok"])
                self.assertTrue(target("mouse_move", "button", "Point test")["ok"])
                visual = {"role": "visual", "expected_origin": origin, "x": "26", "y": "12"}
                point = call("read_state", "", "", observation_filter=visual)["state"]
                args = dict(observation_filter=visual, expected_state=point,
                            expected_element=point["elements"][0])
                view = call("inspect_view", "", "", **args)
                self.assertTrue(view["ok"], view)
                self.assertTrue(view["detail"]["jpeg"].startswith("/9j/"))
                import base64
                jpeg = base64.b64decode(view["detail"]["jpeg"], validate=True)
                frame = jpeg.index(b"\xff\xc0")
                self.assertEqual(int.from_bytes(jpeg[frame+5:frame+7], "big"), view["detail"]["height"])
                self.assertEqual(int.from_bytes(jpeg[frame+7:frame+9], "big"), view["detail"]["width"])
                self.assertTrue(call("mouse_click", "", "", **args)["ok"])
                self.assertEqual(len(call("read_state", "heading", "Effect Point")["state"]["elements"]), 1)
                self.assertFalse(call("mouse_click", "", "", **args)["ok"])
                self.assertTrue(target("mouse_click", "textbox", "Extended memo")["ok"])
                self.assertTrue(target("key_press", "textbox", "Extended memo", text_value="End")["ok"])
                self.assertFalse(target("key_press", "textbox", "Extended memo", text_value="Enter")["ok"])
                self.assertTrue(target("key_press", "textbox", "Extended memo", text_value="Control+a")["ok"])
                self.assertTrue(target("key_press", "textbox", "Extended memo", text_value="Delete")["ok"])
                self.assertEqual(target("read_value", "textbox", "Extended memo")["detail"], {"value": ""})
                shown = target("click_button", "button", "Show gestures")
                self.assertTrue(shown["ok"], shown)

                def point_action(op, x, y, **more):
                    sel = {**visual, "x": str(x), "y": str(y)}
                    live = call("read_state", "", "", observation_filter=sel)["state"]
                    return call(op, "", "", observation_filter=sel, expected_state=live,
                                expected_element=live["elements"][0], **more)

                def effects(name):
                    return len(call("read_state", "heading", "Effect " + name)["state"]["elements"])

                self.assertTrue(point_action("mouse_click", 20, 20)["ok"])
                self.assertEqual(effects("Detail"), 1)
                self.assertEqual(point_action("mouse_click", 65, 20)["result_code"], "unsafe-control")
                self.assertEqual(point_action("mouse_click", 167, 14)["result_code"], "unsafe-control")
                self.assertTrue(target("mouse_click", "button", "Local key")["ok"])
                self.assertEqual(effects("Key"), 1)
                self.assertTrue(target("key_press", "button", "Local key", text_value="Enter")["ok"])
                self.assertEqual(effects("Key"), 2)
                self.assertTrue(target("key_press", "button", "Local key", text_value="Space")["ok"])
                self.assertEqual(effects("Key"), 3)
                self.assertTrue(point_action("mouse_double_click", 15, 73)["ok"])
                self.assertEqual(effects("Double"), 1)
                self.assertTrue(point_action("mouse_wheel", 15, 73, text_value="100")["ok"])
                self.assertEqual(effects("Wheel"), 1)
                self.assertFalse(point_action("mouse_drag", 15, 73, text_value="135,0")["ok"])
                self.assertTrue(point_action("mouse_drag", 15, 73, text_value="50,0")["ok"])
                self.assertEqual(effects("Drag"), 1)
                self.assertTrue(target("click_button", "button", "Hide gestures")["ok"])
                self.assertTrue(target("click_button", "button", "Show sample")["ok"])
                nearby = call("read_state", "", "", observation_filter=visual)["state"]
                args = dict(observation_filter=visual, expected_state=nearby,
                            expected_element=nearby["elements"][0])
                blocked = call("inspect_view", "", "", **args)
                self.assertEqual(blocked["result_code"], "element-contract")
                self.assertNotIn("detail", blocked)
                self.assertTrue(target("click_button", "button", "Hide sample")["ok"])
                self.assertTrue(call("inspect_view", "", "", **args)["ok"])
                self.assertTrue(target("click_button", "button", "Show internals")["ok"])
                def nearby_crop():
                    current = call("read_state", "", "", observation_filter=visual)["state"]
                    return call("inspect_view", "", "", observation_filter=visual, expected_state=current,
                                expected_element=current["elements"][0])
                masked = nearby_crop()
                self.assertEqual(masked["result_code"], "element-contract")
                self.assertNotIn("detail", masked)
                self.assertTrue(target("click_button", "button", "Hide internals")["ok"])
                self.assertTrue(nearby_crop()["ok"])
                self.assertTrue(target("click_button", "button", "Show overflow")["ok"])
                overflow = nearby_crop()
                self.assertEqual(overflow["result_code"], "element-contract")
                self.assertNotIn("detail", overflow)
                self.assertTrue(target("click_button", "button", "Hide overflow")["ok"])
                self.assertTrue(nearby_crop()["ok"])
                self.assertTrue(target("click_button", "button", "Seal widget")["ok"])
                protected = target("inspect_view", "textbox", "Extended memo")
                self.assertFalse(protected["ok"])
                self.assertEqual(protected["result_code"], "element-contract")
                self.assertNotIn("detail", protected)

                for role, name, op, expected, clicks in (
                    ("treeitem", "Tree", "click_treeitem", True, 1),
                    ("treeitem", "Blocked", "click_treeitem", False, 0),
                    ("treeitem", "Branch", "click_treeitem", True, 1),
                    ("treeitem", "Closed", "click_treeitem", True, 1),
                    ("treeitem", "Replace", "click_treeitem", False, 1),
                    ("treeitem", "Section", "mouse_click", True, 1),
                    ("treeitem", "Foreign", "mouse_click", False, 0),
                    ("treeitem", "Drift", "mouse_click", False, 0),
                    ("treeitem", "Current", "click_treeitem", False, 0),
                    ("link", "Crumb", "mouse_click", True, 1),
                    ("link", "Scripted", "mouse_click", False, 0),
                    ("button", "Implicit", "click_button", True, 1),
                    ("button", "Forbidden", "click_button", False, 0),
                    ("button", "FormOnly", "click_button", False, 0),
                    ("radio", "Delayed", "set_native_value", True, 1),
                    ("radio", "Gone", "set_native_value", False, 1),
                ):
                    with self.subTest(widget=name):
                        state = call("read_state", role, name)["state"]
                        self.assertEqual(len(state["elements"]), 1)
                        extra = {"text_value": "true"} if role == "radio" else {}
                        result = call(op, role, name, expected_state=state,
                                      expected_element=state["elements"][0], **extra)
                        self.assertEqual(result["ok"], expected, result)
                        effects = call("read_state", "heading", "Effect " + name)
                        self.assertEqual(len(effects["state"]["elements"]), clicks)
                operation("verify_native_value", "radio", "Delayed", "true")
                operation("verify_native_value", "radio", "Later", "false")
                operation("set_native_value", "radio", "Later", "true")
                operation("set_native_value", "radio", "Later", "true")
                operation("verify_native_value", "radio", "Later", "true")
                operation("verify_native_value", "radio", "Earlier", "false")
                for name in ("Unavailable", "Unresponsive", "Replaced"):
                    operation("set_native_value", "radio", name, "true", False)
                duplicate = call("read_state", "radio", "Duplicate")["state"]
                self.assertEqual(len(duplicate["elements"]), 2)
                self.assertFalse(call("set_native_value", "radio", "Duplicate",
                                      expected_state=duplicate, expected_element=duplicate["elements"][0],
                                      text_value="true")["ok"])
                # Reject disabled, ambiguous and missing choices before any event.
                for unavailable in ("Restricted", "Group restricted", "Shared", "Removed"):
                    with self.subTest(unavailable=unavailable):
                        operation("set_native_value", "combobox", "Visibility", unavailable, False)
                        operation("verify_native_value", "combobox", "Visibility", "Public")
                operation("verify_native_value", "textbox", "Select changes", "0")
                fields = [
                    ("combobox", "Visibility", "Private"),
                    ("textbox", "Title", "Example"),
                    ("textbox", "Notes", "Line one\nLine two"),
                    ("date", "Day", "2026-12-07"),
                    ("time", "Hour", "09:15"),
                    ("spinbutton", "Count", "3"),
                    ("checkbox", "Confirmed", "true"),
                    ("radio", "Second", "true"),
                ]
                for role, name, value in fields:
                    with self.subTest(field=name):
                        operation("set_native_value", role, name, value)
                        operation("verify_native_value", role, name, value)
                operation("set_native_value", "combobox", "Visibility", "Private")
                operation("verify_native_value", "textbox", "Select changes", "1")
                operation("verify_native_value", "radio", "First", "false")
                operation("verify_native_value", "combobox", "Visibility", "Public", False)
                operation("set_native_value", "spinbutton", "Count", "99", False)
                operation("set_native_value", "textbox", "Locked", "x", False)
                operation("set_native_value", "textbox", "Readonly", "x", False)
                operation("set_native_value", "textbox", "Changing", "x", False)
                operation("set_native_value", "textbox", "Moved field", "x", False)
                operation("set_native_value", "textbox", "Changed type", "x", False)
                operation("set_native_value", "textbox", "Changed label", "x", False)
                operation("set_native_value", "combobox", "Changed option", "Target", False)
                operation("verify_native_value", "textbox", "Drift count", "0")
                operation("set_native_value", "checkbox", "Mandatory check", "false", False)
                operation("verify_native_value", "checkbox", "Mandatory check", "true")
                operation("set_native_value", "combobox", "Mandatory choice", "Choose", False)
                operation("verify_native_value", "combobox", "Mandatory choice", "Ready")
                operation("set_native_value", "textbox", "Protected", "x", False)
                operation("set_native_value", "textbox", "Invisible", "x", False)
                operation("verify_native_value", "textbox", "Invalid events", "0")
                duplicate = call("read_state", "textbox", "Duplicate")
                self.assertTrue(duplicate["ok"])
                self.assertEqual(len(duplicate["state"]["elements"]), 2)
                state = duplicate["state"]
                outcome = call("set_native_value", "textbox", "Duplicate",
                               expected_state=state, expected_element=state["elements"][0],
                               text_value="x")
                self.assertFalse(outcome["ok"])
            finally:
                if browser is not None:
                    browser.terminate()
                    try:
                        browser.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        browser.kill()
                        browser.wait()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

    @unittest.skipUnless(os.environ.get("GRABOWSKI_REAL_BROWSER_TEST") == "1",
                         "explicit real Chromium test opt-in")
    def test_exact_pointer_controls(self):
        import http.server
        import threading
        import time

        chrome = shutil.which("google-chrome-stable") or shutil.which("chromium")
        node = shutil.which("node")
        self.assertTrue(chrome and node)
        hits = []
        page = """<!doctype html><meta charset=utf-8><title>Pointer fixture</title>
<style>[role=gridcell]{display:inline-block;padding:8px;border:1px solid black}</style>
<div role=grid><div role=row>
<div role=gridcell aria-label="Day Four" aria-selected=false onclick="this.setAttribute('aria-selected','true')">4</div>
<div role=gridcell aria-label="Day Close" onclick="this.remove()">5</div>
<div role=gridcell aria-label="Day Rename" aria-selected=false onclick="this.setAttribute('aria-label','Different calendar label')">10</div>
<div role=gridcell aria-label="Day Hidden" onclick="this.hidden=true;this.style.display='none'">11</div>
<div role=gridcell aria-label="Disabled Day" aria-disabled=true onclick="fetch('/wrong')">6</div>
<div role=gridcell aria-label="Duplicate Day" onclick="fetch('/wrong')">7</div>
<div role=gridcell aria-label="Duplicate Day" onclick="fetch('/wrong')">7</div>
<div role=gridcell id=old aria-label="Stale Day" onclick="fetch('/wrong')">8</div>
<form action="/wrong"><button role=gridcell aria-label="Submit Day">9</button></form>
<label role=gridcell aria-label="Label Day" for=label-submit>12</label>
<label for=label-submit><span role=gridcell aria-label="Wrapped Day">13</span></label>
</div></div>
<form action="/wrong" onsubmit="event.preventDefault();document.getElementById('label-effect').hidden=false;fetch('/wrong')"><button id=label-submit>Associated Submit</button></form>
<h2 id=label-effect hidden>Label Submit Triggered</h2>
<button type=button onclick="const n=document.getElementById('old');n.replaceWith(n.cloneNode(true));this.textContent='Changed'">Change cell</button>
<div role=group><p>Fixture A</p><button type=button aria-expanded=false onmouseenter="this.setAttribute('aria-expanded','true');document.getElementById('a').hidden=false" onclick="fetch('/wrong')">Voice control</button>
<button role=menuitem id=a hidden>Menu A</button></div>
<div role=group><p>Fixture B</p><button type=button onmouseenter="document.getElementById('b').hidden=false" onclick="fetch('/wrong')">Voice control</button>
<button role=menuitem id=b hidden>Menu B</button></div>
<button type=button disabled>Disabled hover</button>
""".encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path == "/wrong":
                    hits.append(self.path)
                data = page if self.path == "/" else b""
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            profile = root / "profile"
            script = root / "semantic.mjs"
            script.write_text(workers.BROWSER_SEMANTIC_NODE_SOURCE, encoding="utf-8")
            request = root / "request.json"
            browser = None
            try:
                browser = subprocess.Popen(
                    [chrome, "--headless=new", "--no-first-run", "--disable-background-networking",
                     "--no-proxy-server", "--remote-debugging-port=0",
                     "--remote-debugging-address=127.0.0.1", f"--user-data-dir={profile}",
                     f"--app={origin}/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, umask=0o077)
                deadline = time.monotonic() + 20
                portfile = profile / "DevToolsActivePort"
                while not portfile.exists() and time.monotonic() < deadline:
                    self.assertIsNone(browser.poll())
                    time.sleep(.1)
                self.assertTrue(portfile.exists())
                port = int(portfile.read_text().splitlines()[0])

                def call(op, selection=None, **extra):
                    payload = {"schema_version": 1, "port": port, "timeout_ms": 10000, "op": op, **extra}
                    if selection is not None:
                        payload["observation_filter"] = selection
                    request.write_text(json.dumps(payload), encoding="utf-8")
                    run = subprocess.run([node, str(script), str(request)], capture_output=True, text=True, timeout=20)
                    self.assertTrue(run.stdout, run.stderr[-1000:])
                    return json.loads(run.stdout.strip().splitlines()[-1])

                def filter_for(role, name, **extra):
                    return {"role": role, "name_contains": name, "expected_origin": origin, **extra}

                def observe(selection, count):
                    result = call("read_state", selection)
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(len(result["state"]["elements"]), count, result)
                    return result["state"]

                def act(op, selection, state):
                    return call(op, selection, expected_state=state, expected_element=state["elements"][0])

                selection = filter_for("gridcell", "Day Four")
                deadline = time.monotonic() + 20
                while True:
                    ready = call("read_state", selection)
                    if ready["ok"] and len(ready["state"]["elements"]) == 1:
                        break
                    self.assertLess(time.monotonic(), deadline, ready)
                    time.sleep(.1)
                self.assertFalse(any(x["role"] == "gridcell" for x in call("read_state")["state"]["elements"]))
                self.assertEqual(ready["state"]["elements"][0]["interaction_state"], {"selected": False})
                selected = act("click_gridcell", selection, ready["state"])
                self.assertTrue(selected["ok"], selected)
                self.assertEqual(selected["state"]["elements"][0]["interaction_state"], {"selected": True})
                selection = filter_for("gridcell", "Day Close")
                closed = act("click_gridcell", selection, observe(selection, 1))
                self.assertTrue(closed["ok"], closed)
                self.assertEqual(closed["state"]["elements"], [])
                selection = filter_for("gridcell", "Day Rename")
                renamed = act("click_gridcell", selection, observe(selection, 1))
                self.assertFalse(renamed["ok"], renamed)
                self.assertEqual(renamed["result_code"], "navigation-uncorrelated")
                observe(filter_for("gridcell", "Different calendar label"), 1)
                selection = filter_for("gridcell", "Day Hidden")
                hidden = act("click_gridcell", selection, observe(selection, 1))
                self.assertTrue(hidden["ok"], hidden)
                self.assertEqual(hidden["state"]["elements"], [])
                for name, count in (("Disabled Day", 1), ("Duplicate Day", 2), ("Stale Da", 1),
                                    ("Submit Day", 1), ("Label Day", 1),
                                    ("Wrapped Day", 1)):
                    selection = filter_for("gridcell", name)
                    blocked = act("click_gridcell", selection, observe(selection, count))
                    self.assertFalse(blocked["ok"], blocked)
                    self.assertEqual(blocked["result_code"], "element-contract")
                observe(filter_for("heading", "Label Submit Triggered"), 0)
                selection = filter_for("gridcell", "Stale Day")
                stale = observe(selection, 1)
                change = filter_for("button", "Change cell")
                self.assertTrue(act("click_button", change, observe(change, 1))["ok"])
                rejected = act("click_gridcell", selection, stale)
                self.assertFalse(rejected["ok"])
                self.assertEqual(rejected["result_code"], "stale-snapshot")

                selection = filter_for("button", "Voice control")
                duplicate = act("hover_button", selection, observe(selection, 2))
                self.assertFalse(duplicate["ok"])
                self.assertEqual(duplicate["result_code"], "element-contract")
                selection.update(context_scope_role="group", context_text_exact="Fixture A")
                hover = act("hover_button", selection, observe(selection, 1))
                self.assertTrue(hover["ok"], hover)
                self.assertEqual(hover["state"]["elements"][0]["interaction_state"], {"expanded": True})
                observe(filter_for("menuitem", "Menu A"), 1)
                observe(filter_for("menuitem", "Menu B"), 0)
                selection = filter_for("button", "Disabled hover")
                self.assertFalse(act("hover_button", selection, observe(selection, 1))["ok"])
                self.assertEqual(hits, [])
            finally:
                if browser is not None:
                    browser.terminate()
                    try:
                        browser.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        browser.kill()
                        browser.wait()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

    @unittest.skipUnless(os.environ.get("GRABOWSKI_REAL_BROWSER_TEST") == "1",
                         "explicit real Chromium test opt-in")
    def test_native_audio_download(self):
        import http.server
        import threading
        import time

        chrome = shutil.which("google-chrome-stable") or shutil.which("chromium")
        node = shutil.which("node")
        self.assertTrue(chrome and node, "real Chrome and Node are required")
        audio = b"OggS" + bytes([0, 2]) + bytes(20) + bytes([1, 19]) + b"OpusHead" + bytes(11)
        hits = {"voice": 0, "wrong": 0, "submit": 0, "large": 0}
        html = ("""<!doctype html><meta charset=utf-8><title>Audio fixture</title>
<button type=button onclick="location.href='/voice'">Download voice</button>
<button type=button onclick="location.href='/voice'">Duplicate voice</button>
<button type=button onclick="location.href='/wrong'">Duplicate voice</button>
<form action="/submit"><button>Submit voice</button></form>
<button type=button onclick="location.href='/large'">Large voice</button>
<button type=button id=blob>Blob voice</button>
<div role="group"><p>Fixture A</p><button type=button onclick="location.href='/voice'">Context voice</button></div>
<div role="group"><p>Fixture B</p><button type=button onclick="location.href='/wrong'">Context voice</button></div>
<div role="group"><p hidden>Fixture A</p><button type=button onclick="location.href='/wrong'">Hidden voice</button></div>
<div role="group"><p>Fixture A</p><div role="article"><p>Fixture B</p><button type=button onclick="location.href='/wrong'">Nested wrong</button></div></div>
<div role="group"><button type=button onclick="location.href='/wrong'">Nested voice</button><div role="group"><p>Fixture A</p><button type=button onclick="location.href='/voice'">Nested voice</button></div></div>
<div role="group"><p>Fixture A</p><p>Fixture A</p><button type=button onclick="location.href='/wrong'">Duplicate anchor</button></div>
<div role="group"><p>Fixture A</p><button type=button onclick="location.href='/voice'">Ambiguous context voice</button></div>
<div role="group"><p>Fixture A</p><button type=button onclick="location.href='/wrong'">Ambiguous context voice</button></div>
<div role="group"><p>Fixture A</p><div style="overflow:hidden;width:20px;height:20px"><button type=button style="margin-left:200px" onclick="location.href='/wrong'">Clipped voice</button></div></div>
<div role="group"><p id=stale-anchor>Fixture A</p><button type=button onclick="location.href='/wrong'">Stale voice</button></div>
<button type=button onclick="document.getElementById('stale-anchor').textContent='Fixture B';this.textContent='Changed fixture'">Change fixture</button>
<div role="group"><p>Fixture A</p><button type=button aria-expanded=false onclick="this.setAttribute('aria-expanded','true');document.getElementById('menu-download').hidden=false">Menu fixture</button><button type=button id=menu-download role=menuitem hidden onclick="location.href='/voice'">Menu download fixture</button></div>
<div role="group"><p>Fixture B</p><button type=button aria-expanded=false onclick="location.href='/wrong'">Menu fixture</button></div>
<div role="group"><p>Fixture A</p><form action="/submit"><button>Context submit</button></form></div>
<div role="group"><p>Fixture A</p><button type=button id=long-ascii onclick="location.href='/wrong'">Long ASCII</button></div>
<div role="group"><p>Fixture A</p><button type=button id=long-unicode onclick="location.href='/wrong'">Long Unicode</button></div>
<script>
document.getElementById('long-ascii').setAttribute('aria-label', 'X'.repeat(160) + ' suffix');
document.getElementById('long-unicode').setAttribute('aria-label', '😀'.repeat(80) + ' suffix');
document.getElementById('blob').onclick = () => {
  const blob = new Blob([new Uint8Array(""" + json.dumps(list(audio)) +
                """)], {type:'audio/ogg'});
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'synthetic.opus';
  document.body.appendChild(link);
  link.click();
  link.remove();
};
</script>""").encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                key = self.path.removeprefix("/")
                if self.path == "/":
                    data, mime, attachment = html, "text/html; charset=utf-8", False
                elif key in hits:
                    hits[key] += 1
                    data = audio if key != "large" else audio + bytes(8192)
                    mime, attachment = "audio/ogg", key != "submit"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(data)))
                if attachment:
                    self.send_header("Content-Disposition", 'attachment; filename="synthetic.opus"')
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            origin = f"http://127.0.0.1:{server.server_port}"
            profile = root / "profile"
            script = root / "semantic.mjs"
            script.write_text(workers.BROWSER_SEMANTIC_NODE_SOURCE, encoding="utf-8")
            request = root / "request.json"
            browser = None
            try:
                browser = subprocess.Popen(
                    [chrome, "--headless=new", "--no-first-run",
                     "--disable-background-networking", "--no-proxy-server",
                     "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
                     f"--user-data-dir={profile}", f"--app={origin}/"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, umask=0o077,
                )
                deadline = time.monotonic() + 20
                portfile = profile / "DevToolsActivePort"
                while not portfile.exists() and time.monotonic() < deadline:
                    self.assertIsNone(browser.poll(), "Chrome exited during startup")
                    time.sleep(.1)
                self.assertTrue(portfile.exists(), "Chrome did not expose CDP")
                port = int(portfile.read_text().splitlines()[0])

                def call(op, name, **extra):
                    payload = {"schema_version": 1, "port": port, "timeout_ms": 10000,
                               "op": op, "observation_filter": {
                                   "role": "button", "name_contains": name,
                                   "expected_origin": origin}, **extra}
                    request.write_text(json.dumps(payload), encoding="utf-8")
                    run = subprocess.run([node, str(script), str(request)],
                                         capture_output=True, text=True, timeout=20)
                    self.assertTrue(run.stdout, run.stderr[-1000:])
                    return json.loads(run.stdout.strip().splitlines()[-1])

                def download(name, count, limit=1024):
                    deadline = time.monotonic() + 20
                    while True:
                        observed = call("read_state", name)
                        if (observed["ok"] and
                                len(observed["state"]["elements"]) == count):
                            break
                        self.assertLess(time.monotonic(), deadline, observed)
                        time.sleep(.1)
                    state = observed["state"]
                    slot = root / ("slot-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:16])
                    slot.mkdir(mode=0o700)
                    result = call("download_audio", name, expected_state=state,
                                  expected_element=state["elements"][0],
                                  download_directory=str(slot), download_max_bytes=limit)
                    return result, slot

                for name in ("Download voice", "Blob voice"):
                    with self.subTest(name=name):
                        result, slot = download(name, 1)
                        self.assertTrue(result["ok"], result)
                        evidence = result["audio_download"]
                        self.assertTrue(evidence["disarmed"])
                        artifact = workers._browser_audio_artifact(
                            slot, evidence["guid"], evidence["bytes"])
                        self.assertEqual(artifact["sha256"], hashlib.sha256(audio).hexdigest())
                        self.assertEqual(Path(artifact["path"]).read_bytes(), audio)
                self.assertEqual(hits["voice"], 1)
                duplicate, slot = download("Duplicate voice", 2)
                self.assertFalse(duplicate["ok"])
                self.assertEqual(duplicate["result_code"], "element-contract")
                self.assertEqual(list(slot.iterdir()), [])
                self.assertEqual(hits["voice"], 1)
                self.assertEqual(hits["wrong"], 0)

                submit, slot = download("Submit voice", 1)
                self.assertFalse(submit["ok"])
                self.assertEqual(submit["result_code"], "element-contract")
                self.assertEqual(hits["submit"], 0)
                self.assertEqual(list(slot.iterdir()), [])

                large, _ = download("Large voice", 1)
                self.assertFalse(large["ok"])
                self.assertNotIn("audio_download", large)
                self.assertEqual(hits["large"], 1)
                def context_filter(name, role="button"):
                    return {"role":role,"name_contains":name,"expected_origin":origin,
                            "context_scope_role":"group","context_text_exact":"Fixture A"}

                def contextual_state(name, count):
                    selection = context_filter(name)
                    observed = call("read_state",name,observation_filter=selection)
                    self.assertTrue(observed["ok"],observed)
                    state = observed["state"]
                    self.assertEqual(len(state["elements"]),count,state)
                    return selection,state

                for name in ("Context voice","Nested voice"):
                    selection,state = contextual_state(name,1)
                    self.assertEqual(set(state["elements"][0]["context_binding"]),{"scope","text"})
                    slot = root / ("context-"+name.replace(" ","-"))
                    slot.mkdir(mode=0o700)
                    result = call("download_audio",name,observation_filter=selection,
                                  expected_state=state,expected_element=state["elements"][0],
                                  download_directory=str(slot),download_max_bytes=1024)
                    self.assertTrue(result["ok"],result)
                    evidence = result["audio_download"]
                    artifact = workers._browser_audio_artifact(slot,evidence["guid"],evidence["bytes"])
                    self.assertEqual(artifact["sha256"],hashlib.sha256(audio).hexdigest())
                for name in ("Hidden voice","Nested wrong","Duplicate anchor","Clipped voice"):
                    contextual_state(name,0)
                for name in ("X" * 160, "😀" * 80):
                    # An accessible name truncated at the public limit is
                    # observable as a substring, never an exact action target.
                    contextual_state(name, 0)
                    clipped, slot = download(name, 1)
                    self.assertFalse(clipped["ok"], clipped)
                    self.assertEqual(clipped["result_code"], "element-contract")
                    self.assertEqual(list(slot.iterdir()), [])
                self.assertEqual(hits["wrong"], 0)
                selection,state=contextual_state("Ambiguous context voice",2)
                slot=root/"context-ambiguous"
                slot.mkdir(mode=0o700)
                ambiguous=call("download_audio","Ambiguous context voice",observation_filter=selection,
                    expected_state=state,expected_element=state["elements"][0],
                    download_directory=str(slot),download_max_bytes=1024)
                self.assertFalse(ambiguous["ok"],ambiguous)
                self.assertEqual(ambiguous["result_code"],"element-contract")
                self.assertEqual(list(slot.iterdir()),[])
                selection,state = contextual_state("Stale voice",1)
                change = call("read_state","Change fixture")["state"]
                self.assertTrue(call("click_button","Change fixture",expected_state=change,
                    expected_element=change["elements"][0])["ok"])
                slot = root / "context-stale"
                slot.mkdir(mode=0o700)
                stale = call("download_audio","Stale voice",observation_filter=selection,
                             expected_state=state,expected_element=state["elements"][0],
                             download_directory=str(slot),download_max_bytes=1024)
                self.assertFalse(stale["ok"],stale)
                self.assertEqual(stale["result_code"],"stale-snapshot")
                self.assertEqual(list(slot.iterdir()),[])
                selection,state = contextual_state("Menu fixture",1)
                opened = call("click_button","Menu fixture",observation_filter=selection,
                              expected_state=state,expected_element=state["elements"][0])
                self.assertTrue(opened["ok"],opened)
                menu_filter={"role":"menuitem","name_contains":"Menu download fixture","expected_origin":origin}
                menu = call("read_state","Menu download fixture",observation_filter=menu_filter)["state"]
                self.assertEqual(len(menu["elements"]),1)
                slot=root/"menu-download"
                slot.mkdir(mode=0o700)
                result=call("download_audio","Menu download fixture",observation_filter=menu_filter,
                            expected_state=menu,expected_element=menu["elements"][0],
                            download_directory=str(slot),download_max_bytes=1024)
                self.assertTrue(result["ok"],result)
                selection,state=contextual_state("Context submit",1)
                blocked=call("click_button","Context submit",observation_filter=selection,
                             expected_state=state,expected_element=state["elements"][0])
                self.assertFalse(blocked["ok"],blocked)
                self.assertEqual(hits["voice"],4)
                self.assertEqual(hits["wrong"],0)
                self.assertEqual(hits["submit"],0)
            finally:
                if browser is not None:
                    browser.terminate()
                    try:
                        browser.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        browser.kill()
                        browser.wait()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)



if __name__ == "__main__":
    unittest.main()
