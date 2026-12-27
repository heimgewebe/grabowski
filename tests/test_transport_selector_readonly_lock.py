from __future__ import annotations

import errno
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
SPEC = importlib.util.spec_from_file_location(
    "grabowski_transport_ingress_readonly_test", ROOT / "tools/grabowski_transport_ingress.py"
)
assert SPEC is not None and SPEC.loader is not None
ingress = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ingress)

BINDING = {
    "release_id": "release-readonly",
    "repo_head": "a" * 40,
    "registered_names_sha256": "b" * 64,
    "agent_instructions_sha256": "c" * 64,
}


class ReadonlySelectorLockTests(unittest.TestCase):
    def test_ingress_reader_uses_existing_lock_without_write_or_create(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            selector = Path(directory) / "routing.json"
            initial = ingress.publish_routing_selector(
                path=selector,
                expected_selector_sha256=None,
                selected_slot="canonical",
                runtime_binding=BINDING,
                cutover_id="readonly-test",
            )
            lock = selector.with_name("." + selector.name + ".lock")
            inode = lock.stat().st_ino
            real_open = os.open
            observed = []

            def readonly_open(path, flags, *args, **kwargs):
                if Path(path) == lock:
                    observed.append(flags)
                    if flags & (os.O_ACCMODE | os.O_CREAT):
                        raise OSError(errno.EROFS, "read-only mount")
                return real_open(path, flags, *args, **kwargs)

            # This reproduces the systemd ProtectHome/ReadOnlyPaths mount
            # even if the test runs with privileged filesystem permissions.
            with mock.patch.object(ingress.os, "open", side_effect=readonly_open):
                proxy = ingress.TransportIngress(token="A" * 43, selector_file=selector)
                self.assertEqual(proxy._route()["selector_sha256"], initial["selector_sha256"])
                self.assertEqual(proxy._route()["selected_slot"], "canonical")
            self.assertGreaterEqual(len(observed), 3)
            self.assertTrue(all(flags & os.O_ACCMODE == os.O_RDONLY for flags in observed))
            self.assertTrue(all(not flags & os.O_CREAT for flags in observed))
            self.assertEqual(lock.stat().st_ino, inode)

            # The publisher still takes an exclusive lock on the same inode.
            updated = ingress.publish_routing_selector(
                path=selector,
                expected_selector_sha256=initial["selector_sha256"],
                selected_slot="green",
                runtime_binding={**BINDING, "release_id": "release-next"},
                cutover_id="readonly-test-cutover",
            )
            self.assertEqual(proxy._route()["selector_sha256"], updated["selector_sha256"])
            self.assertEqual(lock.stat().st_ino, inode)

    def test_missing_reader_lock_fails_closed_without_creating_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            selector = Path(directory) / "routing.json"
            ingress.publish_routing_selector(
                path=selector,
                expected_selector_sha256=None,
                selected_slot="canonical",
                runtime_binding=BINDING,
                cutover_id="readonly-test-missing",
            )
            proxy = ingress.TransportIngress(token="A" * 43, selector_file=selector)
            lock = selector.with_name("." + selector.name + ".lock")
            lock.unlink()
            with self.assertRaisesRegex(ingress.IngressConfigurationError, "lock unavailable"):
                proxy._route()
            with self.assertRaisesRegex(ingress.IngressConfigurationError, "lock unavailable"):
                ingress.TransportIngress(token="A" * 43, selector_file=selector)
            self.assertFalse(lock.exists())


if __name__ == "__main__":
    unittest.main()
