"""Real OpenSSH checks for decision-local signature reuse."""
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import grabowski_self_review_execution as review


class ScopedSignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "key"
        self.signers = self.root / "signers"
        self.verifier = review._trusted_ssh_keygen()
        subprocess.run(
            [self.verifier, "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)],
            check=True,
        )
        self.public = self.key.with_suffix(".pub").read_text().strip()
        self.signers.write_text(f'{review.PRINCIPAL} namespaces="{review.NAMESPACE}" {self.public}\n')
        self.material = b"real scoped review fixture"
        self.signature = subprocess.run(
            [self.verifier, "-Y", "sign", "-f", str(self.key), "-n", review.NAMESPACE],
            input=self.material, capture_output=True, check=True,
        ).stdout

    def check(self, material=None, signature=None):
        review._check_signature(
            self.material if material is None else material,
            self.signature if signature is None else signature,
            review._allowed_signers(self.signers, root_owned=False),
        )

    def test_scoped_nested_reuse_and_fresh_independent_verification(self):
        @review._scoped_signature_verification
        def nested():
            self.check()

        @review._scoped_signature_verification
        def decision():
            self.check()
            nested()
            self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            decision()
            self.assertEqual(actual.call_count, 1)
            decision()
            self.assertEqual(actual.call_count, 2)
            self.check()
            self.check()
            self.assertEqual(actual.call_count, 4)

    def test_changed_material_and_invalid_signature_are_not_cached(self):
        @review._scoped_signature_verification
        def decision():
            self.check()
            for _ in range(2):
                with self.assertRaises(review.ReviewExecutionRejected):
                    self.check(material=b"altered material")
            with self.assertRaises(review.ReviewExecutionRejected):
                self.check(signature=b"-----BEGIN SSH SIGNATURE-----\ninvalid\n")
            self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            decision()
            self.assertEqual(actual.call_count, 4)

    def test_signer_bytes_identity_and_permissions_are_fresh(self):
        @review._scoped_signature_verification
        def decision():
            self.check()
            old = self.signers.read_bytes()
            self.signers.write_bytes(b"# changed trust\n")
            with self.assertRaises(review.ReviewExecutionRejected):
                self.check()
            self.signers.write_bytes(old)
            self.check()
            self.signers.chmod(0o666)
            with self.assertRaises(review.ReviewExecutionRejected):
                self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            decision()
            self.assertEqual(actual.call_count, 3)

    def test_validity_options_keep_fresh_verifier(self):
        self.signers.write_text(
            f'{review.PRINCIPAL} valid-before="20990101Z" {self.public}\n'
        )

        @review._scoped_signature_verification
        def decision():
            self.check()
            self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            decision()
            self.assertEqual(actual.call_count, 2)

    def test_trusted_verifier_is_revalidated_on_hit(self):
        @review._scoped_signature_verification
        def decision():
            self.check()
            with patch.object(review, "_trusted_ssh_keygen",
                              side_effect=review.ReviewExecutionRejected("verifier changed")):
                with self.assertRaises(review.ReviewExecutionRejected):
                    self.check()
            self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            decision()
            self.assertEqual(actual.call_count, 1)

    def test_certificate_and_unknown_wire_formats_not_cacheable(self):
        import base64
        self.assertTrue(review._plain_ed25519_sshsig(self.signature))
        for kind in (b"ssh-ed25519-cert-v01@openssh.com", b"unknown"):
            blob = len(kind).to_bytes(4, "big") + kind
            wire = b"SSHSIG" + (1).to_bytes(4, "big") + len(blob).to_bytes(4, "big") + blob
            armored = (b"-----BEGIN SSH SIGNATURE-----\n"
                       + base64.b64encode(wire) + b"\n-----END SSH SIGNATURE-----\n")
            self.assertFalse(review._plain_ed25519_sshsig(armored))

    def test_parallel_decisions_do_not_share_success(self):
        @review._scoped_signature_verification
        def decision():
            self.check()
            self.check()

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(lambda _: decision(), range(2)))
            self.assertEqual(actual.call_count, 2)

    def test_failure_does_not_leave_decision_cache(self):
        @review._scoped_signature_verification
        def fail():
            self.check()
            raise RuntimeError("decision interrupted")

        with patch.object(review.subprocess, "run", wraps=subprocess.run) as actual:
            with self.assertRaises(RuntimeError):
                fail()
            self.check()
            self.assertEqual(actual.call_count, 2)


if __name__ == "__main__":
    unittest.main()
