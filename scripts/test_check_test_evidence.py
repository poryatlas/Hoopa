"""Exercise the CI evidence reporter without publishing any raw test output."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class EvidenceDiagnostics(unittest.TestCase):
    def test_only_local_locations_for_failed_tests(self):
        package = "github.com/poryatlas/hoopa/internal/daemon"

        def event(test, action, output=None):
            row = {"Package": package, "Test": test, "Action": action, "Output": output}
            return json.dumps(row).encode() + b"\n"

        data = b"".join([
            event("TestOK", "output", "    us2_quota_v2_test.go:37: private-marker"),
            event("TestOK", "pass"),
            event("TestFailed", "output", "    us2_quota_v2_test.go:252: private-marker"),
            event("TestFailed", "output", "    /private-marker/other_test.go:9: text"),
            event("TestFailed", "output", "    private_marker_test.go:10: text"),
            event("TestFailed", "output", "    us2_quota_v2_test.go:355: private-marker"),
            event("TestFailed", "fail"),
            b"private-marker\nprivate-marker\xff\n",
        ])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence"
            path.write_bytes(data)
            check = Path(__file__).with_name("check-test-evidence.py")
            result = subprocess.run(
                [sys.executable, str(check), "--mode", "full", "--rc", "1", str(path)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("TestFailed (diagnostics at us2_quota_v2_test.go:252, us2_quota_v2_test.go:355)", result.stderr)
        self.assertIn("invalid Go test JSON lines: 2", result.stderr)
        for marker in ("private-marker", "private_marker", "us2_quota_v2_test.go:37"):
            self.assertNotIn(marker, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
