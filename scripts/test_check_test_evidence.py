"""Exercise the CI evidence reporter without publishing any raw test output."""

import json
from pathlib import Path
import runpy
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

    def test_os_aware_and_ring_tier_modes(self):
        check = Path(__file__).with_name("check-test-evidence.py")

        def run_mode(mode, events, extra_args=()):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "evidence.json"
                path.write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in events))
                return subprocess.run(
                    [sys.executable, str(check), "--mode", mode, *extra_args, str(path)],
                    capture_output=True, text=True, check=False,
                )

        # Tier 2 Ring mode succeeds only when all 8 Ring multi-process groups pass with 0 skips.
        pkg = "github.com/poryatlas/hoopa/internal/daemon"
        ring_tests = [
            "TestControlAPIBindAndAuth",
            "TestUS1RingReach",
            "TestUS2RingSecurity",
            "TestUS3RingGateRelay",
            "TestUS3RingGateRelayTCPService",
            "TestUS3RingGateRelayInboundServiceWithoutMihomo",
            "TestRingDoctorL6RealMihomo",
            "TestUS5CrossPlatform",
        ]
        ok = run_mode("tier2-ring", [{"Package": pkg, "Test": t, "Action": "pass"} for t in ring_tests])
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("Tier 2 Ring multi-process verified", ok.stdout)

        # Missing one required group fails closed.
        missing = run_mode("tier2-ring", [{"Package": pkg, "Test": t, "Action": "pass"} for t in ring_tests[:-1]])
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("TestUS5CrossPlatform*", missing.stderr)

        for required in (t for t in ring_tests if t.startswith("TestUS3RingGateRelay")):
            omitted = run_mode("tier2-ring", [{"Package": pkg, "Test": t, "Action": "pass"}
                                               for t in ring_tests if t != required])
            self.assertNotEqual(omitted.returncode, 0)
            self.assertIn(required, omitted.stderr)

        # Unexpected skip fails closed even with rc=0.
        skipped = run_mode(
            "tier2-ring",
            [{"Package": pkg, "Test": t, "Action": "pass"} for t in ring_tests]
            + [{"Package": pkg, "Test": "TestUS1RingReach/skipped_case", "Action": "skip"}],
        )
        self.assertNotEqual(skipped.returncode, 0)
        self.assertIn("unexpected skipped tests", skipped.stderr)

        # Darwin OS applicability requires Darwin native groups rather than Linux pidfd groups.
        darwin_fail = run_mode(
            "tier1",
            [{"Package": "github.com/poryatlas/hoopa/internal/platform", "Test": "TestUnitPlatformPidfdAndDeletedExecutable", "Action": "pass"}],
            extra_args=("--os", "darwin"),
        )
        self.assertNotEqual(darwin_fail.returncode, 0)
        self.assertIn("TestDarwinNative*", darwin_fail.stderr)
        self.assertNotIn("TestUnitPlatformPidfdAndDeletedExecutable", darwin_fail.stderr)

    def test_retired_tailscale_groups_removed_and_ring_groups_registered(self):
        import importlib.util

        check = Path(__file__).with_name("check-test-evidence.py")
        spec = importlib.util.spec_from_file_location("check_test_evidence", check)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        all_groups = []
        for mode in ("tier1", "tier2", "full", "tier2-ring", "tier3-linux", "tier3-darwin"):
            for target_os in ("linux", "darwin"):
                all_groups.extend(mod.select_required_groups(mode, target_os))

        retired_pkg = "/".join(("internal", "tailscale"))
        for pkg, name in all_groups:
            self.assertNotEqual(pkg, retired_pkg, f"obsolete package still registered: {pkg}:{name}")
            self.assertFalse(name.startswith("TestV4Gate"), f"obsolete TestV4Gate group still registered: {pkg}:{name}")
            self.assertFalse(name.startswith("TestV4Tailscale"), f"obsolete TestV4Tailscale group still registered: {pkg}:{name}")

        tier1_linux = set(mod.select_required_groups("tier1", "linux"))
        tier1_darwin = set(mod.select_required_groups("tier1", "darwin"))
        expected_ring = {
            ("internal/ring", "TestRingIsolation"),
            ("internal/ring", "TestRingPrecedence"),
            ("internal/ring", "TestRingSchedule"),
            ("internal/ring", "TestUS6MigrationPreRetirement"),
            ("internal/compiler", "TestRingCompiler*"),
            ("internal/doctor", "TestRingDoctor"),
            ("internal/meter", "TestRingMigration*"),
            ("internal/notify", "TestRingNotify*"),
            ("internal/daemon", "TestRingApply"),
            ("internal/daemon", "TestRingEvents"),
            ("internal/daemon", "TestUS6MigrationPostRetirement"),
            ("internal/cli", "TestRetiredLegacyCLI"),
        }
        for group in expected_ring:
            self.assertIn(group, tier1_linux, f"missing Ring group in linux tier1: {group}")
            self.assertIn(group, tier1_darwin, f"missing Ring group in darwin tier1: {group}")

    def test_narrowed_tier2_common_globs_and_non_ring_skip_pattern(self):
        import importlib.util
        import re

        check = Path(__file__).with_name("check-test-evidence.py")
        spec = importlib.util.spec_from_file_location("check_test_evidence", check)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # TIER2_COMMON must not use broad TestUS1*/TestUS2*/TestUS5* prefixes that
        # accidentally match Ring Tier 2 tests.
        tier2_common_names = {name for _, name in mod.TIER2_COMMON}
        for broad in ("TestUS1*", "TestUS2*", "TestUS5*"):
            self.assertNotIn(broad, tier2_common_names)

        non_ring_daemon_tests = (
            "TestUS1MultiRouteIsolationAndFailClosed",
            "TestUS1StreamUninterruptedOnRouteASwitch",
            "TestUS1PendingLivePIDWALRequiresAllPortsReleased",
            "TestUS1LivePortMigrationRollbackRestoresLKG",
            "TestUS1HotReloadRedactsAdoptedSinkAndRetainsPriorValues",
            "TestUS1StatusDeadCoreAndCorruptSnapshot",
            "TestUS2IdempotentApplyAndVerifiedRollback",
            "TestUS5DailyOperationsAndCancelableDelay",
        )
        ring_and_helper_tests = (
            "TestControlAPIBindAndAuth",
            "TestControlAPIBindAndAuthRetryWindow",
            "TestUS1RingReach",
            "TestUS2RingSecurity",
            "TestUS3RingGateRelay",
            "TestUS3RingGateRelayTCPService",
            "TestUS3RingGateRelayInboundServiceWithoutMihomo",
            "TestRingDoctorL6RealMihomo",
            "TestUS5CrossPlatform",
            "TestRingSecurityParent",
            "TestGoldenCrossModuleUDS",
        )

        # Compile every TIER2_COMMON pattern using the exact matcher semantics.
        tier2_common_patterns = [
            (pkg, name, re.compile(re.escape(name.rstrip("*")) + ("[^/]*" if name.endswith("*") else "")))
            for pkg, name in mod.TIER2_COMMON
        ]
        for ring_test in ring_and_helper_tests:
            for pkg, name, pat in tier2_common_patterns:
                if pkg == "internal/daemon":
                    self.assertIsNone(
                        pat.fullmatch(ring_test),
                        f"TIER2_COMMON entry {name!r} unexpectedly matches Ring/helper test {ring_test!r}",
                    )
        for non_ring_test in non_ring_daemon_tests:
            matched = any(
                pkg == "internal/daemon" and pat.fullmatch(non_ring_test)
                for pkg, _, pat in tier2_common_patterns
            )
            self.assertTrue(matched, f"non-Ring Tier 2 test lost from TIER2_COMMON: {non_ring_test}")

        # Verify CLI --tier2-pattern and --tier2-non-ring-skip-pattern on Linux and Darwin.
        for target_os in ("linux", "darwin"):
            tier1_skip_proc = subprocess.run(
                [sys.executable, str(check), "--tier2-pattern", "--os", target_os],
                capture_output=True, text=True, check=True,
            )
            tier1_skip = re.compile(tier1_skip_proc.stdout.strip())

            non_ring_skip_proc = subprocess.run(
                [sys.executable, str(check), "--tier2-non-ring-skip-pattern", "--os", target_os],
                capture_output=True, text=True, check=True,
            )
            non_ring_skip = re.compile(non_ring_skip_proc.stdout.strip())

            for non_ring_test in non_ring_daemon_tests:
                self.assertIsNotNone(tier1_skip.fullmatch(non_ring_test))
                self.assertIsNone(
                    non_ring_skip.fullmatch(non_ring_test),
                    f"--tier2-non-ring-skip-pattern must not skip {non_ring_test}",
                )
            for ring_test in ring_and_helper_tests:
                self.assertIsNotNone(tier1_skip.fullmatch(ring_test))
                self.assertIsNotNone(
                    non_ring_skip.fullmatch(ring_test),
                    f"--tier2-non-ring-skip-pattern must skip {ring_test}",
                )
            for linux_only_migrate in mod.TIER1_DARWIN_SKIP_LINUX_ONLY:
                if target_os == "darwin":
                    self.assertIsNotNone(tier1_skip.fullmatch(linux_only_migrate))
                    self.assertIsNotNone(non_ring_skip.fullmatch(linux_only_migrate))
                else:
                    self.assertIsNone(tier1_skip.fullmatch(linux_only_migrate))
                    self.assertIsNone(non_ring_skip.fullmatch(linux_only_migrate))

        # Passing only Ring tests must NOT satisfy non-Ring TIER2_COMMON requirements,
        # while passing all required non-Ring Tier 1 + Tier 2 tests with 0 Ring tests succeeds.
        required_linux = mod.select_required_groups("tier2", "linux")
        passing_events = [
            {"Package": f"{mod.MODULE}/{pkg}", "Test": name.rstrip("*"), "Action": "pass"}
            for pkg, name in required_linux
        ]
        with tempfile.TemporaryDirectory() as directory:
            ok_path = Path(directory) / "tier2-non-ring-ok.json"
            ok_path.write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in passing_events))
            ok_res = subprocess.run(
                [sys.executable, str(check), "--mode", "tier2", "--os", "linux", str(ok_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)

            # Replacing TestUS1MultiRouteIsolationAndFailClosed with TestUS1RingReach must fail.
            bad_events = [
                e for e in passing_events
                if e["Test"] != "TestUS1MultiRouteIsolationAndFailClosed"
            ] + [{"Package": f"{mod.MODULE}/internal/daemon", "Test": "TestUS1RingReach", "Action": "pass"}]
            bad_path = Path(directory) / "tier2-ring-substitute.json"
            bad_path.write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in bad_events))
            bad_res = subprocess.run(
                [sys.executable, str(check), "--mode", "tier2", "--os", "linux", str(bad_path)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_res.returncode, 0)
            self.assertIn("TestUS1MultiRouteIsolationAndFailClosed", bad_res.stderr)


class EvidenceShards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = Path(__file__).with_name("check-test-evidence.py")
        reporter = runpy.run_path(str(cls.check))
        cls.tier1 = cls.passing_events(reporter, reporter["select_required_groups"]("tier1", "linux"))
        cls.tier2 = cls.passing_events(reporter, reporter["TIER2"])

    @staticmethod
    def passing_events(reporter, groups):
        return [
            {"Package": f"{reporter['MODULE']}/{pkg}", "Test": name.rstrip("*"), "Action": "pass"}
            for pkg, name in groups
        ]

    def run_shards(self, mode, *shards):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, events in enumerate(shards):
                path = Path(directory) / f"shard-{index}.json"
                paths.append(str(path))
                if events is not None:
                    data = b"".join(
                        event if isinstance(event, bytes) else json.dumps(event).encode() + b"\n"
                        for event in events
                    )
                    path.write_bytes(data)
            return subprocess.run(
                [sys.executable, str(self.check), "--mode", mode, "--os", "linux", *paths],
                capture_output=True, text=True, check=False,
            )

    def test_merges_tier1_and_tier2_shards(self):
        middle = len(self.tier2) // 2
        result = self.run_shards("tier2", self.tier1, self.tier2[:middle], self.tier2[middle:])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Tier 1 and Tier 2 verified", result.stdout)

    def test_later_fail_and_skip_override_pass(self):
        first_pass = self.tier1[0]
        for action, message in (("fail", "failed tests"), ("skip", "unexpected skipped tests")):
            with self.subTest(action=action):
                result = self.run_shards("tier1", self.tier1, [dict(first_pass, Action=action)])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                if action == "skip":
                    self.assertIn("pass=1 skip=1", result.stdout)

    def test_duplicate_pass_cannot_cover_missing_group(self):
        missing = self.tier1[-1]
        missing_label = missing["Package"].split("/", 3)[-1] + ":" + missing["Test"]
        result = self.run_shards("tier1", self.tier1[:-1], [self.tier1[0]])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pass=2 skip=0", result.stdout)
        self.assertIn("required test group produced 0 passes: " + missing_label, result.stderr)

    def test_tier1_rejects_tier2_in_later_shard(self):
        result = self.run_shards("tier1", self.tier1, [self.tier2[0]])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected Tier 2 tests in Tier 1 evidence", result.stderr)

    def test_tier1_rejects_standalone_tier2_subtest(self):
        package = "github.com/poryatlas/hoopa/internal/daemon"
        test = "TestUS3RingGateRelay/SC002_SimultaneousFourPathConcurrency"
        events = [{"Action": action, "Package": package, "Test": test} for action in ("run", "pass")]
        result = self.run_shards("tier1", self.tier1, events)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"unexpected Tier 2 tests in Tier 1 evidence: {package}:{test}", result.stderr)

    def test_tier1_rejects_truncated_tier2_run(self):
        package = "github.com/poryatlas/hoopa/internal/daemon"
        test = "TestUS3RingGateRelay"
        event = {"Action": "run", "Package": package, "Test": test}
        result = self.run_shards("tier1", self.tier1, [event])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"unexpected Tier 2 tests in Tier 1 evidence: {package}:{test}", result.stderr)
        self.assertIn(f"incomplete/truncated test runs: {package}:{test}", result.stderr)

    def test_tier1_rejects_truncated_unit_run(self):
        package = "github.com/poryatlas/hoopa/internal/store"
        test = "TestUnitStoreFoo"
        event = {"Action": "run", "Package": package, "Test": test}
        for later_shards in ((), ([dict(event, Action="pass")],)):
            with self.subTest(terminal_in_later_shard=bool(later_shards)):
                result = self.run_shards("tier1", self.tier1, [event], *later_shards)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"incomplete/truncated test runs: {package}:{test}", result.stderr)

    def test_rejects_truncated_package_run(self):
        package = self.tier1[0]["Package"]
        test_runs = [event for event in self.tier1 if event["Package"] == package]
        other_packages = [event for event in self.tier1 if event["Package"] != package]
        started = [{"Action": "start", "Package": package}]
        for event in test_runs:
            started.extend((dict(event, Action="run"), event))
        terminal = {"Action": "pass", "Package": package}
        complete = self.run_shards("tier1", other_packages, started + [terminal])
        self.assertEqual(complete.returncode, 0, complete.stderr)
        for later_shards in ((), ([terminal],)):
            with self.subTest(terminal_in_later_shard=bool(later_shards)):
                result = self.run_shards("tier1", other_packages, started, *later_shards)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"incomplete/truncated package runs: {package}", result.stderr)

    def test_rejects_action_specific_invalid_fields(self):
        package = self.tier1[0]["Package"]
        for event in (
            {"Action": "run", "Package": package},
            {"Action": "pause", "Package": package, "Test": ""},
            {"Action": "cont", "Package": "", "Test": "TestUnit"},
            {"Action": "bench", "Package": package},
            {"Action": "start", "Package": ""},
            {"Action": "start", "Package": package, "Test": "TestUnit"},
            {"Action": "output", "Package": package},
            {"Action": "output", "Package": package, "Output": 42},
            {"Action": "pass", "Package": ""},
            {"Action": "build-output", "ImportPath": package},
            {"Action": "build-output", "ImportPath": package, "Output": 42},
            {"Action": "build-fail", "ImportPath": 42},
        ):
            with self.subTest(event=event):
                result = self.run_shards("tier1", self.tier1, [event])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid Go test JSON lines: 1", result.stderr)

    def test_rejects_invalid_nonterminal_field_types(self):
        for event in (
            {"Action": "run", "Package": 42},
            {"Action": "run", "Package": self.tier1[0]["Package"], "Test": None},
            {"Action": "output"},
            {"Action": "build-output", "Package": 42},
            {"Action": "build-fail", "Test": 42},
        ):
            with self.subTest(event=event):
                result = self.run_shards("tier1", self.tier1, [event])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid Go test JSON lines: 1", result.stderr)

    def test_later_shard_read_parse_and_package_errors(self):
        package = self.tier1[0]["Package"]
        for shard, message in (
            (None, "shard-1.json"),
            ([b"invalid\n"], "invalid Go test JSON lines: 1"),
            ([{"Action": "build-fail", "ImportPath": package}], "failed packages: " + package),
            ([{"Action": "fail", "Package": package}], "failed packages: " + package),
        ):
            with self.subTest(message=message):
                result = self.run_shards("tier1", self.tier1, shard)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_diagnostic_locations_stay_in_their_shard(self):
        test = {"Package": "github.com/poryatlas/hoopa/internal/daemon", "Test": "TestFailed"}
        earlier = dict(test, Action="output", Output="    us2_quota_v2_test.go:37: earlier")
        later = dict(test, Action="output", Output="    us2_quota_v2_test.go:252: later")
        result = self.run_shards("tier1", self.tier1 + [earlier], [later, dict(test, Action="fail")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("TestFailed (diagnostics at us2_quota_v2_test.go:252)", result.stderr)
        self.assertNotIn("us2_quota_v2_test.go:37", result.stderr)

    def test_rejects_missing_package_or_import_path(self):
        for event in (
            {"Action": "output", "Output": "ok\n"},
            {"Action": "build-output", "Output": "err\n"},
            {"Action": "build-fail"},
        ):
            with self.subTest(event=event):
                result = self.run_shards("tier1", self.tier1, [event])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid Go test JSON lines: 1", result.stderr)

    def test_rejects_invalid_elapsed_and_time_types(self):
        base = dict(self.tier1[0])
        for bad_fields in (
            {"Elapsed": "0.1"},
            {"Elapsed": True},
            {"Time": 123},
        ):
            with self.subTest(bad_fields=bad_fields):
                modified = [dict(base, **bad_fields), *self.tier1[1:]]
                result = self.run_shards("tier1", modified)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid Go test JSON lines: 1", result.stderr)

        valid = [dict(base, Elapsed=0.1, Time="2027-01-02T00:00:00Z"), *self.tier1[1:]]
        ok = self.run_shards("tier1", valid)
        self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_tier1_rejects_tier2_nonterminal_and_output_events(self):
        package = "github.com/poryatlas/hoopa/internal/daemon"
        test = "TestUS3RingGateRelayTCPService/foo"
        for event in (
            {"Action": "pause", "Package": package, "Test": test},
            {"Action": "output", "Package": package, "Test": test, "Output": "    log line\n"},
        ):
            with self.subTest(action=event["Action"]):
                result = self.run_shards("tier1", self.tier1, [event])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"unexpected Tier 2 tests in Tier 1 evidence: {package}:{test}", result.stderr)

    def test_rejects_duplicate_start_and_run_in_same_shard(self):
        package = self.tier1[0]["Package"]
        test_event = self.tier1[0]
        other_events = [event for event in self.tier1 if event["Package"] != package]
        same_pkg_passes = [event for event in self.tier1[1:] if event["Package"] == package]
        shard = [
            {"Action": "start", "Package": package},
            dict(test_event, Action="run"),
            {"Action": "start", "Package": package},
            dict(test_event, Action="run"),
            test_event,
            *same_pkg_passes,
            {"Action": "pass", "Package": package},
        ]
        result = self.run_shards("tier1", other_events, shard)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"incomplete/truncated test runs: {package}:{test_event['Test']}", result.stderr)
        self.assertIn(f"incomplete/truncated package runs: {package}", result.stderr)

    def test_rejects_build_events_with_nonempty_test_field(self):
        package = "github.com/poryatlas/hoopa/internal/daemon"
        for event in (
            {
                "Action": "build-output",
                "ImportPath": package,
                "Output": "ok\n",
                "Test": "TestUS3RingGateRelay",
            },
            {
                "Action": "build-fail",
                "ImportPath": package,
                "Test": "TestUS3RingGateRelay",
            },
        ):
            with self.subTest(action=event["Action"]):
                result = self.run_shards("tier1", self.tier1, [event])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("invalid Go test JSON lines: 1", result.stderr)


if __name__ == "__main__":
    unittest.main()
