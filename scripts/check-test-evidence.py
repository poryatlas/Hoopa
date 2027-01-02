#!/usr/bin/env python3
"""Verify that Go test JSON contains passing evidence for every required group."""

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path


MODULE = "github.com/poryatlas/hoopa"

DOCTOR_REPORT_CASES = (
    "empty", "unbound_refresh", "one_failed", "named_failed",
    "offline_external", "tcp_timeout", "health_outage", "probe_only",
    "region_missing", "no_telemetry", "unique_path", "pinned_conflict",
    "baseline_failed", "refused", "bypass", "deadline",
)

# A trailing '*' matches a prefix within a single test name. Other paths
# must match exactly, so a passing parent and its child never stand in for each other.
TIER1_COMMON = (
    ("internal/ring", "TestRingIsolation"),
    ("internal/ring", "TestIngressServiceHTTPS"),
    ("internal/ring", "TestIngressTemporaryHTTPS"),
    ("internal/ring", "TestIngressPendingService"),
    ("internal/ring", "TestIngressStopPendingRecovery"),
    ("internal/ring", "TestIngressRotationAcross36Hours"),
    ("internal/ring", "TestIngressRotationConcurrentPause"),
    ("internal/ring", "TestRingLimitsCrashRecovery"),
    ("internal/ring", "TestWakeServiceResumePolicy"),
    ("internal/store", "TestRingServiceRecordDamage"),
    ("internal/daemon", "TestRingConfigFirstCommitWithoutCore"),
    ("internal/daemon", "TestRingConfigGlobalCommitPoint"),
    ("internal/daemon", "TestRingIngressStrictRoutesAndApprovals"),
    ("internal/cli", "TestRingIngressOfflinePreviews"),
    ("internal/deps", "TestDepsRingOfflineMigration"),
    ("internal/ring", "TestRingPrecedence"),
    ("internal/ring", "TestRingSchedule"),
    ("internal/ring", "TestRingBridge*"),
    ("internal/ring", "TestUS6MigrationPreRetirement"),
    ("internal/store", "TestRingSchema*"),
    ("internal/store", "TestRingState*"),
    ("internal/route", "TestRingRouteValidation"),
    ("internal/compiler", "TestRingCompiler*"),
    ("internal/doctor", "TestRingDoctor"),
    ("internal/meter", "TestRingMigration*"),
    ("internal/notify", "TestRingNotify*"),
    ("internal/deps", "TestDepsRing*"),
    ("internal/daemon", "TestRingApply"),
    ("internal/daemon", "TestRingEvents"),
    ("internal/daemon", "TestRingStatusOfflineEmptyCacheFixture"),
    ("internal/daemon", "TestRingStatusOnlineEnrichedFieldsAndBounds"),
    ("internal/daemon", "TestRingWatchPublicFramingAndResume"),
    ("internal/daemon", "TestRingDiagEndpointsAndPermissionMatrix"),
    ("internal/daemon", "TestRingGateAPILifecycleAndCAS"),
    ("internal/daemon", "TestRingRelayAPIAndPreSleep"),
    ("internal/daemon", "TestRingMigrateCheckAPI"),
    ("internal/daemon", "TestUS6MigrationPostRetirement"),
    ("internal/cli", "TestRingOfflineAndUsage"),
    ("internal/cli", "TestRingAuthenticatedCommands"),
    ("internal/cli", "TestRingRouteEdits"),
    ("internal/cli", "TestRingLifecycleCommands"),
    ("internal/cli", "TestRingLifecycleExitCodes"),
    ("internal/cli", "TestRingGateAndRelayCLICommands"),
    ("internal/cli", "TestRingDiagCLIValidationAndOffline"),
    ("internal/cli", "TestRingDiagCLIAuthenticatedCommands"),
    ("internal/cli", "TestRetiredLegacyCLI"),
    ("internal/store", "TestUnitStore*"),
    ("internal/route", "TestUnitRoute*"),
    ("internal/cli", "TestUS3EnvAndRun*"),
    ("internal/envfmt", "TestUS3EnvAndRun*"),
    ("internal/compiler", "TestUnitCompiler*"),
    ("internal/cli", "TestUnitApplyDryRun*"),
    ("internal/sub", "TestUnitSub*"),
    ("internal/policy", "TestUnitPolicy*"),
    ("internal/cli", "TestUnitOps*"),
    ("internal/daemon", "TestUnitControlAPISecurity"),
    ("internal/daemon", "TestUnitHomeRedirectionAndPermissions"),
    ("internal/core", "TestUnitGeodata*"),
    ("internal/daemon", "TestContractRegression*"),
    ("internal/cli", "TestContractRegression*"),
    ("internal/store", "TestContractRegression*"),
    ("internal/cli", "TestAppVersionAndUsage"),
    ("internal/store", "TestUnitStoreInitConfig"),
    ("internal/store", "TestUnitStoreInitConfigPreservesIntent"),
    ("internal/cli", "TestConfigInitAndShow"),
    ("internal/cli", "TestConfigShowPrivacy"),
    ("internal/cli", "TestConfigUnsafeInputs"),
    ("internal/cli", "TestUnitOpsDefaultRouteRPCParity"),
    ("internal/cli", "TestUnitOpsDefaultRouteFailsClosed"),
    ("internal/cli", "TestCompletionOffline"),
    ("internal/cli", "TestSessionResolve"),
    *(("internal/cli", f"{test}/{shell}")
      for test in ("TestCompletionNative", "TestSessionProfiles")
      for shell in ("bash", "zsh")),
    ("internal/cli", "TestRunStartupLatencySC005"),
    ("internal/store", "TestV2UnitStore*"),
    ("internal/core", "TestV2UnitCoreWS*"),
    ("internal/sub", "TestV2UnitSub*"),
    ("internal/meter", "TestV2UnitMeter*"),
    ("internal/meter", "TestV2UnitMeterQuotaSamplingSkew"),
    ("internal/health", "TestV2UnitHealth*"),
    ("internal/notify", "TestV2UnitNotify*"),
    ("internal/daemon", "TestV2ContractRegression*"),
    ("internal/cli", "TestV2ContractRegression*"),
    ("internal/doctor", "TestV3DoctorReport"),
    *(("internal/doctor", f"TestV3DoctorReport/{case}") for case in DOCTOR_REPORT_CASES),
    ("internal/cli", "TestV2UnitCLIFallbackCausesMatrix"),
    ("internal/cli", "TestV3DoctorFixtures"),
    ("internal/store", "TestV3DoctorLock"),
    ("internal/cli", "TestV3DoctorRouteReader"),
    ("internal/cli", "TestV3DoctorRead"),
    ("internal/doctor", "TestV3DoctorInventory"),
    ("internal/cli", "TestV3ContractDoctorEntry"),
    ("internal/cli", "TestV3DoctorGuards"),
    ("internal/cli", "TestV3StartupProfiles"),
    ("internal/cli", "TestV3DoctorProfiles"),
    ("internal/cli", "TestV3AgentLaunch"),
    ("internal/envfmt", "TestV3AgentAssignments"),
    ("internal/cli", "TestV3DoctorActions"),
    ("internal/doctor", "TestV3DoctorSelfCheck"),
    ("internal/doctor", "TestV3DoctorObserve"),
    ("internal/doctor", "TestV3DoctorProbe"),
    ("internal/daemon", "TestV3ContractControl"),
    ("internal/cli", "TestV3DoctorSecurity"),
)

# Linux-only Tier 1 groups (pidfd/procfs + Linux-specific maintenance and historical telemetry checks).
TIER1_LINUX_ONLY = (
    ("internal/platform", "TestUnitPlatformPidfdAndDeletedExecutable"),
    ("internal/platform", "TestV2UnitPlatformProc*"),
    ("internal/platform", "TestV3DoctorSocket"),
    ("internal/meter", "TestV4Events*"),
    ("internal/notify", "TestV4Events*"),
    # Linux SSH/operations checks. Keep each independent failure path visible.
    ("internal/cli", "TestDepsCLI"),
    ("internal/daemon", "TestDepsCheckHandler"),
    ("internal/deps", "TestDepsOfflineScenarios"),
    ("internal/deps", "TestDepsReadOnlyPrecedence"),
    ("internal/deps", "TestDepsDryRunRefusalAndConcurrency"),
    ("internal/deps", "TestDepsBoundedStageAndInterruption"),
    ("internal/deps", "TestDepsPinnedCatalog"),
    ("internal/deps", "TestDepsUnsafeDirectoriesAndArchives"),
    ("internal/deps", "TestDepsStrictSelection"),
    ("internal/cli", "TestSSHSetupAndConfig"),
    ("internal/cli", "TestSSHSetupShellGuards"),
    ("internal/cli", "TestSSHUserUnit"),
    ("internal/cli", "TestSSHUserDirectories"),
    ("internal/cli", "TestSSHHelpAndSupportPrivacy"),
    ("internal/readiness", "TestSSHLocalEvidence"),
    ("internal/readiness", "TestSSHCompiledRuleTargets"),
    ("internal/daemon", "TestRuntimeHistoryBoundedAndDistinct"),
    ("internal/daemon", "TestRestoreRetainsBreakers"),
    ("internal/daemon", "TestHistoryRestoreFailureKeepsThePriorLKG"),
    ("internal/daemon", "TestHistoryAndStartupSchema"),
    ("internal/daemon", "TestNotifyReplayControlAndStatus"),
    ("internal/notify", "TestReplayOpenHealthDedupAndRepair"),
    ("internal/notify", "TestReplayOpenConcurrentQueueLimit"),
    ("internal/notify", "TestReplayOpenRechecksExpiryAfterWriterWait"),
    ("internal/notify", "TestReplayAfterBreakerResetAndRestore"),
    ("internal/cli", "TestTelemetryMaintenanceCLI"),
    ("internal/cli", "TestSSHDoctorStrictOffline"),
    ("internal/cli", "TestSSHSetupCancelBlockedInput"),
    ("internal/cli", "TestSSHDiagnosticsInvalidHome"),
    ("internal/cli", "TestSSHManualRemovesEmptyStartup"),
    ("internal/cli", "TestSSHUserFileGuards"),
    ("internal/daemon", "TestStartupClassifiesLiveTelemetryCorruption"),
    ("internal/daemon", "TestColdRestoreLaunchLimit"),
    ("internal/daemon", "TestAutomaticRollbackHonorsNewBreaker"),
    ("internal/daemon", "TestHistoryFailureDoesNotReviveRetiredSubscription"),
    ("internal/daemon", "TestHistoryRestoreRechecksBreakers"),
    ("internal/daemon", "TestSSHReadinessSelectorChain"),
    ("internal/daemon", "TestSSHReadinessAfterLostSelectorReply"),
    ("internal/meter", "TestOfflineMaintenanceRestore"),
    ("internal/meter", "TestOfflineMaintenanceOwnershipAndSidecars"),
    ("internal/meter", "TestMaintenanceRejectsUnaccountedBreaker"),
    ("internal/meter", "TestMaintenancePreservesRecoverySourceOnEmptyWAL"),
    ("internal/meter", "TestMaintenanceProtectsFutureLiveSchema"),
    ("internal/meter", "TestMaintenancePublicationTime"),
    ("internal/meter", "TestMaintenanceMetadataErrorRedacted"),
    ("internal/meter", "TestMaintenanceBackupChecksAllBreakerEvidence"),
    ("internal/meter", "TestMaintenanceBackupProtectsNewerDeliveryEvidence"),
)

# Darwin equivalent Tier 1 groups replacing Linux-only pidfd/procfs checks.
TIER1_DARWIN_ONLY = (
    ("internal/platform", "TestDarwinNative*"),
    ("internal/store", "TestDarwinNative*"),
    ("internal/core", "TestDarwinNative*"),
    ("internal/cli", "TestDepsCLI"),
    ("internal/daemon", "TestDepsCheckHandler"),
    ("internal/deps", "TestDepsOfflineScenarios"),
    ("internal/deps", "TestDepsReadOnlyPrecedence"),
    ("internal/deps", "TestDepsDryRunRefusalAndConcurrency"),
    ("internal/deps", "TestDepsBoundedStageAndInterruption"),
    ("internal/deps", "TestDepsPinnedCatalog"),
    ("internal/deps", "TestDepsUnsafeDirectoriesAndArchives"),
    ("internal/deps", "TestDepsStrictSelection"),
    ("internal/meter", "TestOfflineMaintenanceRestore"),
    ("internal/meter", "TestOfflineMaintenanceOwnershipAndSidecars"),
    ("internal/meter", "TestMaintenanceRejectsUnaccountedBreaker"),
    ("internal/meter", "TestMaintenancePreservesRecoverySourceOnEmptyWAL"),
    ("internal/meter", "TestMaintenanceProtectsFutureLiveSchema"),
    ("internal/meter", "TestMaintenancePublicationTime"),
    ("internal/meter", "TestMaintenanceMetadataErrorRedacted"),
    ("internal/meter", "TestMaintenanceBackupChecksAllBreakerEvidence"),
    ("internal/meter", "TestMaintenanceBackupProtectsNewerDeliveryEvidence"),
)

TIER1 = TIER1_COMMON + TIER1_LINUX_ONLY

TIER2_COMMON = (
    ("internal/compiler", "TestMihomoCompilerValidate*"),
    ("internal/cli", "TestTier2ApplyDryRunMihomo*"),
    ("internal/daemon", "TestRingApplyMihomoRollback"),
    ("internal/daemon", "TestUS1MultiRouteIsolationAndFailClosed"),
    ("internal/daemon", "TestUS1StreamUninterruptedOnRouteASwitch"),
    ("internal/daemon", "TestUS1PendingLivePIDWALRequiresAllPortsReleased"),
    ("internal/daemon", "TestUS1LivePortMigrationRollbackRestoresLKG"),
    ("internal/daemon", "TestUS1HotReloadRedactsAdoptedSinkAndRetainsPriorValues"),
    ("internal/daemon", "TestUS1StatusDeadCoreAndCorruptSnapshot"),
    ("internal/daemon", "TestUS2IdempotentApplyAndVerifiedRollback"),
    ("internal/daemon", "TestUS2IdempotentApplyAndVerifiedRollback/12_history_and_startup"),
    ("internal/sub", "TestUS4SubRefreshActiveStream"),
    ("internal/daemon", "TestUS5DailyOperationsAndCancelableDelay"),
    ("internal/daemon", "TestUS5DailyOperationsAndCancelableDelay/default_route_operations"),
    ("internal/daemon", "TestUS6CoreLifecycleAndReAdoption"),
    ("internal/daemon", "TestV2US1MeteringMihomo*"),
    ("internal/daemon", "TestV2US2QuotaLifecycle*"),
    ("internal/daemon", "TestV2US3HealthAndOutageMihomo*"),
    ("internal/daemon", "TestV2US5NotifyDelivery*"),
    ("internal/daemon", "TestV3US2DoctorMihomo"),
    ("internal/daemon", "TestV3US1AgentMihomo"),
)

TIER2_LINUX_ONLY = ()

TIER2 = TIER2_COMMON + TIER2_LINUX_ONLY

TIER2_RING = (
    ("internal/daemon", "TestControlAPIBindAndAuth*"),
    ("internal/daemon", "TestUS1RingReach*"),
    ("internal/daemon", "TestUS2RingSecurity*"),
    ("internal/daemon", "TestUS3RingGateRelay"),
    ("internal/daemon", "TestUS3RingGateRelayTCPService"),
    ("internal/daemon", "TestUS3RingGateRelayInboundServiceWithoutMihomo"),
    ("internal/daemon", "TestRingDoctorL6RealMihomo*"),
    ("internal/daemon", "TestUS5CrossPlatform*"),
)

TIER1_SKIP_HELPERS = (
    "TestRingSecurityParent",
    "TestGoldenCrossModuleUDS",
)

# Linux-only v0.3 transition-process scan tests in internal/ring/migrate_scan_test.go
# call t.Skip("Linux transition process") on Darwin; skip them via -skip on Darwin
# so OS-aware Tier 1 and non-Ring Tier 2 runs finish with 0 unexpected skipped tests.
TIER1_DARWIN_SKIP_LINUX_ONLY = (
    "TestMigrateScanFixtures",
    "TestMigrateScanChoicesAndReceipt",
    "TestMigrateScanConditionalCleanup",
    "TestMigrateScanLiveCoreAndSocket",
    "TestMigrateScanOrphanAndConflict",
    "TestMigrateScanReceiptFields",
)

TIER3_LINUX = (
    ("internal/platform", "TestLinuxNative*"),
    ("internal/platform", "TestSleepWakePreSleepBarrier*"),
    ("internal/daemon", "TestControlAPIBindAndAuth*"),
    ("internal/daemon", "TestUS1RingReach*"),
    ("internal/daemon", "TestUS2RingSecurity*"),
    ("internal/daemon", "TestUS3RingGateRelay"),
    ("internal/daemon", "TestUS3RingGateRelayTCPService"),
    ("internal/daemon", "TestUS3RingGateRelayInboundServiceWithoutMihomo"),
    ("internal/daemon", "TestUS5CrossPlatform*"),
)

TIER3_DARWIN = (
    ("internal/platform", "TestDarwinNative*"),
    ("internal/store", "TestDarwinNative*"),
    ("internal/core", "TestDarwinNative*"),
    ("internal/platform", "TestSleepWakePreSleepBarrier*"),
    ("internal/daemon", "TestControlAPIBindAndAuth*"),
    ("internal/daemon", "TestUS1RingReach*"),
    ("internal/daemon", "TestUS2RingSecurity*"),
    ("internal/daemon", "TestUS3RingGateRelay"),
    ("internal/daemon", "TestUS3RingGateRelayTCPService"),
    ("internal/daemon", "TestUS3RingGateRelayInboundServiceWithoutMihomo"),
    ("internal/daemon", "TestUS5CrossPlatform*"),
)


def default_host_os():
    return "darwin" if sys.platform == "darwin" else "linux"


def compile_name_pattern(names):
    patterns = [
        re.escape(name.rstrip("*")) + (".*" if name.endswith("*") else "")
        for name in sorted(set(names))
    ]
    return re.compile("^(" + "|".join(patterns) + ")$")


def tier2_all_pattern():
    names = {name.partition("/")[0] for _, name in (TIER2 + TIER2_RING)} | set(TIER1_SKIP_HELPERS)
    return compile_name_pattern(names)


def tier1_skip_pattern(target_os):
    names = {name.partition("/")[0] for _, name in (TIER2 + TIER2_RING)} | set(TIER1_SKIP_HELPERS)
    if target_os == "darwin":
        names |= set(TIER1_DARWIN_SKIP_LINUX_ONLY)
    return compile_name_pattern(names)


def tier2_non_ring_skip_pattern(target_os):
    names = {name.partition("/")[0] for _, name in TIER2_RING} | set(TIER1_SKIP_HELPERS)
    if target_os == "darwin":
        names |= set(TIER1_DARWIN_SKIP_LINUX_ONLY)
    return compile_name_pattern(names)


def select_required_groups(mode, target_os):
    tier1 = TIER1_COMMON + (TIER1_DARWIN_ONLY if target_os == "darwin" else TIER1_LINUX_ONLY)
    tier2 = TIER2_COMMON + (() if target_os == "darwin" else TIER2_LINUX_ONLY)
    if mode == "tier1":
        return tier1
    if mode in ("tier2", "full"):
        return tier1 + tier2
    if mode == "tier2-ring":
        return TIER2_RING
    if mode == "tier3-linux":
        return TIER3_LINUX
    if mode == "tier3-darwin":
        return TIER3_DARWIN
    raise ValueError(f"unsupported mode: {mode}")


VALID_ACTIONS = frozenset(
    (
        "start",
        "run",
        "pause",
        "cont",
        "pass",
        "bench",
        "fail",
        "output",
        "skip",
        "build-output",
        "build-fail",
    )
)


def report_error(message):
    # Make the failing test names visible in the public job summary without
    # publishing test output, environment variables, or the raw JSON file.
    if os.environ.get("GITHUB_ACTIONS") == "true":
        escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error::{escaped}", file=sys.stderr)
    else:
        print(f"ERROR: {message}", file=sys.stderr)


# Test output may contain private paths, response bodies and credentials. Only
# retain the source prefix of Go testing diagnostics from a local test file.
TEST_LOCATION = re.compile(r"^[ \t]+([A-Za-z0-9_]{1,200}_test\.go):([1-9][0-9]{0,6}):")
ROOT = Path(__file__).resolve().parents[1]


def diagnostic_location(package, output):
    if not isinstance(package, str) or not isinstance(output, str):
        return None
    match = TEST_LOCATION.match(output)
    if not match or not package.startswith(MODULE + "/"):
        return None
    relative = package[len(MODULE) + 1:]
    if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", relative):
        return None
    name, line = match.groups()
    if (ROOT / relative / name).is_file():
        return f"{name}:{line}"
    return None


def read_events(path, errors):
    try:
        with path.open("rb") as evidence:
            for raw_bytes in evidence:
                try:
                    raw = raw_bytes.decode("utf-8").strip()
                    if raw:
                        yield json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    yield None
    except OSError as error:
        errors.append(str(error))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="With --mode, provide one or more Go test JSON paths.",
    )
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument(
        "--mode",
        choices=("tier1", "tier2", "full", "tier2-ring", "tier3-linux", "tier3-darwin"),
    )
    operation.add_argument("--tier2-pattern", action="store_true",
                           help="print the Go test -skip pattern for Tier 1 runs")
    operation.add_argument("--tier2-non-ring-skip-pattern", action="store_true",
                           help="print the Go test -skip pattern for non-Ring Tier 2 runs without RING_GOMODCACHE")
    parser.add_argument("--os", dest="target_os", choices=("linux", "darwin"), default=default_host_os())
    parser.add_argument("--rc", type=int, default=0)
    # Pattern queries need no evidence paths, while validation requires at least one.
    operation_args, _ = parser.parse_known_args()
    parser.add_argument("json_paths", type=Path, nargs="+" if operation_args.mode else "*")
    args = parser.parse_args()

    tier2_pattern = tier2_all_pattern()
    if args.tier2_pattern:
        print(tier1_skip_pattern(args.target_os).pattern)
        return 0
    if args.tier2_non_ring_skip_pattern:
        print(tier2_non_ring_skip_pattern(args.target_os).pattern)
        return 0

    required = select_required_groups(args.mode, args.target_os)
    groups = []
    for package, name in required:
        suffix = "[^/]*" if name.endswith("*") else ""
        pattern = re.compile(re.escape(name.rstrip("*")) + suffix)
        groups.append((f"{MODULE}/{package}", f"{package}:{name}", pattern))
    passes = Counter()
    skips = Counter()
    package_failures = []
    all_failures = []
    all_skips = []
    unexpected_tier2 = set()
    invalid_lines = 0
    failure_status = args.rc if 1 <= args.rc <= 255 else 1
    errors = []
    if args.rc != 0:
        errors.append(f"go test exited with status {args.rc}")

    for path in args.json_paths:
        locations = {}
        started_packages = Counter()
        running_tests = Counter()
        for event in read_events(path, errors):
            if not isinstance(event, dict):
                invalid_lines += 1
                continue

            action = event.get("Action")
            if not isinstance(action, str) or action not in VALID_ACTIONS:
                invalid_lines += 1
                continue
            if "Elapsed" in event:
                elapsed = event["Elapsed"]
                if not isinstance(elapsed, (int, float)) or isinstance(elapsed, bool):
                    invalid_lines += 1
                    continue
            if "Time" in event and not isinstance(event["Time"], str):
                invalid_lines += 1
                continue
            package = event.get("Package", "")
            test = event.get("Test", "")
            if not isinstance(package, str) or not isinstance(test, str):
                invalid_lines += 1
                continue
            if action in ("build-output", "build-fail"):
                import_path = event.get("ImportPath")
                if test or not isinstance(import_path, str) or not import_path:
                    invalid_lines += 1
                elif action == "build-fail":
                    package_failures.append(import_path)
                elif not isinstance(event.get("Output"), str):
                    invalid_lines += 1
                continue
            if not package:
                invalid_lines += 1
                continue
            if action == "start":
                if test:
                    invalid_lines += 1
                else:
                    started_packages[package] += 1
                continue
            if action == "output" and not isinstance(event.get("Output"), str):
                invalid_lines += 1
                continue
            if action in ("run", "pause", "cont", "bench") and not test:
                invalid_lines += 1
                continue
            top_level = test.partition("/")[0]
            if (
                args.mode == "tier1"
                and test
                and tier2_pattern.fullmatch(top_level)
            ):
                unexpected_tier2.add(f"{package}:{test}")
            if action == "output":
                location = diagnostic_location(package, event["Output"])
                if location and test:
                    recent = locations.setdefault((package, test), [])
                    if location not in recent:
                        recent.append(location)
                        del recent[:-5]
                continue
            if action == "run":
                running_tests[(package, test)] += 1
            if action not in ("pass", "fail", "skip"):
                continue
            if not test:
                if started_packages[package] > 0:
                    started_packages[package] -= 1
                if action == "fail":
                    package_failures.append(package)
                continue
            if running_tests[(package, test)] > 0:
                running_tests[(package, test)] -= 1
            recent = locations.pop((package, test), [])
            if action == "fail":
                suffix = " (diagnostics at " + ", ".join(recent) + ")" if recent else ""
                all_failures.append(f"{package}:{test}{suffix}")
                continue
            if action == "skip":
                all_skips.append(f"{package}:{test}")

            for required_package, label, pattern in groups:
                if package != required_package:
                    continue
                if action == "skip":
                    if pattern.fullmatch(test) or pattern.fullmatch(top_level):
                        skips[label] += 1
                elif pattern.fullmatch(test):
                    passes[label] += 1
        incomplete_tests = sorted(key for key, count in running_tests.items() if count > 0)
        if incomplete_tests:
            incomplete = ", ".join(f"{package}:{test}" for package, test in incomplete_tests[:20])
            errors.append("incomplete/truncated test runs: " + incomplete)
        incomplete_packages = sorted(key for key, count in started_packages.items() if count > 0)
        if incomplete_packages:
            incomplete = ", ".join(incomplete_packages[:20])
            errors.append(f"incomplete/truncated package runs: {incomplete} ({path.name})")

    if invalid_lines:
        errors.append(f"invalid Go test JSON lines: {invalid_lines}")
    if package_failures:
        errors.append("failed packages: " + ", ".join(package_failures[:20]))
    if all_failures:
        # Show up to 5 failures per failing package so one noisy package cannot
        # crowd out diagnostic file:line locations from other failed packages.
        per_pkg_counts: dict[str, int] = {}
        selected_failures: list[str] = []
        for item in all_failures:
            pkg = item.split(":", 1)[0]
            if per_pkg_counts.get(pkg, 0) < 5:
                per_pkg_counts[pkg] = per_pkg_counts.get(pkg, 0) + 1
                selected_failures.append(item)
        errors.append("failed tests: " + ", ".join(selected_failures[:40]))
    if all_skips:
        errors.append("unexpected skipped tests: " + ", ".join(all_skips[:20]))
    if unexpected_tier2:
        errors.append("unexpected Tier 2 tests in Tier 1 evidence: " + ", ".join(sorted(unexpected_tier2)[:20]))
    for _, label, _ in groups:
        print(f"{label}: pass={passes[label]} skip={skips[label]}")
        if passes[label] == 0:
            errors.append(f"required test group produced 0 passes: {label}")
        if skips[label] > 0:
            errors.append(f"required test group had skips: {label} ({skips[label]})")
    if errors:
        for message in errors:
            report_error(message)
        return failure_status

    if args.mode == "tier1":
        print(f"Tier 1 verified ({len(required)} groups, os={args.target_os}).")
    elif args.mode in ("tier2", "full"):
        print(f"Tier 1 and Tier 2 verified ({len(required)} groups, os={args.target_os}).")
    elif args.mode == "tier2-ring":
        print(f"Tier 2 Ring multi-process verified ({len(required)} groups).")
    elif args.mode in ("tier3-linux", "tier3-darwin"):
        print(f"Tier 3 native verified ({args.mode}, {len(required)} groups).")
    print("Tier 4 (opted-in live Tailnet / external network / real webhooks, HOOPA_LIVE_TESTS=1) unexecuted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
