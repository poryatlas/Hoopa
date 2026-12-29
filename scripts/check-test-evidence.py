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
TIER1 = (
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
    ("internal/platform", "TestUnitPlatformPidfdAndDeletedExecutable"),
    ("internal/cli", "TestRunStartupLatencySC005"),
    ("internal/store", "TestV2UnitStore*"),
    ("internal/core", "TestV2UnitCoreWS*"),
    ("internal/platform", "TestV2UnitPlatformProc*"),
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
    ("internal/platform", "TestV3DoctorSocket"),
    ("internal/doctor", "TestV3DoctorObserve"),
    ("internal/doctor", "TestV3DoctorProbe"),
    ("internal/daemon", "TestV3ContractControl"),
    ("internal/cli", "TestV3DoctorSecurity"),
    # Keep the V4 groups in sync with the feature quickstart's evidence table.
    ("internal/cli", "TestV4ApplyDryRun*"),
    ("internal/cli", "TestV4Doctor*"),
    ("internal/cli", "TestV4Gate*"),
    ("internal/cli", "TestV4RoutePool*"),
    ("internal/cli", "TestV4Tailscale*"),
    ("internal/compiler", "TestV4Compiler*"),
    ("internal/compiler", "TestV4MihomoOutbound*"),
    ("internal/core", "TestV4MihomoOutbound*"),
    ("internal/daemon", "TestV4Events*"),
    ("internal/daemon", "TestV4GateControlProxy*"),
    ("internal/daemon", "TestV4GateCredentials*"),
    ("internal/daemon", "TestV4GateEventJournal*"),
    ("internal/daemon", "TestV4GateExpiry*"),
    ("internal/daemon", "TestV4GateExternalControlProxy*"),
    ("internal/daemon", "TestV4GateIntegration*"),
    ("internal/daemon", "TestV4GateLogin*"),
    ("internal/daemon", "TestV4GateLogout*"),
    ("internal/daemon", "TestV4GateOpen*"),
    ("internal/daemon", "TestV4GateOutboundSummary*"),
    ("internal/daemon", "TestV4GateProcess*"),
    ("internal/daemon", "TestV4GateRawHTTP*"),
    ("internal/daemon", "TestV4GateRevokes*"),
    ("internal/daemon", "TestV4GateSharedExpiry*"),
    ("internal/daemon", "TestV4GateStatus*"),
    ("internal/daemon", "TestV4GateWarning*"),
    ("internal/daemon", "TestV4Mihomo*"),
    ("internal/daemon", "TestV4TailscaleNodeAttribution"),
    ("internal/doctor", "TestV4Doctor*"),
    ("internal/meter", "TestV4Events*"),
    ("internal/notify", "TestV4Events*"),
    ("internal/store", "TestV4Tailscale*"),
    ("internal/sub", "TestV4Tailscale*"),
    ("internal/tailscale", "TestV4ControlProxy*"),
    ("internal/tailscale", "TestV4Diagnose*"),
    ("internal/tailscale", "TestV4Doctor*"),
    ("internal/tailscale", "TestV4Gate*"),
    ("internal/tailscale", "TestV4HostServe*"),
    ("internal/tailscale", "TestV4ManagedProcess*"),
    ("internal/tailscale", "TestV4SocksGuard*"),
    ("internal/tailscale", "TestV4TailscaleEnv*"),
    ("internal/tailscale", "TestV4UserspaceProcess*"),
    # Phase 11 regressions each need their own pass, even when a prefix above matches.
    ("internal/cli", "TestV4GateCLIOwnershipRecovery"),
    ("internal/cli", "TestV4TailscaleCLIExternalControlProxyAliases"),
    ("internal/daemon", "TestV4GatePreBindRevocationWaitsForValidation"),
    ("internal/daemon", "TestV4GateApplyFencesRemovedRouteWhileHostCleanupFails"),
    ("internal/daemon", "TestV4GateExternalProxyFollowsPublishedManagedAlias"),
    ("internal/daemon", "TestV4GateRevokesExternalAliasExposureBeforeProxyUse"),
    ("internal/daemon", "TestV4GateGuardKeepsAppliedPreferencesDuringUnrelatedOpen"),
    ("internal/daemon", "TestV4GateProcessRejectedOwnershipRecoversAfterRepair"),
    ("internal/daemon", "TestV4GateControlProxyRequiresPublishedMixedCandidates"),
    ("internal/daemon", "TestV4GateRevokesLiveRoutesOnCoreOrBreakerLoss"),
    ("internal/daemon", "TestV4GateKnownOwnershipSurvivesRejectedFile"),
    ("internal/daemon", "TestV4GateUnreadableOwnershipFencesApply"),
    ("internal/daemon", "TestV4GateOpenValidatesBeforeReservedCleanup"),
    ("internal/daemon", "TestV4GateOnlyExpiryStopsOnServeFailure"),
    ("internal/daemon", "TestV4GateExpiryDeadlineIncludesConcurrentClose"),
    ("internal/daemon", "TestV4GatePersistentResetSurvivesEphemeralIdentity"),
    ("internal/daemon", "TestV4GateTTLSchedulerDeliversExpiryAndOneWarningRecovery"),
    ("internal/daemon", "TestV4GateExpiryReplaysAfterFailedBootOrInterruptedHandoff"),
    ("internal/daemon", "TestV4GateRouteCleanupRetryKeepsOriginalReason"),
    ("internal/daemon", "TestV4GateExplicitLogoutReportsCleanupFailure"),
    ("internal/daemon", "TestV4GateProcessCleanupFailuresAreReportedOnCloseAndExpiry"),
    ("internal/daemon", "TestV4GateProcessDaemonStopReportsUserspaceCleanupFailures"),
    ("internal/doctor", "TestV4DoctorOfflineManagedGateSocket"),
    *(("internal/daemon", f"TestV4GateRound4/T{task}") for task in range(101, 114)),
    ("internal/daemon", "TestV4GateIntegrationApplyRejectsControlProxyLoop"),
    *(("internal/daemon", f"TestV4GateRound5/T{task}") for task in (114, 115, 117, 118, 119, 120, 121)),
    ("internal/daemon", "TestV4GateApplyDetectsRouteDeletionBeforeWAL"),
    ("internal/daemon", "TestV4GatePinnedRestartRequiresCommittedOutbound"),
    ("internal/daemon", "TestV4GateVerifiesFiftyPublishedListeners"),
    # Linux SSH migration. Keep each independent failure path visible.
    ("internal/cli", "TestDepsCLI"),
    ("internal/daemon", "TestDepsCheckHandler"),
    ("internal/deps", "TestDepsOfflineScenarios"),
    ("internal/deps", "TestDepsReadOnlyPrecedence"),
    ("internal/deps", "TestDepsDryRunRefusalAndConcurrency"),
    ("internal/deps", "TestDepsBoundedStageAndInterruption"),
    ("internal/deps", "TestDepsPinnedCatalog"),
    ("internal/deps", "TestDepsUnsafeDirectoriesAndArchives"),
    ("internal/deps", "TestDepsStrictSelection"),
    ("internal/deps", "TestDepsCheckReadsPairOnce"),
    ("internal/cli", "TestSSHSetupAndConfig"),
    ("internal/cli", "TestSSHSetupShellGuards"),
    ("internal/cli", "TestSSHUserUnit"),
    ("internal/cli", "TestSSHUserDirectories"),
    ("internal/cli", "TestSSHHelpAndSupportPrivacy"),
    ("internal/readiness", "TestSSHLocalEvidence"),
    ("internal/readiness", "TestSSHCompiledRuleTargets"),
    ("internal/daemon", "TestSSHReadinessAfterPublication/tailscale_binary_missing"),
    ("internal/daemon", "TestSSHReadinessAfterPublication/needs_login"),
    ("internal/daemon", "TestRuntimeHistoryBoundedAndDistinct"),
    ("internal/daemon", "TestRestoreRetainsBreakers"),
    ("internal/daemon", "TestHistoryRestoreCannotReviveExpiredHostGate"),
    ("internal/daemon", "TestHistoryRestoreFailureKeepsThePriorLKG"),
    ("internal/daemon", "TestHistoryAndStartupSchema"),
    ("internal/tailscale", "TestRebindRestoredOutboundRequiresVerifiedEquivalent"),
    ("internal/daemon", "TestSSHGateAuditAndReap"),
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
    ("internal/daemon", "TestHistoryRestorePreservesLiteralGate"),
    ("internal/daemon", "TestSSHReadinessSelectorChain"),
    ("internal/daemon", "TestSSHReadinessAfterLostSelectorReply"),
    ("internal/daemon", "TestSSHReadinessPrivateBridge"),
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

TIER2 = (
    ("internal/compiler", "TestMihomoCompilerValidate*"),
    ("internal/cli", "TestTier2ApplyDryRunMihomo*"),
    ("internal/daemon", "TestUS1*"),
    ("internal/daemon", "TestUS2*"),
    ("internal/daemon", "TestUS2IdempotentApplyAndVerifiedRollback/12_history_and_startup"),
    ("internal/sub", "TestUS4SubRefreshActiveStream"),
    ("internal/daemon", "TestUS5*"),
    ("internal/daemon", "TestUS5DailyOperationsAndCancelableDelay/default_route_operations"),
    ("internal/daemon", "TestUS6CoreLifecycleAndReAdoption"),
    ("internal/daemon", "TestV2US1MeteringMihomo*"),
    ("internal/daemon", "TestV2US2QuotaLifecycle*"),
    ("internal/daemon", "TestV2US3HealthAndOutageMihomo*"),
    ("internal/daemon", "TestV2US5NotifyDelivery*"),
    ("internal/daemon", "TestV3US2DoctorMihomo"),
    ("internal/daemon", "TestV3US1AgentMihomo"),
    ("internal/daemon", "TestV4Tier2Mihomo*"),
    ("internal/daemon", "TestV4Tier2MihomoGateOwnershipRepair"),
    ("internal/daemon", "TestV4Tier2MihomoGateMixedControlProxy"),
    ("internal/daemon", "TestV4Tier2MihomoGateLiveRouteRevocation"),
    ("internal/daemon", "TestV4Tier2MihomoOccupiedUserspaceOutbound"),
    ("internal/daemon", "TestV4Tier2MihomoLogoutSuppressesPendingApply"),
    ("internal/daemon", "TestV4Tier2MihomoTailscaleValidation/userspace_socks5_and_coexistence_direct_rules"),
    ("internal/daemon", "TestV4Tier2MihomoTailscaleValidation/native_outbounds_safe_paths_and_dns"),
)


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--mode", choices=("tier1", "full"))
    operation.add_argument("--tier2-pattern", action="store_true",
                           help="print the Go test pattern for Tier 2 top-level tests")
    parser.add_argument("--rc", type=int, default=0)
    parser.add_argument("json_path", type=Path, nargs="?")
    args = parser.parse_args()

    tier2_names = {name.partition("/")[0] for _, name in TIER2}
    tier2_patterns = [
        re.escape(name.rstrip("*")) + (".*" if name.endswith("*") else "")
        for name in sorted(tier2_names)
    ]
    tier2_pattern = re.compile("^(" + "|".join(tier2_patterns) + ")$")
    if args.tier2_pattern:
        print(tier2_pattern.pattern)
        return 0
    if args.json_path is None:
        parser.error("json_path is required with --mode")

    required = TIER1 + TIER2 if args.mode == "full" else TIER1
    groups = []
    for package, name in required:
        suffix = "[^/]*" if name.endswith("*") else ""
        pattern = re.compile(re.escape(name.rstrip("*")) + suffix)
        groups.append((f"{MODULE}/{package}", f"{package}:{name}", pattern))
    passes = Counter()
    skips = Counter()
    package_failures = []
    all_failures = []
    locations = {}
    all_skips = []
    unexpected_tier2 = []
    invalid_lines = 0
    failure_status = args.rc if 1 <= args.rc <= 255 else 1
    errors = []
    if args.rc != 0:
        errors.append(f"go test exited with status {args.rc}")

    try:
        evidence = args.json_path.open("rb")
    except OSError as error:
        for message in errors + [str(error)]:
            report_error(message)
        return failure_status

    with evidence:
        for raw_bytes in evidence:
            try:
                raw = raw_bytes.decode("utf-8").strip()
            except UnicodeDecodeError:
                invalid_lines += 1
                continue
            if not raw:
                continue
            try:
                event = json.loads(raw)
            except json.JSONDecodeError:
                event = None
            if not isinstance(event, dict):
                invalid_lines += 1
                continue

            action = event.get("Action")
            if not isinstance(action, str) or action not in VALID_ACTIONS:
                invalid_lines += 1
                continue
            if action == "build-fail":
                import_path = event.get("ImportPath") or event.get("Package") or "<build>"
                package_failures.append(str(import_path))
                continue
            if action == "output":
                package, test = event.get("Package"), event.get("Test")
                location = diagnostic_location(package, event.get("Output"))
                if location and isinstance(test, str) and test:
                    recent = locations.setdefault((package, test), [])
                    if location not in recent:
                        recent.append(location)
                        del recent[:-5]
                continue
            if action not in ("pass", "fail", "skip"):
                continue
            package = event.get("Package")
            test = event.get("Test", "")
            if not isinstance(package, str) or not isinstance(test, str):
                invalid_lines += 1
                continue
            if not test:
                if action == "fail":
                    package_failures.append(package)
                continue
            recent = locations.pop((package, test), [])
            if action == "fail":
                suffix = " (diagnostics at " + ", ".join(recent) + ")" if recent else ""
                all_failures.append(f"{package}:{test}{suffix}")
                continue
            if action == "skip":
                all_skips.append(f"{package}:{test}")

            top_level = test.partition("/")[0]
            if (
                args.mode == "tier1" and action == "pass"
                and test == top_level and tier2_pattern.fullmatch(test)
            ):
                unexpected_tier2.append(f"{package}:{test}")
            for required_package, label, pattern in groups:
                if package != required_package:
                    continue
                if action == "skip":
                    if pattern.fullmatch(test) or pattern.fullmatch(top_level):
                        skips[label] += 1
                elif pattern.fullmatch(test):
                    passes[label] += 1

    if invalid_lines:
        errors.append(f"invalid Go test JSON lines: {invalid_lines}")
    if package_failures:
        errors.append("failed packages: " + ", ".join(package_failures[:20]))
    if all_failures:
        errors.append("failed tests: " + ", ".join(all_failures[:20]))
    if all_skips:
        errors.append("unexpected skipped tests: " + ", ".join(all_skips[:20]))
    if unexpected_tier2:
        errors.append("unexpected Tier 2 tests in Tier 1 evidence: " + ", ".join(unexpected_tier2[:20]))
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
        print(f"Tier 1 verified ({len(TIER1)} groups).")
    else:
        print(f"Tier 1 and Tier 2 verified ({len(TIER1)} + {len(TIER2)} groups).")
    print("Tier 3 (live external network / real webhooks, HOOPA_LIVE_TESTS=1) unexecuted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
