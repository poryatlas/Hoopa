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
    ("internal/platform", "TestUnitPlatformPidfdAndDeletedExecutable"),
    ("internal/cli", "TestRunStartupLatencySC005"),
    ("internal/store", "TestV2UnitStore*"),
    ("internal/core", "TestV2UnitCoreWS*"),
    ("internal/platform", "TestV2UnitPlatformProc*"),
    ("internal/sub", "TestV2UnitSub*"),
    ("internal/meter", "TestV2UnitMeter*"),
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
)

TIER2 = (
    ("internal/compiler", "TestMihomoCompilerValidate*"),
    ("internal/cli", "TestTier2ApplyDryRunMihomo*"),
    ("internal/daemon", "TestUS1*"),
    ("internal/daemon", "TestUS2*"),
    ("internal/sub", "TestUS4SubRefreshActiveStream"),
    ("internal/daemon", "TestUS5*"),
    ("internal/daemon", "TestUS6CoreLifecycleAndReAdoption"),
    ("internal/daemon", "TestV2US1MeteringMihomo*"),
    ("internal/daemon", "TestV2US2QuotaLifecycle*"),
    ("internal/daemon", "TestV2US3HealthAndOutageMihomo*"),
    ("internal/daemon", "TestV2US5NotifyDelivery*"),
    ("internal/daemon", "TestV3US2DoctorMihomo"),
    ("internal/daemon", "TestV3US1AgentMihomo"),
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=("tier1", "full"))
    parser.add_argument("--rc", type=int, default=0)
    parser.add_argument("json_path", type=Path)
    args = parser.parse_args()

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
    all_skips = []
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
                print(raw_bytes.decode("utf-8", errors="replace").strip(), file=sys.stderr)
                invalid_lines += 1
                continue
            if not raw:
                continue
            try:
                event = json.loads(raw)
            except json.JSONDecodeError:
                event = None
            if not isinstance(event, dict):
                print(raw, file=sys.stderr)
                invalid_lines += 1
                continue

            action = event.get("Action")
            if not isinstance(action, str) or action not in VALID_ACTIONS:
                print(raw, file=sys.stderr)
                invalid_lines += 1
                continue
            if action == "build-fail":
                import_path = event.get("ImportPath") or event.get("Package") or "<build>"
                package_failures.append(str(import_path))
                continue
            if action not in ("pass", "fail", "skip"):
                continue
            package = event.get("Package")
            test = event.get("Test", "")
            if not isinstance(package, str) or not isinstance(test, str):
                print(raw, file=sys.stderr)
                invalid_lines += 1
                continue
            if not test:
                if action == "fail":
                    package_failures.append(package)
                continue
            if action == "fail":
                all_failures.append(f"{package}:{test}")
                continue
            if action == "skip":
                all_skips.append(f"{package}:{test}")

            top_level = test.partition("/")[0]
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
        scope = "Tier 1 verified; Tier 2 (local /bin/mihomo) not run in tier1 mode;"
    else:
        scope = "Tier 1 + Tier 2 (local /bin/mihomo) verified;"
    print(f"{scope} Tier 3 (live external network / real webhooks, HOOPA_LIVE_TESTS=1) unexecuted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
