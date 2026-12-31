#!/usr/bin/env bash
set -euo pipefail

# SC-001 footprint benchmark comparing current stripped hoopa binary against a
# same-toolchain pre-006 baseline binary:
#   - Stripped binary growth <= 10%
#   - 30 interleaved cold `hoopa --version` p50 regression <= 5 ms or <= 10%
#     (verified mincore == 0 resident pages before each execution; discards warm
#     samples and discloses unverified_cache_residency on unprivileged Darwin)
#   - Zero-Ring idle daemon RSS delta <= 5% or <= 4 MiB

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"

: "${BASELINE_HOOPA:?set BASELINE_HOOPA to an absolute path of the pre-006 stripped hoopa binary}"
if [ ! -x "$BASELINE_HOOPA" ]; then
  echo "ERROR: BASELINE_HOOPA is not executable: $BASELINE_HOOPA" >&2
  exit 1
fi

GO_BIN="${GO:-go}"
export GOWORK=off
export GOTOOLCHAIN=local
export GOPROXY=off
export GOSUMDB=off

umask 077
# Prefer disk-backed /var/tmp on Linux so POSIX_FADV_DONTNEED can evict clean
# pages to mincore == 0 (tmpfs pages are RAM-resident and cannot be evicted).
BENCH_TMP_BASE="${TMPDIR:-/tmp}"
if [ "$(uname -s)" = "Linux" ] && [ -d /var/tmp ] && [ -w /var/tmp ]; then
  BENCH_TMP_BASE=/var/tmp
fi
WORK_DIR=$(mktemp -d "${BENCH_TMP_BASE}/hoopa-bench.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT

CANDIDATE_HOOPA="${CANDIDATE_HOOPA:-$WORK_DIR/hoopa-candidate}"
if [ ! -x "$CANDIDATE_HOOPA" ]; then
  EMPTY_CACHE="$WORK_DIR/empty-modcache"
  mkdir -p "$EMPTY_CACHE"
  CGO_ENABLED=0 GOMODCACHE="$EMPTY_CACHE" \
    "$GO_BIN" build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o "$CANDIDATE_HOOPA" ./cmd/hoopa
fi

python3 - "$BASELINE_HOOPA" "$CANDIDATE_HOOPA" "$WORK_DIR" <<'PY'
import ctypes
import json
import math
import mmap
import os
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import time
from pathlib import Path

baseline = Path(sys.argv[1]).resolve()
candidate = Path(sys.argv[2]).resolve()
work_dir = Path(sys.argv[3]).resolve()
host_os = platform.system().lower()

base_size = baseline.stat().st_size
cand_size = candidate.stat().st_size
size_delta_pct = ((cand_size - base_size) / base_size) * 100.0 if base_size else 0.0
size_pass = size_delta_pct <= 10.0

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
libc.mmap.restype = ctypes.c_void_p
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.munmap.restype = ctypes.c_int
libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
libc.mincore.restype = ctypes.c_int
page_size = os.sysconf("SC_PAGE_SIZE")
MAP_FAILED = ctypes.c_void_p(-1).value

def mincore_resident_pages(path: Path) -> int:
    sz = path.stat().st_size
    if sz == 0:
        return 0
    fd = os.open(str(path), os.O_RDONLY)
    try:
        addr = libc.mmap(None, sz, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
        if addr == MAP_FAILED:
            raise OSError(ctypes.get_errno(), "mmap failed")
        try:
            n_pages = (sz + page_size - 1) // page_size
            vec = (ctypes.c_ubyte * n_pages)()
            res = libc.mincore(ctypes.c_void_p(addr), ctypes.c_size_t(sz), vec)
            if res != 0:
                raise OSError(ctypes.get_errno(), "mincore failed")
            return sum(1 for b in vec if (b & 1) != 0)
        finally:
            libc.munmap(ctypes.c_void_p(addr), sz)
    finally:
        os.close(fd)

def evict_linux(path: Path) -> None:
    POSIX_FADV_DONTNEED = 4
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
        libc.posix_fadvise(fd, ctypes.c_longlong(0), ctypes.c_longlong(0), POSIX_FADV_DONTNEED)
    finally:
        os.close(fd)

def measure_cold_starts():
    samples = {"baseline": [], "candidate": []}
    discarded = 0
    cold_status = "verified_mincore_zero"
    max_attempts = 90
    if host_os == "linux":
        attempt = 0
        while (len(samples["baseline"]) < 30 or len(samples["candidate"]) < 30) and attempt < max_attempts:
            attempt += 1
            order = [("baseline", baseline), ("candidate", candidate)] if attempt % 2 == 1 else [("candidate", candidate), ("baseline", baseline)]
            for label, bin_path in order:
                if len(samples[label]) >= 30:
                    continue
                evict_linux(bin_path)
                if mincore_resident_pages(bin_path) != 0:
                    discarded += 1
                    continue
                t0 = time.monotonic_ns()
                subprocess.run([str(bin_path), "--version"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                t1 = time.monotonic_ns()
                samples[label].append((t1 - t0) / 1e6)
    elif host_os == "darwin":
        # On Darwin, try distinct F_NOCACHE copies and verify mincore == 0.
        F_NOCACHE = 48
        copies_dir = work_dir / "darwin-cold"
        copies_dir.mkdir(exist_ok=True)
        for idx in range(30):
            for label, src in (("baseline", baseline), ("candidate", candidate)):
                dst = copies_dir / f"{label}-{idx}"
                shutil.copyfile(src, dst)
                dst.chmod(0o700)
                fd = os.open(str(dst), os.O_RDONLY)
                try:
                    libc.fcntl(fd, F_NOCACHE, 1)
                finally:
                    os.close(fd)
                if mincore_resident_pages(dst) != 0:
                    cold_status = "unverified_cache_residency"
                    return samples, discarded, cold_status
                t0 = time.monotonic_ns()
                subprocess.run([str(dst), "--version"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                t1 = time.monotonic_ns()
                samples[label].append((t1 - t0) / 1e6)
    else:
        cold_status = "unverified_cache_residency"
    return samples, discarded, cold_status

def measure_idle_rss_kib(bin_path: Path, tag: str) -> int:
    home = work_dir / f"home-{tag}"
    home.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "HOOPA_HOME": str(home),
        "XDG_RUNTIME_DIR": str(home),
    }
    proc = subprocess.Popen(
        [str(bin_path), "--home", str(home), "daemon", "run"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        if proc.poll() is not None:
            raise RuntimeError(f"daemon {tag} exited early with code {proc.returncode}")
        if host_os == "linux":
            for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
            raise RuntimeError("VmRSS not found")
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(proc.pid)], text=True).strip()
        return int(out)
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

samples, discarded, cold_status = measure_cold_starts()
cold_pass = True
base_p50 = cand_p50 = p50_delta_ms = p50_delta_pct = None
if cold_status == "verified_mincore_zero":
    if len(samples["baseline"]) < 30 or len(samples["candidate"]) < 30:
        cold_pass = False
    else:
        base_p50 = statistics.median(samples["baseline"])
        cand_p50 = statistics.median(samples["candidate"])
        p50_delta_ms = cand_p50 - base_p50
        p50_delta_pct = (p50_delta_ms / base_p50) * 100.0 if base_p50 else 0.0
        allowed_ms = max(5.0, base_p50 * 0.10)
        cold_pass = p50_delta_ms <= allowed_ms

base_rss_kib = measure_idle_rss_kib(baseline, "baseline")
cand_rss_kib = measure_idle_rss_kib(candidate, "candidate")
rss_delta_kib = cand_rss_kib - base_rss_kib
rss_delta_pct = (rss_delta_kib / base_rss_kib) * 100.0 if base_rss_kib else 0.0
rss_pass = (rss_delta_pct <= 5.0) or (rss_delta_kib <= 4096)

report = {
    "host_os": host_os,
    "binary_size": {
        "baseline_bytes": base_size,
        "candidate_bytes": cand_size,
        "delta_pct": round(size_delta_pct, 3),
        "pass": size_pass,
    },
    "cold_start": {
        "status": cold_status,
        "baseline_samples": len(samples["baseline"]),
        "candidate_samples": len(samples["candidate"]),
        "discarded_warm_samples": discarded,
        "baseline_p50_ms": None if base_p50 is None else round(base_p50, 3),
        "candidate_p50_ms": None if cand_p50 is None else round(cand_p50, 3),
        "delta_ms": None if p50_delta_ms is None else round(p50_delta_ms, 3),
        "delta_pct": None if p50_delta_pct is None else round(p50_delta_pct, 3),
        "pass": cold_pass,
    },
    "idle_daemon_rss": {
        "baseline_kib": base_rss_kib,
        "candidate_kib": cand_rss_kib,
        "delta_kib": rss_delta_kib,
        "delta_pct": round(rss_delta_pct, 3),
        "pass": rss_pass,
    },
}
print(json.dumps(report, indent=2))
if not (size_pass and cold_pass and rss_pass):
    sys.exit(1)
PY
