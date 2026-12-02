package meter

import (
	"errors"
	"math"
	"math/bits"
)

var ErrCounterOverflow = errors.New("byte counter exceeds int64 capacity")

// Uint64ToInt64Checked converts a uint64 byte counter to non-negative int64.
func Uint64ToInt64Checked(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, ErrCounterOverflow
	}
	return int64(v), nil
}

// AddInt64Checked adds two non-negative int64 values without overflow.
func AddInt64Checked(a, b int64) (int64, error) {
	if a < 0 || b < 0 {
		return 0, ErrCounterOverflow
	}
	if a > math.MaxInt64-b {
		return 0, ErrCounterOverflow
	}
	return a + b, nil
}

// AddUint64Checked adds two uint64 values without overflow.
func AddUint64Checked(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, ErrCounterOverflow
	}
	return a + b, nil
}

// CompareQuotaThreshold compares (used * 100) >= (total * pct) using exact
// overflow-safe 128-bit unsigned integer arithmetic (never float thresholds).
// Requires used >= 0, total >= 0, pct >= 0.
func CompareQuotaThreshold(used, total int64, pct int) bool {
	if used < 0 || total < 0 || pct < 0 {
		return false
	}
	lhsHi, lhsLo := bits.Mul64(uint64(used), 100)
	rhsHi, rhsLo := bits.Mul64(uint64(total), uint64(pct))
	if lhsHi != rhsHi {
		return lhsHi > rhsHi
	}
	return lhsLo >= rhsLo
}

// DisplayUsedPct formats estimated_used_pct rounded to 2 decimal places strictly
// for display (never used for threshold decisions).
func DisplayUsedPct(used, total int64) *float64 {
	if total <= 0 {
		return nil
	}
	pct := math.Round((float64(used)/float64(total))*10000) / 100
	return &pct
}
