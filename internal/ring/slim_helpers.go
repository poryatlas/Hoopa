package ring

import (
	"time"

	"github.com/poryatlas/hoopa/internal/ring/wire"
	"github.com/poryatlas/hoopa/internal/store"
)

//go:noinline
func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

//go:noinline
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

//go:noinline
func containsString(s []string, target string) bool {
	return indexString(s, target) >= 0
}

//go:noinline
func indexString(s []string, target string) int {
	for i := range s {
		if s[i] == target {
			return i
		}
	}
	return -1
}

//go:noinline
func compactStrings(s []string) []string {
	if len(s) < 2 {
		return s
	}
	k := 1
	for i := 1; i < len(s); i++ {
		if s[i] != s[i-1] {
			s[k] = s[i]
			k++
		}
	}
	clear(s[k:])
	return s[:k]
}

//go:noinline
func cloneUint16s(in []uint16) []uint16 {
	if in == nil {
		return nil
	}
	out := make([]uint16, len(in))
	copy(out, in)
	return out
}

//go:noinline
func equalUint16s(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

//go:noinline
func containsUint16(s []uint16, target uint16) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}

//go:noinline
func cloneDurations(in []time.Duration) []time.Duration {
	if in == nil {
		return nil
	}
	out := make([]time.Duration, len(in))
	copy(out, in)
	return out
}

//go:noinline
func cloneLeases(in []wire.Lease) []wire.Lease {
	if in == nil {
		return nil
	}
	out := make([]wire.Lease, len(in))
	copy(out, in)
	return out
}

//go:noinline
func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

//go:noinline
func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		v2, ok := b[k]
		if !ok || v != v2 {
			return false
		}
	}
	return true
}

//go:noinline
func cloneUint64Map(in map[string]uint64) map[string]uint64 {
	if in == nil {
		return nil
	}
	out := make(map[string]uint64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

//go:noinline
func cloneGateEntries(in map[string]gateEntry) map[string]gateEntry {
	if in == nil {
		return nil
	}
	out := make(map[string]gateEntry, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

//go:noinline
func cloneApprovals(in map[string]store.RingApproval) map[string]store.RingApproval {
	if in == nil {
		return nil
	}
	out := make(map[string]store.RingApproval, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
