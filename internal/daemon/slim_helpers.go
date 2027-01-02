package daemon

import (
	"github.com/poryatlas/hoopa/internal/meter"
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
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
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
func cloneActiveRouteStateMap(in map[string]store.ActiveRouteState) map[string]store.ActiveRouteState {
	if in == nil {
		return nil
	}
	out := make(map[string]store.ActiveRouteState, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

//go:noinline
func containsEndpoint(s []store.Endpoint, target store.Endpoint) bool {
	for i := range s {
		if s[i] == target {
			return true
		}
	}
	return false
}

//go:noinline
func equalEndpoints(a, b []store.Endpoint) bool {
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
func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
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
func cloneClosedListeners(in []store.ClosedListener) []store.ClosedListener {
	if in == nil {
		return nil
	}
	out := make([]store.ClosedListener, len(in))
	copy(out, in)
	return out
}

//go:noinline
func cloneRingCounterTotals(in map[meter.RingCounterKey]meter.RingCounts) map[meter.RingCounterKey]meter.RingCounts {
	if in == nil {
		return nil
	}
	out := make(map[meter.RingCounterKey]meter.RingCounts, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
