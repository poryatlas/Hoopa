package meter

import (
	"sync"
)

// RingCounterKey identifies a single cumulative counter stream. Scope is
// outbound, peer, gate or relay. Session identifies the lease or relay session
// where applicable. Direction distinguishes tx/rx and each relay direction.
type RingCounterKey struct {
	Scope, Alias, Session, Direction string
}

type RingCounts struct {
	Bytes, Packets, Sessions uint64
}

// RingCounters consumes complete, ordered snapshots from one Ring instance
// at a time. It has no connection to the Mihomo usage or quota accumulators.
// A fresh collector (including after daemon restart) has no known deltas.
type RingCounters struct {
	mu       sync.Mutex
	instance string
	sequence uint64
	last     map[RingCounterKey]RingCounts
}

// Observe returns only known deltas. A missing key in the result is a gap,
// distinct from a measured zero. Omitting a stream drops its baseline.
func (c *RingCounters) Observe(instance string, sequence uint64, sample map[RingCounterKey]RingCounts) map[RingCounterKey]RingCounts {
	c.mu.Lock()
	defer c.mu.Unlock()
	deltas := make(map[RingCounterKey]RingCounts)
	if instance == "" {
		c.last = nil
		return deltas
	}
	if c.last != nil && c.instance == instance {
		if sequence <= c.sequence {
			return deltas // duplicate or stale delivery must not roll the baseline back
		}
		if sequence == c.sequence+1 {
			for key, current := range sample {
				old, ok := c.last[key]
				if !ok || current.Bytes < old.Bytes || current.Packets < old.Packets || current.Sessions < old.Sessions {
					continue
				}
				deltas[key] = RingCounts{Bytes: current.Bytes - old.Bytes, Packets: current.Packets - old.Packets, Sessions: current.Sessions - old.Sessions}
			}
		}
	}
	var cloned map[RingCounterKey]RingCounts
	if sample != nil {
		cloned = make(map[RingCounterKey]RingCounts, len(sample))
		for k, v := range sample {
			cloned[k] = v
		}
	}
	c.instance, c.sequence, c.last = instance, sequence, cloned
	return deltas
}
