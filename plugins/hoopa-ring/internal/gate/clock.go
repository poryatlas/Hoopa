package gate

import (
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
)

type reading struct {
	at   time.Time
	boot time.Duration
}

func (r reading) trusted(base reading) bool {
	if base.at.IsZero() {
		return true
	}
	mono, wall, boot := r.at.Sub(base.at), r.at.Round(0).Sub(base.at.Round(0)), r.boot-base.boot
	return ipc.TrustedElapsed(wall, mono, boot)
}

// Suspicious time is terminal for this plugin instance. The daemon must
// reconcile after a verified wake and issue fresh grants to a new instance.
func (m *Manager) readLocked() reading {
	now, boot, err := m.clock()
	stamp := reading{now, boot}
	if m.untrusted || err != nil || now.IsZero() || now.UnixMilli() <= 0 || boot < 0 || !stamp.trusted(m.last) || !stamp.trusted(m.first) {
		m.untrusted = true
		fault := err
		if fault == nil {
			fault = ipc.ErrClockUntrusted
		}
		m.reportClockFault(fault)
		return reading{}
	}
	if m.first.at.IsZero() {
		m.first = stamp
	}
	m.last = stamp
	return stamp
}
