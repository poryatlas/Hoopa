package gate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type darwinListener struct {
	pid        int
	uid        uint32
	startSec   int64
	startUsec  int32
	socketAddr uint64
	generation uint64
	exact      bool
}

// resolveDarwinOwner constructs the canonical Darwin loopback listener identity
// and fails closed whenever verifyAccepted is true and acceptedPIDs is empty or
// contains any PID outside the verified listener PID set.
func resolveDarwinOwner(exact, wildcard []darwinListener, verifyAccepted bool, acceptedPIDs map[int]bool) (string, error) {
	chosen := exact
	if len(chosen) == 0 {
		chosen = wildcard
	}
	if len(chosen) == 0 {
		return "", ErrTarget
	}

	uid := chosen[0].uid
	listenerPIDs := make(map[int]bool, len(chosen))
	parts := make([]string, 0, len(chosen))
	for _, item := range chosen {
		if item.uid != uid {
			return "", ErrTarget
		}
		listenerPIDs[item.pid] = true
		parts = append(parts, fmt.Sprintf("%d@%d.%d:%x:%x", item.pid, item.startSec, item.startUsec, item.socketAddr, item.generation))
	}
	if verifyAccepted {
		if len(acceptedPIDs) == 0 {
			return "", ErrTarget
		}
		for apid := range acceptedPIDs {
			if !listenerPIDs[apid] {
				return "", ErrTarget
			}
		}
	}
	slices.Sort(parts)
	parts = slices.Compact(parts)
	return "v1:darwin:uid=" + strconv.FormatUint(uint64(uid), 10) + ":listeners=" + strings.Join(parts, ","), nil
}
