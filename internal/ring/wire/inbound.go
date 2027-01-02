package wire

import (
	"regexp"
	"strings"
)

var (
	proofPattern    = regexp.MustCompile("^[a-f0-9]{64}$")
	nodeNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.ts\.net$`)
)

// ValidMetadata checks the v2 ingress discriminator and proof bindings
// before canonicalizing an authorization. A port never selects a protocol.
func (l Lease) ValidMetadata() bool {
	switch l.Kind {
	case "gate":
		if l.ServiceID != "" || l.ServiceRevision != 0 || l.GrantSeq != 0 {
			return false
		}
	case "service":
		if l.ServiceID == "" || len(l.ServiceID) > 128 || strings.ContainsAny(l.ServiceID, "*?/,\\") ||
			strings.IndexFunc(l.ServiceID, func(r rune) bool { return r < '!' || r > '~' }) >= 0 ||
			l.ServiceRevision == 0 || l.GrantSeq == 0 || l.GrantSeq != l.LeaseRevision {
			return false
		}
	default:
		return false
	}
	if l.Kind == "service" || l.Protocol == "https" {
		if !proofPattern.MatchString(l.TargetProof) {
			return false
		}
	} else if l.TargetProof != "" {
		return false
	}
	return l.Protocol == "tcp" && l.FQDN == "" || l.Protocol == "https" && nodeNamePattern.MatchString(l.FQDN)
}
