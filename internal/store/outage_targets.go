package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	ReasonLoopbackTargetsNotAllowed = "loopback_targets_not_allowed"
	ReasonInsufficientOutageTargets = "insufficient_outage_targets"
	ReasonDuplicateOutageTarget     = "duplicate_outage_target"
	ReasonInvalidOutageTarget       = "invalid_outage_target"
)

// OutageTargetError wraps ErrValidation with a typed wire details.reason.
type OutageTargetError struct {
	Reason  string
	Message string
}

func (e *OutageTargetError) Error() string {
	return fmt.Sprintf("%s: %s", ErrValidation, e.Message)
}

func (e *OutageTargetError) Unwrap() error { return ErrValidation }

// IsLoopbackOrUnspecifiedAddr reports whether addr (unmapping IPv4-in-IPv6) is
// loopback (127.0.0.0/8, ::1) or unspecified (0.0.0.0, ::).
func IsLoopbackOrUnspecifiedAddr(addr netip.Addr) bool {
	u := addr.Unmap()
	return u.IsLoopback() || u.IsUnspecified()
}

// IsLoopbackHost reports whether host is a literal loopback hostname or IP.
func IsLoopbackHost(host string) bool {
	norm := normalizeTargetHost(host)
	if norm == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(norm); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func normalizeTargetHost(host string) string {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if addr, err := netip.ParseAddr(norm); err == nil {
		return addr.Unmap().String()
	}
	return norm
}

// IndependenceKey validates one outage target URL and returns its canonical
// target-independence key shared by config validation, manual checks, and
// scheduled outage rounds.
//
// Non-loopback targets key on normalized_host (scheme- and port-agnostic).
// Loopback targets are rejected unless allowLoopback is true, in which case
// they key on scheme-agnostic (normalized_host, effective_port).
func IndependenceKey(rawURL string, allowLoopback bool) (key string, isLoopback bool, err error) {
	if strings.ContainsAny(rawURL, " \t\r\n") {
		return "", false, &OutageTargetError{
			Reason:  ReasonInvalidOutageTarget,
			Message: "health.outage.targets must contain valid HTTP or HTTPS URLs without whitespace",
		}
	}
	u := parseHTTPURL(rawURL)
	if u == nil || u.User != nil {
		return "", false, &OutageTargetError{
			Reason:  ReasonInvalidOutageTarget,
			Message: "health.outage.targets must contain valid HTTP or HTTPS URLs without userinfo",
		}
	}
	normHost := normalizeTargetHost(u.Hostname())
	if normHost == "" {
		return "", false, &OutageTargetError{
			Reason:  ReasonInvalidOutageTarget,
			Message: "health.outage.targets must contain a non-empty host",
		}
	}
	if addr, parseErr := netip.ParseAddr(normHost); parseErr == nil {
		if addr.Unmap().IsUnspecified() {
			return "", false, &OutageTargetError{
				Reason:  ReasonInvalidOutageTarget,
				Message: "health.outage.targets must not use an unspecified IP address",
			}
		}
		if addr.Unmap().IsLoopback() {
			isLoopback = true
		}
	} else if normHost == "localhost" {
		isLoopback = true
	}

	if isLoopback {
		if !allowLoopback {
			return "", true, &OutageTargetError{
				Reason:  ReasonLoopbackTargetsNotAllowed,
				Message: "loopback outage targets require health.outage.allow_loopback_targets: true",
			}
		}
		port, err := effectiveURLPort(u)
		if err != nil {
			return "", true, &OutageTargetError{
				Reason:  ReasonInvalidOutageTarget,
				Message: "health.outage.targets contains an invalid port",
			}
		}
		return fmt.Sprintf("loopback:%s:%d", normHost, port), true, nil
	}
	return "host:" + normHost, false, nil
}

func effectiveURLPort(u *url.URL) (uint16, error) {
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("invalid port")
		}
		return uint16(n), nil
	}
	if u.Scheme == "https" {
		return 443, nil
	}
	return 80, nil
}

// ValidateOutageTargets validates a list of outage targets using the canonical
// IndependenceKey rule, rejecting duplicates and optionally requiring >= 2
// pairwise-distinct qualifying targets.
func ValidateOutageTargets(targets []string, allowLoopback, requireMinTwo bool) ([]string, error) {
	keys := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, raw := range targets {
		key, _, err := IndependenceKey(raw, allowLoopback)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, &OutageTargetError{
				Reason:  ReasonDuplicateOutageTarget,
				Message: "health.outage.targets must have pairwise-distinct independent targets",
			}
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	if requireMinTwo && len(keys) < 2 {
		return nil, &OutageTargetError{
			Reason:  ReasonInsufficientOutageTargets,
			Message: "at least 2 independent outage targets are required",
		}
	}
	return keys, nil
}

// OutageTargetsDigest returns a canonical SHA-256 digest of the sorted outage
// target list and loopback policy for outage epoch identity.
func OutageTargetsDigest(targets []string, allowLoopback bool) string {
	sorted := slices.Clone(targets)
	slices.Sort(sorted)
	h := sha256.New()
	if allowLoopback {
		h.Write([]byte("loopback=1\n"))
	} else {
		h.Write([]byte("loopback=0\n"))
	}
	for _, t := range sorted {
		h.Write([]byte(t))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
