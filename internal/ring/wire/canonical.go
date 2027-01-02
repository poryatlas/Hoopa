package wire

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

var (
	ErrInvalidRequest = &IPCError{Code: "invalid_request"}
	ErrPolicyHash     = &IPCError{Code: "policy_hash_mismatch"}
)

func sortedSet[T cmp.Ordered](in []T) []T {
	out := append([]T{}, in...)
	slices.Sort(out)
	return slices.Compact(out)
}

func normalizeFilter(f *SourceFilter) bool {
	f.Peers = sortedSet(f.Peers)
	f.Tags = sortedSet(f.Tags)
	empty := len(f.Peers)+len(f.Tags) == 0
	switch f.State {
	case "omitted", "empty_deny_all":
		return empty
	case "restricted":
		return !empty
	}
	return false
}

// CanonicalPolicyJSON copies mutable sets before sorting. It assumes validated
// directory/identity and endpoint values; no DNS or clock is consulted here.
func CanonicalPolicyJSON(p Policy) ([]byte, error) {
	o, i := &p.Outbound, &p.Inbound
	if o.AllowedPeers == nil || o.Aliases == nil || len(o.Aliases) > 256 ||
		(o.PolicyMode != "all_visible" && o.PolicyMode != "allowlist") ||
		(o.PolicyMode == "all_visible" && len(o.AllowedPeers) > 0) ||
		len(i.ActiveLeases) > 64 || !normalizeFilter(&i.GlobalSourceFilter) {
		return nil, ErrInvalidRequest
	}
	o.AllowedPeers = sortedSet(o.AllowedPeers)
	if len(o.AllowedPeers) > 256 {
		return nil, ErrInvalidRequest
	}
	aliases := make(map[string]string, len(o.Aliases))
	for alias, id := range o.Aliases {
		alias = strings.ToLower(strings.TrimSuffix(alias, "."))
		if alias == "" || alias == "localhost" || id == "" || aliases[alias] != "" {
			return nil, ErrInvalidRequest
		}
		aliases[alias] = id
	}
	o.Aliases = aliases
	i.DeniedTargets = sortedSet(i.DeniedTargets)
	endpoints := make([]string, len(p.Relay.StaticEndpoints))
	for n, v := range p.Relay.StaticEndpoints {
		addr, err := netip.ParseAddrPort(v)
		if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" {
			return nil, ErrInvalidRequest
		}
		endpoints[n] = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()).String()
	}
	p.Relay.StaticEndpoints = sortedSet(endpoints)
	i.ActiveLeases = append([]Lease{}, i.ActiveLeases...)
	sort.Slice(i.ActiveLeases, func(a, b int) bool { return i.ActiveLeases[a].LeaseID < i.ActiveLeases[b].LeaseID })
	for n := range i.ActiveLeases {
		l := &i.ActiveLeases[n]
		if !l.ValidMetadata() || l.LeaseID == "" || n > 0 && l.LeaseID == i.ActiveLeases[n-1].LeaseID {
			return nil, ErrInvalidRequest
		}
		for k := range l.SourceFilters {
			if !normalizeFilter(&l.SourceFilters[k]) {
				return nil, ErrInvalidRequest
			}
		}
		global := l.SourceFilters[0]
		if global.State != i.GlobalSourceFilter.State || !slices.Equal(global.Peers, i.GlobalSourceFilter.Peers) || !slices.Equal(global.Tags, i.GlobalSourceFilter.Tags) {
			return nil, ErrInvalidRequest
		}
	}
	// Project to maps to sort every level by UTF-8 bytes. Keep uint64s
	// as decimal tokens, including revisions above float64's exact range.
	raw, err := jsonv2.Marshal(p)
	if err != nil || len(raw) > MaxPrepareBytes {
		return nil, ErrInvalidRequest
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if len(out) > MaxPrepareBytes {
		return nil, ErrInvalidRequest
	}
	return out, nil
}

// ComputePolicyHash returns the lowercase hex digest for local use.
func ComputePolicyHash(p Policy) (string, error) {
	data, err := CanonicalPolicyJSON(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// PolicyDigest is the unpadded base64url policy_hash used in IPC.
func PolicyDigest(p Policy) (string, error) {
	data, err := CanonicalPolicyJSON(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return encode(sum[:]), nil
}
