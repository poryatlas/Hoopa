package ipc

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

var (
	badJSON      = errors.New("invalid_request")
	namePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// encoding/json alone silently accepts duplicate keys, null scalars, missing
// fields and case-insensitive matches. Check the exact schema before decoding.
func decode(data []byte, dst any) bool {
	if !ValidObject(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if !checkValue(d, reflect.TypeOf(dst).Elem(), 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF && json.Unmarshal(data, dst) == nil
}

func checkValue(d *json.Decoder, t reflect.Type, depth int) bool {
	if depth > 32 {
		return false
	}
	v, err := d.Token()
	if err != nil {
		return false
	}
	if v == nil {
		return t == nil || t.Kind() == reflect.Pointer
	}
	if t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch v {
	case json.Delim('{'):
		fields := map[string]reflect.StructField{}
		if t != nil && t.Kind() == reflect.Struct {
			for f := range t.Fields() {
				if !f.IsExported() {
					continue
				}
				fields[strings.Split(f.Tag.Get("json"), ",")[0]] = f
			}
		}
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			key, ok := k.(string)
			if err != nil || !ok || seen[key] {
				return false
			}
			seen[key] = true
			var child reflect.Type
			if t != nil {
				if t.Kind() == reflect.Map {
					child = t.Elem()
				} else {
					f, ok := fields[key]
					if !ok {
						return false
					}
					child = f.Type
				}
			}
			if !checkValue(d, child, depth+1) {
				return false
			}
		}
		for k, f := range fields {
			if !seen[k] && !strings.HasSuffix(f.Tag.Get("json"), ",omitempty") && !strings.HasSuffix(f.Tag.Get("json"), ",omitzero") {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		if t != nil {
			if t.Kind() != reflect.Slice {
				return false
			}
			t = t.Elem()
		}
		for d.More() {
			if !checkValue(d, t, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	}
	return true
}

// ValidObject also protects persisted state against ambiguous JSON encodings.
func ValidObject(data []byte) bool {
	data = bytes.TrimSpace(data)
	return len(data) > 0 && data[0] == '{' && jsontext.Value(data).IsValid()
}

// ValidStableID checks the opaque, case-sensitive device or Tailnet ID.
func ValidStableID(s string) bool {
	if len(s) < 1 || len(s) > 128 || strings.ContainsAny(s, "*?/,\\") {
		return false
	}
	for _, r := range s {
		if r < '!' || r > '~' {
			return false
		}
	}
	return true
}

// ValidNode checks the normalized hostname, optional MagicDNS suffix and transport port.
func ValidNode(v Up) bool {
	if !labelPattern.MatchString(v.Hostname) || v.Port != 0 && v.Port < 1024 {
		return false
	}
	if v.Suffix == "" {
		return true
	}
	name := dnsName(v.Suffix)
	return strings.HasSuffix(name, ".ts.net") && strings.Count(name, ".") == 2
}

func dnsName(s string) string {
	if len(s) > 254 || strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
		return ""
	}
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if len(s) > 253 || s == "localhost" {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if !labelPattern.MatchString(label) {
			return ""
		}
	}
	return s
}
func normalizeIDs(ids *[]string, tags bool) bool {
	if *ids == nil || len(*ids) > 256 {
		return false
	}
	for _, id := range *ids {
		if !ValidStableID(id) || tags && (!strings.HasPrefix(id, "tag:") || !namePattern.MatchString(id[4:])) {
			return false
		}
	}
	slices.Sort(*ids)
	*ids = slices.Compact(*ids)
	return true
}
func (f *SourceFilter) normalize() bool {
	if !normalizeIDs(&f.Peers, false) || !normalizeIDs(&f.Tags, true) {
		return false
	}
	if len(f.Peers)+len(f.Tags) == 0 {
		return f.State == "omitted" || f.State == "empty_deny_all"
	}
	return f.State == "restricted"
}

func normalize(p *Policy) string {
	o, i, r, d := &p.Outbound, &p.Inbound, &p.Relay, &p.Diagnostics
	if !normalizeIDs(&o.Peers, false) || o.Mode != "all_visible" && o.Mode != "allowlist" || o.Mode == "all_visible" && len(o.Peers) > 0 || o.Aliases == nil || len(o.Aliases) > 256 {
		return "invalid_request"
	}
	aliases := map[string]string{}
	for key, id := range o.Aliases {
		k := dnsName(key)
		if k == "" || aliases[k] != "" || !ValidStableID(id) {
			return "invalid_request"
		}
		aliases[k] = id
	}
	o.Aliases = aliases
	if !i.Global.normalize() || i.Denied == nil || slices.Contains(i.Denied, 0) || i.Leases == nil || len(i.Leases) > 64 || !i.Enabled && len(i.Leases) > 0 {
		return "invalid_request"
	}
	slices.Sort(i.Denied)
	i.Denied = slices.Compact(i.Denied)
	slices.SortFunc(i.Leases, func(a, b Lease) int { return strings.Compare(a.ID, b.ID) })
	ports := map[uint16]bool{}
	names, services := map[string]bool{}, map[string]bool{}
	for j, l := range i.Leases {
		if !l.ValidMetadata() || !ValidStableID(l.ID) || l.Revision == 0 || !namePattern.MatchString(l.Name) || l.Listen == 0 || len(l.Sources) != 3 {
			return "invalid_request"
		}
		if j > 0 && i.Leases[j-1].ID == l.ID {
			return "revision_mismatch"
		}
		if names[l.Name] || l.Kind == "service" && services[l.ServiceID] {
			return "revision_mismatch"
		}
		names[l.Name], services[l.ServiceID] = true, true
		if ports[l.Listen] {
			return "port_conflict"
		}
		ports[l.Listen] = true
		for k := range l.Sources {
			if !l.Sources[k].normalize() {
				return "invalid_request"
			}
		}
		if !reflect.DeepEqual(l.Sources[0], i.Global) {
			return "invalid_request"
		}
	}
	for _, l := range i.Leases {
		port, ok := localTarget(l.Target)
		if !ok || ports[port] || slices.Contains(i.Denied, port) {
			return "target_denied"
		}
	}
	if r.Endpoints == nil || len(r.Endpoints) > 16 || r.Enabled && r.Port == nil || r.Port != nil && *r.Port < 1024 || d.Background && !d.Explicit || d.Explicit != (d.Deadline != nil) {
		return "invalid_request"
	}
	for j, v := range r.Endpoints {
		a, err := netip.ParseAddrPort(v)
		if err != nil || a.Port() == 0 || a.Addr().Zone() != "" || !a.Addr().IsGlobalUnicast() {
			return "invalid_request"
		}
		r.Endpoints[j] = netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
	}
	slices.Sort(r.Endpoints)
	r.Endpoints = slices.Compact(r.Endpoints)
	return ""
}

// PolicyHash normalizes in place. UseNumber preserves all uint64 values, and
// map encoding sorts every level by UTF-8 key, including nested lease objects.
func PolicyHash(p *Policy) (string, error) {
	if code := normalize(p); code != "" {
		return "", errors.New(code)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", badJSON
	}
	var value object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&value) != nil {
		return "", badJSON
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(value) != nil || b.Len()-1 > prepareLimit {
		return "", badJSON
	}
	sum := sha256.Sum256(b.Bytes()[:b.Len()-1])
	return encode(sum[:]), nil
}
