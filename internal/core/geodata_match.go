package core

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/poryatlas/hoopa/internal/store"
)

// MatchGeoSite evaluates whether domain matches the given category inside a
// validated geosite.dat payload without spawning Mihomo.
func MatchGeoSite(data []byte, category, domain string) (bool, error) {
	targetCategory := strings.ToLower(strings.TrimSpace(category))
	targetDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if targetCategory == "" || targetDomain == "" {
		return false, nil
	}
	foundCategory := false
	matched := false
	err := walkProto(data, func(f protoField) error {
		if f.number != 1 {
			return nil
		}
		if f.wire != 2 {
			return errGeoSiteWire
		}
		var entryCategory string
		type domainRule struct {
			kind  uint64
			value string
		}
		var rules []domainRule
		err := walkProto(f.data, func(entry protoField) error {
			switch entry.number {
			case 1:
				if entry.wire != 2 || !utf8.Valid(entry.data) || len(entry.data) == 0 {
					return errGeoSiteWire
				}
				entryCategory = strings.ToLower(string(entry.data))
			case 2:
				if entry.wire != 2 {
					return errGeoSiteWire
				}
				if entryCategory != "" && entryCategory != targetCategory {
					return nil
				}
				var kind uint64
				var value string
				haveValue := false
				if err := walkProto(entry.data, func(df protoField) error {
					switch df.number {
					case 1:
						if df.wire != 0 || df.value > 3 {
							return errGeoSiteWire
						}
						kind = df.value
					case 2:
						if df.wire != 2 || len(df.data) == 0 || !utf8.Valid(df.data) {
							return errGeoSiteWire
						}
						value = string(df.data)
						haveValue = true
					}
					return nil
				}); err != nil || !haveValue {
					return errGeoSiteWire
				}
				rules = append(rules, domainRule{kind: kind, value: value})
			}
			return nil
		})
		if err != nil || entryCategory == "" {
			return errGeoSiteWire
		}
		if entryCategory != targetCategory {
			return nil
		}
		foundCategory = true
		for _, rule := range rules {
			if matchGeoSiteDomainRule(rule.kind, rule.value, targetDomain) {
				matched = true
				break
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s: %v", store.ErrValidation, GeoSiteFile, err)
	}
	if !foundCategory {
		return false, fmt.Errorf("%w: invalid %s: missing category %q", store.ErrValidation, GeoSiteFile, targetCategory)
	}
	return matched, nil
}

func matchGeoSiteDomainRule(kind uint64, value, domain string) bool {
	switch kind {
	case 0: // Plain (substring)
		return strings.Contains(domain, strings.ToLower(value))
	case 1: // Regex
		re, err := regexp.Compile(value)
		return err == nil && re.MatchString(domain)
	case 2: // RootDomain (domain + subdomains)
		suffix := strings.ToLower(strings.Trim(value, "."))
		return suffix != "" && (domain == suffix || strings.HasSuffix(domain, "."+suffix))
	case 3: // Full (exact domain)
		return domain == strings.ToLower(strings.TrimSuffix(value, "."))
	default:
		return false
	}
}

// MatchGeoIP evaluates whether addr resolves to the given country/GeoIP code
// inside a MaxMind DB v2 / MetaCubeX geoip.metadb payload.
func MatchGeoIP(data []byte, code string, addr netip.Addr) (bool, error) {
	want := strings.ToUpper(strings.TrimSpace(code))
	if want == "" || !addr.IsValid() {
		return false, nil
	}
	addr = addr.Unmap()

	const maxMetadata = 128 * 1024
	tail := max(0, len(data)-maxMetadata)
	marker := bytes.LastIndex(data[tail:], []byte(mmdbMarker))
	if marker < 0 {
		return false, fmt.Errorf("%w: invalid %s: MaxMind DB metadata marker is missing", store.ErrValidation, GeoIPFile)
	}
	marker += tail
	meta := newMMDBDecoder(data[marker+len(mmdbMarker):])
	fields, err := meta.metadata()
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s: %v", store.ErrValidation, GeoIPFile, err)
	}
	nodeCount, ipVersion, recordSize := fields["node_count"], fields["ip_version"], fields["record_size"]
	if nodeCount == 0 || (ipVersion != 4 && ipVersion != 6) ||
		(recordSize != 24 && recordSize != 28 && recordSize != 32) || nodeCount >= 1<<recordSize {
		return false, fmt.Errorf("%w: invalid %s: invalid MaxMind DB search tree metadata", store.ErrValidation, GeoIPFile)
	}
	nodeBytes := recordSize / 4
	treeSize := nodeCount * nodeBytes
	if treeSize+16 > uint64(marker) || !bytes.Equal(data[treeSize:treeSize+16], make([]byte, 16)) {
		return false, fmt.Errorf("%w: invalid %s: invalid MaxMind DB search tree size or separator", store.ErrValidation, GeoIPFile)
	}

	var ipBytes []byte
	switch {
	case ipVersion == 4 && addr.Is4():
		v4 := addr.As4()
		ipBytes = v4[:]
	case ipVersion == 4 && addr.Is6():
		return false, nil
	case ipVersion == 6 && addr.Is4():
		// MaxMind DB v2 stores IPv4 networks under ::/96 in IPv6 trees.
		var mapped [16]byte
		v4 := addr.As4()
		copy(mapped[12:], v4[:])
		ipBytes = mapped[:]
	default:
		v6 := addr.As16()
		ipBytes = v6[:]
	}

	tree := data[:treeSize]
	decoder := newMMDBDecoder(data[treeSize+16 : marker])
	var node uint64
	for _, b := range ipBytes {
		for bit := 7; bit >= 0; bit-- {
			if node >= nodeCount {
				break
			}
			record := tree[node*nodeBytes : (node+1)*nodeBytes]
			ptrs := mmdbTreePointers(record)
			node = ptrs[(b>>bit)&1]
		}
		if node >= nodeCount {
			break
		}
	}
	if node == nodeCount {
		return false, nil
	}
	if node < nodeCount+16 || node-nodeCount-16 >= uint64(len(decoder.data)) {
		return false, fmt.Errorf("%w: invalid %s: MaxMind DB search tree pointer is out of bounds", store.ErrValidation, GeoIPFile)
	}
	codes, err := decoder.extractGeoIPCodes(int(node-nodeCount-16), 0)
	if err != nil {
		return false, fmt.Errorf("%w: invalid %s: %v", store.ErrValidation, GeoIPFile, err)
	}
	for _, found := range codes {
		if strings.EqualFold(found, want) {
			return true, nil
		}
	}
	return false, nil
}

func (d *mmdbDecoder) extractGeoIPCodes(at, depth int) ([]string, error) {
	if depth > 64 {
		return nil, errors.New("MaxMind DB data exceeds decode depth")
	}
	f, err := d.header(at)
	if err != nil {
		return nil, err
	}
	switch f.kind {
	case 1: // pointer
		ptr, _, err := d.decodePointer(f)
		if err != nil {
			return nil, err
		}
		return d.extractGeoIPCodes(ptr, depth+1)
	case 2: // UTF-8 string (MetaCubeX metadb shorthand)
		end := f.payload + f.size
		if end > len(d.data) || !utf8.Valid(d.data[f.payload:end]) {
			return nil, errMMDBField
		}
		return []string{string(d.data[f.payload:end])}, nil
	case 11: // array (MetaCubeX metadb multi-code entries)
		var codes []string
		offset := f.payload
		for range f.size {
			child, next, err := d.consume(offset, depth+1)
			if err != nil {
				return nil, err
			}
			if child.kind == 2 {
				codes = append(codes, string(d.data[child.payload:child.payload+child.size]))
			}
			offset = next
		}
		return codes, nil
	case 7: // map (MaxMind GeoIP2 Country / MetaCubeX map)
		var codes []string
		offset := f.payload
		for range f.size {
			keyField, valOffset, err := d.consume(offset, depth+1)
			if err != nil || keyField.kind != 2 {
				return nil, errMMDBField
			}
			key := string(d.data[keyField.payload : keyField.payload+keyField.size])
			valField, next, err := d.consume(valOffset, depth+1)
			if err != nil {
				return nil, err
			}
			switch key {
			case "iso_code":
				if valField.kind == 2 {
					codes = append(codes, string(d.data[valField.payload:valField.payload+valField.size]))
				}
			case "country", "registered_country":
				nested, err := d.extractGeoIPCodes(valOffset, depth+1)
				if err != nil {
					return nil, err
				}
				codes = append(codes, nested...)
			}
			offset = next
		}
		return codes, nil
	default:
		return nil, nil
	}
}

func (d *mmdbDecoder) decodePointer(f mmdbField) (int, int, error) {
	width := (f.size >> 3) + 1
	next := f.payload + width
	if next > len(d.data) {
		return 0, 0, errMMDBField
	}
	ptr := bigEndianNumber(d.data[f.payload:next])
	if width < 4 {
		bases := [...]uint64{0, 2048, 526336}
		ptr += bases[width-1] + uint64(f.size&7)<<(8*width)
	}
	return int(ptr), next, nil
}
