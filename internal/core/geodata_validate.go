package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/poryatlas/hoopa/internal/store"
)

// ValidateGeoData checks the binary format and the required GeoSite categories.
func ValidateGeoData(file string, data []byte, categories map[string]struct{}) error {
	var err error
	switch file {
	case GeoIPFile:
		err = validateMMDB(data)
	case GeoSiteFile:
		err = validateGeoSite(data, categories)
	default:
		err = errors.New("unsupported GeoData file")
	}
	if err != nil {
		return fmt.Errorf("%w: invalid %s: %v", store.ErrValidation, file, err)
	}
	return nil
}

// GeoSiteList and GeoSite use repeated field 1 and a string field 1,
// respectively. Decode Domain and Attribute messages as well so truncated
// nested data cannot masquerade as a valid category.
func validateGeoSite(data []byte, required map[string]struct{}) error {
	seen := make(map[string]struct{}, len(required)+1)
	err := walkProto(data, func(f protoField) error {
		if f.number != 1 {
			return nil
		}
		if f.wire != 2 {
			return errGeoSiteWire
		}
		var category string
		err := walkProto(f.data, func(entry protoField) error {
			switch entry.number {
			case 1:
				if entry.wire != 2 || !utf8.Valid(entry.data) || len(entry.data) == 0 {
					return errGeoSiteWire
				}
				category = strings.ToLower(string(entry.data))
			case 2:
				if entry.wire != 2 {
					return errGeoSiteWire
				}
				return validateGeoSiteDomain(entry.data)
			}
			return nil
		})
		if err != nil || category == "" {
			return errGeoSiteWire
		}
		if _, needed := required[category]; needed || category == "cn" {
			seen[category] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, found := seen["cn"]; !found {
		return errors.New("missing category \"cn\"")
	}
	categories := make([]string, 0, len(required))
	for category := range required {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	for _, category := range categories {
		if _, found := seen[category]; !found {
			return fmt.Errorf("missing category %q", category)
		}
	}
	return nil
}

func validateGeoSiteDomain(data []byte) error {
	haveValue := false
	err := walkProto(data, func(f protoField) error {
		switch f.number {
		case 1:
			if f.wire != 0 || f.value > 3 {
				return errGeoSiteWire
			}
		case 2:
			if f.wire != 2 || len(f.data) == 0 || !utf8.Valid(f.data) {
				return errGeoSiteWire
			}
			haveValue = true
		case 3:
			if f.wire != 2 {
				return errGeoSiteWire
			}
			return walkProto(f.data, func(attr protoField) error {
				switch attr.number {
				case 1:
					if attr.wire != 2 || !utf8.Valid(attr.data) {
						return errGeoSiteWire
					}
				case 2, 3:
					if attr.wire != 0 {
						return errGeoSiteWire
					}
				}
				return nil
			})
		}
		return nil
	})
	if err != nil || !haveValue {
		return errGeoSiteWire
	}
	return nil
}

var errGeoSiteWire = errors.New("malformed GeoSite protobuf")

type protoField struct {
	number uint64
	wire   uint64
	value  uint64
	data   []byte
}

func walkProto(data []byte, visit func(protoField) error) error {
	for len(data) != 0 {
		key, width := binary.Uvarint(data)
		if width <= 0 || key>>3 == 0 || key>>3 > (1<<29)-1 {
			return errGeoSiteWire
		}
		data = data[width:]
		field := protoField{number: key >> 3, wire: key & 7}
		size := 0
		switch field.wire {
		case 0:
			field.value, size = binary.Uvarint(data)
			if size <= 0 {
				return errGeoSiteWire
			}
		case 1:
			size = 8
		case 2:
			length, n := binary.Uvarint(data)
			if n <= 0 || length > uint64(len(data)-n) {
				return errGeoSiteWire
			}
			data = data[n:]
			size = int(length)
		case 5:
			size = 4
		default:
			return errGeoSiteWire
		}
		if size > len(data) {
			return errGeoSiteWire
		}
		field.data, data = data[:size], data[size:]
		if err := visit(field); err != nil {
			return err
		}
	}
	return nil
}

// The MaxMind DB v2 layout consists of a search tree, a 16-byte separator,
// a data section and a final metadata section. This check also validates
// data fields reachable from the tree. It does not perform IP lookups.
const mmdbMarker = "\xab\xcd\xefMaxMind.com"

var errMMDBField = errors.New("invalid MaxMind DB data field")

func validateMMDB(data []byte) error {
	const maxMetadata = 128 * 1024
	tail := max(0, len(data)-maxMetadata)
	marker := bytes.LastIndex(data[tail:], []byte(mmdbMarker))
	if marker < 0 {
		return errors.New("MaxMind DB metadata marker is missing")
	}
	marker += tail
	meta := newMMDBDecoder(data[marker+len(mmdbMarker):])
	fields, err := meta.metadata()
	if err != nil {
		return err
	}
	nodeCount, ipVersion, recordSize := fields["node_count"], fields["ip_version"], fields["record_size"]
	if nodeCount == 0 || (ipVersion != 4 && ipVersion != 6) ||
		(recordSize != 24 && recordSize != 28 && recordSize != 32) || nodeCount >= 1<<recordSize {
		return errors.New("invalid MaxMind DB search tree metadata")
	}
	nodeBytes := recordSize / 4
	treeSize := nodeCount * nodeBytes
	if treeSize+16 > uint64(marker) || !bytes.Equal(data[treeSize:treeSize+16], make([]byte, 16)) {
		return errors.New("invalid MaxMind DB search tree size or separator")
	}
	tree := data[:treeSize]
	decoder := newMMDBDecoder(data[treeSize+16 : marker])

	var maxDepth uint8 = 32
	if ipVersion == 6 {
		maxDepth = 128
	}
	const visiting = 255
	depths := make([]uint8, int(nodeCount))
	var verifyNode func(uint64, uint8) (uint8, error)
	verifyNode = func(node uint64, remaining uint8) (uint8, error) {
		if remaining == 0 || depths[node] == visiting || depths[node] > remaining {
			return 0, errors.New("MaxMind DB search tree has a cycle or exceeds address depth")
		}
		if depths[node] != 0 {
			return depths[node], nil
		}
		depths[node] = visiting
		var depth uint8 = 1
		record := tree[node*nodeBytes : (node+1)*nodeBytes]
		for _, ptr := range mmdbTreePointers(record) {
			switch {
			case ptr < nodeCount:
				child, err := verifyNode(ptr, remaining-1)
				if err != nil {
					return 0, err
				}
				depth = max(depth, child+1)
			case ptr == nodeCount:
				// A terminal address with no data.
			case ptr < nodeCount+16 || ptr-nodeCount-16 >= uint64(len(decoder.data)):
				return 0, errors.New("MaxMind DB search tree pointer is out of bounds")
			default:
				if _, err := decoder.reference(int(ptr-nodeCount-16), 0, false); err != nil {
					return 0, err
				}
			}
		}
		depths[node] = depth
		return depth, nil
	}
	for node := range nodeCount {
		if _, err := verifyNode(node, maxDepth); err != nil {
			return err
		}
	}
	return nil
}

func mmdbTreePointers(data []byte) [2]uint64 {
	switch len(data) {
	case 6:
		return [2]uint64{bigEndianNumber(data[:3]), bigEndianNumber(data[3:])}
	case 7:
		return [2]uint64{
			uint64(data[3]>>4)<<24 | bigEndianNumber(data[:3]),
			uint64(data[3]&0xf)<<24 | bigEndianNumber(data[4:]),
		}
	default: // 32-bit records
		return [2]uint64{bigEndianNumber(data[:4]), bigEndianNumber(data[4:])}
	}
}

func bigEndianNumber(data []byte) uint64 {
	var n uint64
	for _, b := range data {
		n = n<<8 | uint64(b)
	}
	return n
}

type mmdbField struct {
	kind, size, payload int
}

type mmdbDecoder struct {
	data   []byte
	refs   map[int]mmdbField
	budget int
}

func newMMDBDecoder(data []byte) *mmdbDecoder {
	return &mmdbDecoder{data: data, refs: make(map[int]mmdbField), budget: len(data)*4 + 1024}
}

func (d *mmdbDecoder) metadata() (map[string]uint64, error) {
	root, err := d.header(0)
	if err != nil || root.kind != 7 {
		return nil, errors.New("MaxMind DB metadata must be a map")
	}
	required := map[string]int{
		"node_count": 6, "ip_version": 5, "record_size": 5, "database_type": 2,
		"binary_format_major_version": 5, "binary_format_minor_version": 5, "build_epoch": 9,
	}
	values := make(map[string]uint64, len(required))
	seen := make(map[string]struct{})
	offset := root.payload
	for range root.size {
		key, next, err := d.consume(offset, 1)
		if err != nil || key.kind != 2 {
			return nil, errMMDBField
		}
		name := string(d.data[key.payload : key.payload+key.size])
		if _, exists := seen[name]; exists {
			return nil, errors.New("duplicate field in MaxMind DB metadata")
		}
		seen[name] = struct{}{}
		value, next, err := d.consume(next, 1)
		if err != nil {
			return nil, err
		}
		if kind, needed := required[name]; needed {
			if value.kind != kind || (name == "database_type" && value.size == 0) {
				return nil, errors.New("invalid required MaxMind DB metadata field")
			}
			values[name] = bigEndianNumber(d.data[value.payload : value.payload+value.size])
		} else if err := d.optionalMetadata(name, value); err != nil {
			return nil, err
		}
		offset = next
	}
	if len(values) != len(required) || values["binary_format_major_version"] != 2 {
		return nil, errors.New("missing or unsupported MaxMind DB metadata")
	}
	return values, nil
}

func (d *mmdbDecoder) optionalMetadata(name string, f mmdbField) error {
	count := f.size
	switch name {
	case "languages":
		if f.kind != 11 {
			return errMMDBField
		}
	case "description":
		if f.kind != 7 {
			return errMMDBField
		}
		count *= 2
	default:
		return nil
	}
	seen := make(map[string]struct{})
	offset := f.payload
	for i := range count {
		value, next, err := d.consume(offset, 2)
		if err != nil || value.kind != 2 {
			return errMMDBField
		}
		if name == "description" && i%2 == 0 {
			language := string(d.data[value.payload : value.payload+value.size])
			if _, exists := seen[language]; exists {
				return errors.New("duplicate MaxMind DB description language")
			}
			seen[language] = struct{}{}
		}
		offset = next
	}
	return nil
}

func (d *mmdbDecoder) header(at int) (mmdbField, error) {
	if at < 0 || at >= len(d.data) {
		return mmdbField{}, errMMDBField
	}
	control := d.data[at]
	kind, size := int(control>>5), int(control&31)
	at++
	if kind == 0 {
		if at == len(d.data) || d.data[at] == 0 {
			return mmdbField{}, errMMDBField
		}
		kind = int(d.data[at]) + 7
		at++
	}
	if kind != 1 && size >= 29 {
		width := size - 28
		if width > len(d.data)-at {
			return mmdbField{}, errMMDBField
		}
		bases := [...]int{29, 285, 65821}
		size = bases[width-1] + int(bigEndianNumber(d.data[at:at+width]))
		at += width
	}
	return mmdbField{kind, size, at}, nil
}

func (d *mmdbDecoder) reference(at, depth int, pointer bool) (mmdbField, error) {
	if at < 0 || at >= len(d.data) || (pointer && d.data[at]>>5 == 1) {
		return mmdbField{}, errMMDBField
	}
	if value, ok := d.refs[at]; ok {
		if value.kind == 0 {
			return mmdbField{}, errors.New("MaxMind DB data pointer cycle")
		}
		return value, nil
	}
	d.refs[at] = mmdbField{}
	value, _, err := d.consume(at, depth)
	if err != nil {
		return mmdbField{}, err
	}
	d.refs[at] = value
	return value, nil
}

func (d *mmdbDecoder) consume(at, depth int) (mmdbField, int, error) {
	d.budget--
	if depth > 512 || d.budget < 0 {
		return mmdbField{}, 0, errors.New("MaxMind DB data exceeds validation limits")
	}
	f, err := d.header(at)
	if err != nil {
		return f, 0, err
	}
	switch f.kind {
	case 1:
		width := (f.size >> 3) + 1
		next := f.payload + width
		if next > len(d.data) {
			return f, 0, errMMDBField
		}
		ptr := bigEndianNumber(d.data[f.payload:next])
		if width < 4 {
			bases := [...]uint64{0, 2048, 526336}
			ptr += bases[width-1] + uint64(f.size&7)<<(8*width)
		}
		value, err := d.reference(int(ptr), depth+1, true)
		return value, next, err
	case 7, 11:
		count := f.size
		if f.kind == 7 {
			count *= 2
		}
		next := f.payload
		for i := range count {
			child, end, err := d.consume(next, depth+1)
			if err != nil || (f.kind == 7 && i%2 == 0 && child.kind != 2) {
				return f, 0, errMMDBField
			}
			next = end
		}
		return f, next, nil
	case 14:
		if f.size <= 1 {
			return f, f.payload, nil
		}
	default:
		end := f.payload + f.size
		if end <= len(d.data) && validMMDBScalar(f.kind, d.data[f.payload:end]) {
			return f, end, nil
		}
	}
	return f, 0, errMMDBField
}

func validMMDBScalar(kind int, data []byte) bool {
	switch kind {
	case 2:
		return utf8.Valid(data)
	case 3:
		return len(data) == 8
	case 4:
		return true
	case 5:
		return len(data) <= 2
	case 6, 8:
		return len(data) <= 4
	case 9:
		return len(data) <= 8
	case 10:
		return len(data) <= 16
	case 15:
		return len(data) == 4
	default:
		return false
	}
}
