package sub

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

type Subscription struct {
	SHA256 string
	Nodes  []Node
}

type Node struct {
	Name        string
	DialerProxy string
	Config      *yaml.Node
}

const (
	maxExpandedNodes = 250_000
	maxExpandedBytes = 16 << 20
)

type expansionBudget struct {
	nodes int
	bytes int
}

func (b *expansionBudget) countScalar(value string) error {
	b.bytes -= len(value)
	if b.bytes < 0 {
		return invalidf("proxy structure exceeds YAML expansion byte limit")
	}
	return nil
}

// Parse validates a raw subscription without modifying or substituting its
// bytes. SHA256 addresses the original payload, including its comments.
func Parse(name string, data []byte) (Subscription, error) {
	if err := ValidateName(name); err != nil {
		return Subscription{}, err
	}
	doc, err := store.ParseYAML(data)
	if err != nil {
		return Subscription{}, err
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return Subscription{}, invalidf("subscription must contain a proxies sequence")
	}
	proxies := field(root, "proxies")
	if proxies != nil && proxies.Kind == yaml.AliasNode {
		proxies = proxies.Alias
	}
	if proxies == nil || proxies.Kind != yaml.SequenceNode || proxies.ShortTag() != "!!seq" || len(proxies.Content) == 0 {
		return Subscription{}, invalidf("subscription must contain at least one remote proxy")
	}

	nodes := make([]Node, 0, len(proxies.Content))
	rawToSafe := make(map[string]string, len(proxies.Content))
	usedNames := make(map[string]int, len(proxies.Content))
	// A budget bounds expansion of repeated aliases in imported payloads.
	budget := expansionBudget{nodes: min(len(data)*16+4096, maxExpandedNodes), bytes: maxExpandedBytes}
	for _, raw := range proxies.Content {
		config, err := copyProxyNode(raw, false, 0, &budget)
		if err != nil {
			return Subscription{}, err
		}
		if config.Kind != yaml.MappingNode {
			return Subscription{}, invalidf("proxy at line %d must be a mapping", raw.Line)
		}
		nodeName := field(config, "name")
		if !isString(nodeName) || strings.TrimSpace(nodeName.Value) == "" {
			return Subscription{}, invalidf("proxy at line %d requires a non-empty string name", raw.Line)
		}
		switch strings.ToUpper(nodeName.Value) {
		case "DIRECT", "REJECT", "PASS", "COMPATIBLE":
			return Subscription{}, invalidf("reserved proxy name at line %d", raw.Line)
		}
		if _, exists := rawToSafe[nodeName.Value]; exists {
			return Subscription{}, invalidf("duplicate proxy name at line %d", raw.Line)
		}
		safe := store.RedactPrivateURLs(nodeName.Value)
		rawToSafe[nodeName.Value] = safe
		usedNames[safe]++
		nodeType := field(config, "type")
		if !isString(nodeType) || !remoteProxyType(strings.ToLower(nodeType.Value)) {
			return Subscription{}, invalidf("proxy at line %d requires an allowed remote-proxy type", raw.Line)
		}
		nodeType.Value = strings.ToLower(nodeType.Value)
		if err := validateParameters(config, nodeType.Value); err != nil {
			return Subscription{}, err
		}
		nodes = append(nodes, Node{Name: nodeName.Value, Config: config})
	}
	// Reserve the unambiguous names first and allocate collision suffixes in
	// raw-name order so reordering the provider list preserves each label.
	for _, raw := range slices.Sorted(maps.Keys(rawToSafe)) {
		safe := rawToSafe[raw]
		if usedNames[safe] > 1 || safe != raw {
			digest := store.SHA256Hex([]byte(raw))[:8]
			base := safe + "~" + digest
			if store.Redact(base) != base {
				base = "<redacted>~" + digest
			}
			safe = base
			for n := 2; usedNames[safe] != 0; n++ {
				safe = fmt.Sprintf("%s-%d", base, n)
			}
			usedNames[safe] = 1
		}
		rawToSafe[raw] = name + "::" + safe
	}
	for i := range nodes {
		node := &nodes[i]
		node.Name = rawToSafe[node.Name]
		field(node.Config, "name").Value = node.Name
		if dialer := field(node.Config, "dialer-proxy"); dialer != nil {
			safe, exists := rawToSafe[dialer.Value]
			if !isString(dialer) || !exists {
				return Subscription{}, invalidf("dialer-proxy at line %d must reference a proxy in the same subscription", dialer.Line)
			}
			dialer.Value = safe
			node.DialerProxy = safe
		}
	}
	return Subscription{SHA256: store.SHA256Hex(data), Nodes: nodes}, nil
}

func field(mapping *yaml.Node, name string) *yaml.Node {
	for i := 0; i < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == name {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func isString(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str"
}

func remoteProxyType(name string) bool {
	switch name {
	case "http", "socks5", "ss", "ssr", "vmess", "vless", "trojan", "snell",
		"tuic", "hysteria", "hysteria2", "wireguard", "ssh", "anytls", "mieru":
		return true
	default:
		return false
	}
}

func headerField(key string) bool {
	return key == "headers" || key == "request-header" || key == "response-header"
}

func copyProxyNode(raw *yaml.Node, headers bool, depth int, budget *expansionBudget) (*yaml.Node, error) {
	budget.nodes--
	if depth > 128 || budget.nodes < 0 {
		return nil, invalidf("proxy structure exceeds YAML expansion limits")
	}
	if raw.Kind == yaml.AliasNode {
		return copyProxyNode(raw.Alias, headers, depth+1, budget)
	}
	node := &yaml.Node{Kind: raw.Kind, Tag: raw.ShortTag(), Value: raw.Value, Line: raw.Line}
	switch raw.Kind {
	case yaml.ScalarNode:
		return node, budget.countScalar(raw.Value)
	case yaml.SequenceNode:
		if raw.ShortTag() != "!!seq" {
			return nil, invalidf("invalid proxy sequence at line %d", raw.Line)
		}
		for _, child := range raw.Content {
			value, err := copyProxyNode(child, headers, depth+1, budget)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, value)
		}
		return node, nil
	case yaml.MappingNode:
		if raw.ShortTag() != "!!map" {
			return nil, invalidf("invalid proxy mapping at line %d", raw.Line)
		}
	default:
		return nil, invalidf("invalid proxy structure at line %d", raw.Line)
	}

	keys := make([]string, 0, len(raw.Content)/2)
	values := make(map[string]*yaml.Node, len(raw.Content)/2)
	seen := make(map[string]struct{}, len(raw.Content)/2)
	for i := 0; i < len(raw.Content); i += 2 {
		key, child := raw.Content[i], raw.Content[i+1]
		if err := budget.countScalar(key.Value); err != nil {
			return nil, err
		}
		for j := range len(key.Value) {
			if key.Value[j] < 0x20 || key.Value[j] > 0x7e {
				return nil, invalidf("proxy key at line %d must be printable ASCII", key.Line)
			}
		}
		folded := strings.ToLower(key.Value)
		if !headers {
			folded = strings.ReplaceAll(folded, "_", "-")
		}
		if _, exists := seen[folded]; exists {
			return nil, invalidf("duplicate canonical proxy key at line %d", key.Line)
		}
		seen[folded] = struct{}{}

		spelling := folded
		if headers {
			spelling = key.Value
		}
		value, err := copyProxyNode(child, headers || headerField(folded), depth+1, budget)
		if err != nil {
			return nil, err
		}
		if headers && !headerValue(value) {
			return nil, invalidf("HTTP header at line %d must be a scalar or a list of scalars", key.Line)
		}
		keys = append(keys, spelling)
		values[spelling] = value
	}
	slices.Sort(keys)
	for _, key := range keys {
		node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, values[key])
	}
	return node, nil
}

func headerValue(value *yaml.Node) bool {
	if value.Kind == yaml.ScalarNode {
		return true
	}
	if value.Kind != yaml.SequenceNode {
		return false
	}
	for _, item := range value.Content {
		if item.Kind != yaml.ScalarNode {
			return false
		}
	}
	return true
}

// File options are checked only after structure keys have been canonicalized.
// The HTTP header names and URL path values have their own semantics.
func validateParameters(node *yaml.Node, proxyType string) error {
	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if err := validateParameters(item, proxyType); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i < len(node.Content); i += 2 {
			key, value := node.Content[i].Value, node.Content[i+1]
			if headerField(key) {
				if value.Kind != yaml.MappingNode {
					return invalidf("HTTP headers at line %d must be a mapping", value.Line)
				}
				continue
			}
			if !selfContained(key, value, proxyType) {
				return invalidf("proxy field at line %d must use a self-contained parameter", value.Line)
			}
			if err := validateParameters(value, proxyType); err != nil {
				return err
			}
		}
	}
	return nil
}

func selfContained(key string, value *yaml.Node, proxyType string) bool {
	if strings.HasSuffix(key, "-path") || strings.HasSuffix(key, "-file") {
		return false
	}
	switch key {
	case "ca", "certificate", "client-cert", "client-certificate", "client-key",
		"tls-cert", "tls-certificate", "tls-key", "cert", "key":
		return false
	case "ca-str":
		return isString(value) && inlinePEM(value.Value, "CERTIFICATE")
	case "private-key":
		switch proxyType {
		case "ssh":
			return isString(value) && inlinePEM(value.Value, "PRIVATE KEY")
		case "wireguard":
			return wireGuardKey(value)
		default:
			return false
		}
	case "pre-shared-key", "public-key":
		return proxyType != "wireguard" || wireGuardKey(value)
	default:
		return true
	}
}

func wireGuardKey(value *yaml.Node) bool {
	if !isString(value) {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(value.Value)
	return err == nil && len(key) == 32
}

func inlinePEM(value, kind string) bool {
	rest := bytes.TrimSpace([]byte(value))
	for len(rest) != 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return false
		}
		block, remaining := pem.Decode(rest)
		if block == nil || len(block.Bytes) == 0 {
			return false
		}
		rest = bytes.TrimSpace(remaining)
		if kind == "PRIVATE KEY" {
			return len(rest) == 0 && (block.Type == kind || strings.HasSuffix(block.Type, " "+kind))
		}
		if block.Type != kind {
			return false
		}
	}
	return strings.TrimSpace(value) != ""
}
