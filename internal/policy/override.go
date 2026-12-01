package policy

import (
	"errors"
	"io/fs"
	"slices"

	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

// Override contains only the scalar settings allowed by the v0.1 contract.
type Override map[string]any

func LoadOverride(config *store.Root) (Override, error) {
	data, err := config.ReadFile("override.yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseOverride(data)
}

func ParseOverride(data []byte) (Override, error) {
	doc, err := store.ParseYAML(data)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || root.ShortTag() != "!!map" {
		return nil, invalidf("override.yaml must contain a mapping")
	}
	override := make(Override, len(root.Content)/2)
	for i := 0; i < len(root.Content); i += 2 {
		key, node := root.Content[i].Value, root.Content[i+1]
		if node.Kind == yaml.AliasNode {
			node = node.Alias
		}
		value, ok := overrideValue(key, node)
		if !ok {
			return nil, invalidf("override.yaml field %q is forbidden or has an invalid type or value", store.Redact(key))
		}
		override[key] = value
	}
	return override, nil
}

func overrideValue(key string, node *yaml.Node) (any, bool) {
	if node.Kind != yaml.ScalarNode {
		return nil, false
	}
	switch key {
	case "log-level":
		return enumValue(node, "silent", "error", "warning", "info", "debug")
	case "find-process-mode":
		return enumValue(node, "always", "strict", "off")
	case "geodata-loader":
		return enumValue(node, "standard", "memconservative")
	case "ipv6", "unified-delay", "tcp-concurrent":
		var value bool
		ok := node.ShortTag() == "!!bool" && node.Decode(&value) == nil
		return value, ok
	case "keep-alive-interval":
		var value int
		ok := node.ShortTag() == "!!int" && node.Decode(&value) == nil && value >= 1 && value <= 3600
		return value, ok
	case "global-client-fingerprint":
		return node.Value, node.ShortTag() == "!!str" && node.Value != ""
	default:
		return nil, false
	}
}

func enumValue(node *yaml.Node, options ...string) (string, bool) {
	return node.Value, node.ShortTag() == "!!str" && slices.Contains(options, node.Value)
}
