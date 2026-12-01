package store

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ParseYAML checks the structure of one YAML document before any decoding into
// Go values. The result can also be used for schemas with open mappings.
func ParseYAML(data []byte) (*yaml.Node, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, invalidf("empty YAML document")
		}
		return nil, invalidf("invalid YAML: %s", Redact(err.Error()))
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, invalidf("expected exactly one YAML document")
	}
	if err := validateYAMLNode(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

func validateYAMLNode(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Value == "<<" || key.ShortTag() == "!!merge" {
				return invalidf("YAML merge key at line %d", key.Line)
			}
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return invalidf("YAML mapping key at line %d must be a string", key.Line)
			}
			if _, duplicate := seen[key.Value]; duplicate {
				return invalidf("duplicate YAML mapping key at line %d", key.Line)
			}
			seen[key.Value] = struct{}{}
		}
	}
	for _, child := range node.Content {
		if err := validateYAMLNode(child); err != nil {
			return err
		}
	}
	return nil
}

// DecodeYAML decodes a Hoopa-owned schema with known fields and scalar types.
func DecodeYAML(data []byte, dst any) error {
	doc, err := ParseYAML(data)
	if err != nil {
		return err
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return invalidf("expected a YAML mapping")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(dst); err != nil {
		// yaml.TypeError can include the original scalar value.
		return invalidf("YAML fields do not match the schema")
	}
	return validateYAMLTypes(doc.Content[0], reflect.TypeOf(dst).Elem())
}

// yaml.v3 coerces numbers into strings and truncates floats when decoding
// integer fields. Check the scalar tags of owned fields to reject both cases.
func validateYAMLTypes(node *yaml.Node, target reflect.Type) error {
	if target.Kind() == reflect.Pointer {
		if node.ShortTag() == "!!null" {
			return nil
		}
		target = target.Elem()
	}
	if node.Kind == yaml.AliasNode {
		return validateYAMLTypes(node.Alias, target)
	}

	var tag string
	switch target.Kind() {
	case reflect.String:
		tag = "!!str"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		tag = "!!int"
	case reflect.Bool:
		tag = "!!bool"
	case reflect.Slice:
		tag = "!!seq"
	case reflect.Map, reflect.Struct:
		tag = "!!map"
	default:
		return nil
	}
	if node.ShortTag() != tag {
		return invalidf("YAML value at line %d must have type %s", node.Line, strings.TrimPrefix(tag, "!!"))
	}
	switch target.Kind() {
	case reflect.Struct:
		fields := make(map[string]reflect.Type, target.NumField())
		for i := 0; i < target.NumField(); i++ {
			field := target.Field(i)
			key, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if key == "" {
				key = strings.ToLower(field.Name)
			}
			fields[key] = field.Type
		}
		for i := 0; i < len(node.Content); i += 2 {
			if field, ok := fields[node.Content[i].Value]; ok {
				if err := validateYAMLTypes(node.Content[i+1], field); err != nil {
					return err
				}
			}
		}
	case reflect.Slice, reflect.Map:
		for i, child := range node.Content {
			if target.Kind() == reflect.Map && i%2 == 0 {
				continue
			}
			if err := validateYAMLTypes(child, target.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}
