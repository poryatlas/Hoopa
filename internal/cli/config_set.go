package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"go.yaml.in/yaml/v3"
)

const configSetUsage = "hoopa config set <key> <value> [--dry-run]"

// Only scalar settings whose validation can run locally are writable here.
// Credential-bearing settings and the route removal journal have dedicated APIs.
var configKeys = map[string]string{
	"daemon.listen": "string", "core.controller_listen": "string", "core.listener_bind": "string",
	"core.log_level": "string", "core.binary": "executable", "core.startup": "string",
	"probe.timeout_ms": "int", "probe.concurrency": "int", "metering.enabled": "bool",
	"health.refresh.enabled": "bool", "health.outage.enabled": "bool",
}

func setConfig(inv Invocation, args []string) error {
	fs := commandFlags("config set")
	dry := fs.Bool("dry-run", false, "validate without writing")
	if len(args) < 2 || configKeys[args[0]] == "" || fs.Parse(args[2:]) != nil || fs.NArg() != 0 {
		return commandUsage("Expected a supported key and scalar value", configSetUsage)
	}
	key, value := args[0], args[1]
	invalid := fmt.Errorf("%w: check the value, private configuration and reserved ports", store.ErrValidation)
	if key == "core.startup" && value == "" {
		return invalid
	}
	var scalar any = value
	switch configKeys[key] {
	case "int":
		n, err := strconv.Atoi(value)
		if err != nil {
			return invalid
		}
		scalar = n
	case "bool":
		if value != "true" && value != "false" {
			return invalid
		}
		scalar = value == "true"
	case "executable":
		if (!filepath.IsAbs(value) && strings.Contains(value, "/")) || strings.HasPrefix(value, "-") || strings.ContainsAny(value, "\x00\r\n") {
			return invalid
		}
	}
	var lock *store.ConfigLock
	var err error
	if *dry {
		lock, err = inv.Paths.LockConfigReadOnly(context.Background())
	} else {
		lock, err = inv.Paths.LockConfig(true)
	}
	if err != nil {
		return invalid
	}
	defer lock.Close()
	old, raw, err := lock.LoadConfigBytes("")
	if err != nil {
		return invalid
	}
	create := raw == nil
	if create {
		raw, err = yaml.Marshal(old)
		if err != nil {
			return invalid
		}
	}
	doc, err := store.ParseYAML(raw)
	if err != nil {
		return invalid
	}
	var parent *yaml.Node
	var existed bool
	node := doc.Content[0]
	for _, part := range strings.Split(key, ".") {
		if node.Kind != yaml.MappingNode || node.Anchor != "" {
			return invalid
		}
		parent = node
		node, existed = configChild(parent, part)
	}
	if node.Anchor != "" || node.Kind == yaml.AliasNode {
		return invalid
	}
	line, head, foot := node.LineComment, node.HeadComment, node.FootComment
	if node.Encode(scalar) != nil {
		return invalid
	}
	node.LineComment, node.HeadComment, node.FootComment = line, head, foot
	// Older daemons reject unknown YAML keys. The absence of startup
	// already means manual, so reverting the opt-in must remove the key.
	removeStartup := key == "core.startup" && value == "manual"
	if removeStartup {
		for i := 0; i < len(parent.Content); i += 2 {
			if parent.Content[i+1] != node {
				continue
			}
			k := parent.Content[i]
			for _, comment := range []string{k.HeadComment, k.LineComment, k.FootComment, head, line, foot} {
				if comment != "" {
					parent.FootComment = strings.TrimSpace(parent.FootComment + "\n" + comment)
				}
			}
			parent.Content = append(parent.Content[:i], parent.Content[i+2:]...)
			break
		}
	}
	data, err := yaml.Marshal(doc)
	cfg := store.DefaultConfig()
	if err != nil || store.DecodeYAML(data, &cfg) != nil || cfg.Validate() != nil {
		return invalid
	}
	routes, err := route.LoadRoutes(lock)
	if err != nil {
		return invalid
	}
	ts, _, err := store.LoadTailscaleConfig(lock.Root())
	if err != nil {
		return invalid
	}
	subs, err := declaredSubscriptions(lock.Root(), routes.Routes)
	if err != nil || route.ValidateRoutesWithTailscale(routes.Routes, cfg, "", subs, ts) != nil {
		return invalid
	}
	pools, err := route.LoadPools(lock)
	if err != nil || validateTailscaleConfigCrossRefs(inv.Paths, lock.Root(), cfg, routes.Routes, pools.Pools, ts) != nil {
		return invalid
	}
	changed := create || (removeStartup && existed) || !reflect.DeepEqual(old, cfg)
	if changed && !*dry {
		if err := lock.Root().WriteFileAtomic(store.ConfigFile, data, store.PrivateFileMode); err != nil {
			return err
		}
	}
	if err := lock.Close(); err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, map[string]any{"key": key, "changed": changed, "dry_run": *dry, "applied": false})
	}
	_, err = fmt.Fprintf(inv.Stdout, "%s changed=%t dry_run=%t (disk configuration only)\n", key, changed, *dry)
	return err
}

func configChild(mapping *yaml.Node, key string) (*yaml.Node, bool) {
	for i := 0; i < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1], true
		}
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
	return child, false
}
