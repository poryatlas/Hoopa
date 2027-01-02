package compiler

import (
	"sort"
	"strings"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/store"
)

type geoDataNeeds map[string]map[string]struct{}

func scanGeoData(topo topology) geoDataNeeds {
	needs := make(geoDataNeeds)
	scan := func(rules []string) {
		for _, rule := range rules {
			kind, rest, _ := strings.Cut(rule, ",")
			switch kind {
			case "GEOIP":
				needs[core.GeoIPFile] = nil
			case "GEOSITE":
				category, _, _ := strings.Cut(rest, ",")
				categories := needs[core.GeoSiteFile]
				if categories == nil {
					categories = make(map[string]struct{})
					needs[core.GeoSiteFile] = categories
				}
				categories[strings.ToLower(category)] = struct{}{}
			}
		}
	}
	scan(topo.Rules)
	for _, rules := range topo.SubRules {
		scan(rules)
	}
	return needs
}

func (n geoDataNeeds) load(cache *store.Root, fallback string) (map[string][]byte, error) {
	geodata := make(map[string][]byte, len(n))
	files := make([]string, 0, len(n))
	for file := range n {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		data, _, err := core.ReadGeoData(cache, fallback, file)
		if err != nil {
			return nil, invalidf("required %s is unreadable: %v", file, store.Redact(err.Error()))
		}
		if err := core.ValidateGeoData(file, data, n[file]); err != nil {
			return nil, err
		}
		geodata[file] = data
	}
	return geodata, nil
}
