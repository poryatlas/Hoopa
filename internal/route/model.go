package route

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strconv"

	"github.com/poryatlas/hoopa/internal/store"
)

type Type = store.RouteType

const (
	External   Type = "external"
	RuleRouted Type = "rule-routed"
	Pinned     Type = "pinned"
)

type Route store.RouteDeclaration

type Filter = store.RouteFilter

type File struct {
	SchemaVersion string  `yaml:"schema_version"`
	Routes        []Route `yaml:"routes"`
}

func LoadRoutes(lock *store.ConfigLock) (File, error) {
	data, err := lock.ReadRoutes()
	if errors.Is(err, fs.ErrNotExist) {
		return File{SchemaVersion: store.SchemaVersion, Routes: []Route{}}, nil
	}
	if err != nil {
		return File{}, err
	}
	var file File
	if err := store.DecodeYAML(data, &file); err != nil {
		return File{}, err
	}
	if file.SchemaVersion != store.SchemaVersion || file.Routes == nil {
		return File{}, fmt.Errorf("%w: routes.yaml must contain a v1 route list", store.ErrValidation)
	}
	names := make(map[string]struct{}, len(file.Routes))
	for _, declared := range file.Routes {
		if _, exists := names[declared.Name]; exists {
			return File{}, invalidf("duplicate route name %q", declared.Name)
		}
		names[declared.Name] = struct{}{}
	}
	return file, nil
}

func (r Route) EffectiveListenHost(cfg store.Config) string {
	if r.ListenHost == "" {
		return cfg.Core.ListenerBind
	}
	return r.ListenHost
}

func (r Route) EffectiveEmptyPolicy() string {
	if r.EmptyPolicy == "" {
		return "block"
	}
	return r.EmptyPolicy
}

func ListenProxyURL(host string, port uint16) string {
	return "http://" + net.JoinHostPort(host, strconv.Itoa(int(port)))
}
