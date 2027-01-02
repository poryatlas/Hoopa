// Package backend owns the companion's single managed tsnet identity.
package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
)

var (
	invalidConfig = errors.New("invalid_ring_config")
	dirtyRelay    = errors.New("relay_unavailable")
	identityBusy  = errors.New("identity_in_use")
)

func lockIdentity(dir string) (*os.File, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, invalidConfig
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return nil, invalidConfig
	}
	d, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, invalidConfig
	}
	defer unix.Close(d)
	var st unix.Stat_t
	if unix.Fstat(d, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return nil, invalidConfig
	}
	fd, err := unix.Openat(d, "identity.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, invalidConfig
	}
	f := os.NewFile(uintptr(fd), "identity.lock")
	var held, path unix.Stat_t
	if unix.Fstat(fd, &held) != nil || !privateRegular(held) {
		f.Close()
		return nil, invalidConfig
	}
	if err := unix.Flock(fd, unix.LOCK_NB|unix.LOCK_EX); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, identityBusy
		}
		return nil, invalidConfig
	}
	if unix.Fstatat(d, "identity.lock", &path, unix.AT_SYMLINK_NOFOLLOW) != nil || held.Dev != path.Dev || held.Ino != path.Ino {
		f.Close()
		return nil, invalidConfig
	}
	return f, nil
}
func privateRegular(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Nlink == 1 && st.Uid == uint32(os.Geteuid())
}
func profile(k ipn.StateKey) bool {
	return k == ipn.LegacyGlobalDaemonStateKey || k == "ipn-go-bridge" || k == "ipn-android" || strings.HasPrefix(string(k), "profile-") || strings.HasPrefix(string(k), "user-")
}

func prefs(data []byte) (*ipn.Prefs, error) {
	if !ipc.ValidObject(data) {
		return nil, invalidConfig
	}
	// The upstream decoder matches names case-insensitively. Reject
	// alternate spellings so a second key cannot mask a dirty first value.
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return nil, invalidConfig
	}
	for key := range fields {
		for _, name := range []string{"RelayServerPort", "RelayServerStaticEndpoints"} {
			if strings.EqualFold(key, name) && key != name {
				return nil, invalidConfig
			}
		}
	}
	var p ipn.Prefs
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil {
		return nil, invalidConfig
	}
	return &p, nil
}

// Open exactly the store that Start will use. The caller holds identity.lock
// until after Server.Close. Inspect orphan and legacy profiles as well as the
// selected profile, never trusting an unchecked key from the profile index.
func guardedStore(dir string) (*RelayClearingStore, error) {
	path := filepath.Join(dir, "tailscaled.state")
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err == nil {
		if !privateRegular(st) {
			return nil, invalidConfig
		}
		raw, err := os.ReadFile(path)
		if err != nil || !ipc.ValidObject(raw) {
			return nil, invalidConfig
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return nil, invalidConfig
	}
	base, err := store.NewFileStore(discard, path)
	if err != nil {
		return nil, invalidConfig
	}
	dirStore, ok := base.(store.ExportableStore)
	if !ok {
		return nil, invalidConfig
	}
	var entries map[ipn.ProfileID]ipn.LoginProfile
	for key, data := range dirStore.All() {
		switch {
		// Untagged developer builds may link Serve. Never let persisted
		// Serve listeners or its automatic ACME loop bypass Ring grants.
		case strings.HasPrefix(string(key), string(ipn.ServeConfigKey(""))) && len(data) > 0:
			return nil, invalidConfig
		case key == ipn.KnownProfilesStateKey:
			if !ipc.ValidObject(data) || json.Unmarshal(data, &entries) != nil {
				return nil, invalidConfig
			}
		case profile(key):
			p, err := prefs(data)
			if err != nil {
				return nil, err
			}
			if p.RelayServerPort != nil || len(p.RelayServerStaticEndpoints) > 0 {
				return nil, dirtyRelay
			}
		case key == ipn.CurrentProfileStateKey || key == ipn.ServerModeStartKey || strings.HasPrefix(string(key), "_current/"):
			if len(data) > 0 && !profile(ipn.StateKey(data)) {
				return nil, invalidConfig
			}
		}
	}
	for _, p := range entries {
		if !profile(p.Key) {
			return nil, invalidConfig
		}
		if _, err := base.ReadState(p.Key); err != nil {
			return nil, invalidConfig
		}
	}
	return &RelayClearingStore{base}, nil
}

// RelayClearingStore never changes the backend's live Prefs. Only the bytes
// sent to durable storage are filtered. Profile reloads always start cold.
type RelayClearingStore struct{ ipn.StateStore }

func (s *RelayClearingStore) WriteState(k ipn.StateKey, data []byte) error {
	if strings.HasPrefix(string(k), string(ipn.ServeConfigKey(""))) && len(data) > 0 {
		return invalidConfig
	}
	if data != nil && profile(k) {
		if _, err := prefs(data); err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(data, &fields) != nil {
			return invalidConfig
		}
		for name := range fields {
			if strings.EqualFold(name, "RelayServerPort") || strings.EqualFold(name, "RelayServerStaticEndpoints") {
				delete(fields, name)
			}
		}
		var err error
		data, err = json.Marshal(fields)
		if err != nil {
			return invalidConfig
		}
	}
	return s.StateStore.WriteState(k, data)
}
