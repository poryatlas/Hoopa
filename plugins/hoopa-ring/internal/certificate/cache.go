// Package certificate keeps ACME material inside the process holding the
// tsnet identity lock. Only the public readiness result crosses IPC.
package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/plugins/hoopa-ring/internal/ipc"
	"golang.org/x/sys/unix"
	"tailscale.com/atomicfile"
	"tailscale.com/net/bakedroots"
)

var errCache = errors.New("certificate_cache_unsafe")

type binding struct{ tailnet, node, nodeKeyHash, name string }

func (b binding) owner() string {
	h := sha256.Sum256([]byte("ring-cert-v1\x00" + b.tailnet + "\x00" + b.node))
	return hex.EncodeToString(h[:])
}

func (b binding) retryFile() string {
	h := sha256.Sum256([]byte(b.owner() + "\x00" + b.name))
	return ".retry-" + hex.EncodeToString(h[:])
}

type retry struct {
	After    int64 `json:"after_ms"`
	Failures int   `json:"failures"`
	Limited  bool  `json:"limited"`
}

func privateDir(dir string) bool {
	real, err := filepath.EvalSymlinks(dir)
	var st unix.Stat_t
	return err == nil && filepath.IsAbs(dir) && real == dir && unix.Lstat(dir, &st) == nil &&
		st.Uid == uint32(os.Geteuid()) && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&07777 == 0700
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return errCache
	}
	defer f.Close()
	return f.Sync()
}

// Quarantine is called with identity.lock held, after cancelling and draining
// requests. Never adopt the previous node's ACME account on a new binding.
func Quarantine(root string) error {
	if !privateDir(root) {
		return errCache
	}
	dir := filepath.Join(root, "certs")
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if !privateDir(dir) || os.Rename(dir, filepath.Join(root, ".retired-certs-"+ipc.NewID())) != nil {
		return errCache
	}
	return syncDir(root)
}

type cache struct {
	dir string
	binding
}

func openCache(root string, b binding) (cache, error) {
	c := cache{filepath.Join(root, "certs"), b}
	if !privateDir(root) || b.name == "" || b.name != ipc.NormalizeDNSName(b.name) {
		return cache{}, errCache
	}
	if err := os.Mkdir(c.dir, 0700); err == nil {
		if syncDir(root) != nil {
			return cache{}, errCache
		}
	} else if !errors.Is(err, os.ErrExist) {
		return cache{}, errCache
	}
	if !privateDir(c.dir) {
		return cache{}, errCache
	}
	files, err := os.ReadDir(c.dir)
	if err != nil {
		return cache{}, errCache
	}
	if len(files) == 0 {
		if c.write(".ring-owner", []byte(b.owner())) != nil {
			return cache{}, errCache
		}
	} else {
		if err := c.check(); err != nil {
			return cache{}, errCache
		}
	}
	return c, nil
}

func (c cache) check() error {
	if !privateDir(c.dir) {
		return errCache
	}
	owner, err := c.read(".ring-owner")
	if err != nil || string(owner) != c.owner() {
		return errCache
	}
	for _, name := range []string{"acme-account.key.pem", c.name + ".crt", c.name + ".key", c.retryFile()} {
		if _, err := c.read(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errCache
		}
	}
	return nil
}

// Check the opened object itself. ACME writes public chains with 0644 and
// private keys with 0600. Never follow symlinks, block on FIFOs or read hardlinks.
func (c cache) read(name string) ([]byte, error) {
	d, err := unix.Open(c.dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errCache
	}
	defer unix.Close(d)
	fd, err := unix.Openat(d, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 && !(strings.HasSuffix(name, ".crt") && st.Mode&07777 == 0644) {
		return nil, errCache
	}
	const maxFile = 128 << 10
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(data) == 0 || len(data) > maxFile {
		return nil, errCache
	}
	return data, nil
}

func (c cache) write(name string, data []byte) error {
	if !privateDir(c.dir) || atomicfile.WriteFile(filepath.Join(c.dir, name), data, 0600) != nil {
		return errCache
	}
	return syncDir(c.dir)
}

func (c cache) save(r retry) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return errCache
	}
	return c.write(c.retryFile(), raw)
}

func (c cache) load() (retry, error) {
	raw, err := c.read(c.retryFile())
	if errors.Is(err, os.ErrNotExist) {
		return retry{}, nil
	}
	var r retry
	if err != nil || json.Unmarshal(raw, &r) != nil || r.After < 0 || r.Failures < 0 || r.Failures > 10 {
		return retry{}, errCache
	}
	want, _ := json.Marshal(r)
	if !bytes.Equal(want, raw) {
		return retry{}, errCache
	}
	return r, nil
}

// readPair is entirely local, even if the pair is absent or expired. Never
// use CertPairWithValidity to probe during backoff.
func (c cache) readPair(now time.Time) (*tls.Certificate, error) {
	chain, e1 := c.read(c.name + ".crt")
	key, e2 := c.read(c.name + ".key")
	if errors.Is(e1, os.ErrNotExist) && errors.Is(e2, os.ErrNotExist) {
		return nil, nil
	}
	if e1 != nil || e2 != nil {
		return nil, errCache
	}
	pair, err := verify(c.name, chain, key, now)
	if pair != nil && !now.Before(pair.Leaf.NotAfter) {
		return nil, nil
	}
	return pair, err
}

func verify(name string, chain, key []byte, now time.Time) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || pair.Leaf == nil || pair.Leaf.IsCA || len(pair.Leaf.DNSNames) != 1 || pair.Leaf.DNSNames[0] != name {
		return nil, errCache
	}
	// Deliberately exclude locally installed roots and the lab control CA.
	opts := x509.VerifyOptions{DNSName: name, CurrentTime: now, Roots: bakedroots.Get(), Intermediates: x509.NewCertPool()}
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errCache
		}
		opts.Intermediates.AddCert(cert)
	}
	if _, err := pair.Leaf.Verify(opts); err != nil {
		return &pair, errCache
	}
	return &pair, nil
}
