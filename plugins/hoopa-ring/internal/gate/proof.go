package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// A service proof is intentionally instance-scoped. An executable path and
// digest cannot prove that a replacement process still serves the same
// application or environment (especially for an interpreter). Never inspect
// the process arguments, environment, or application credentials.
type proofRequired struct{}

type executableCache struct {
	mu      sync.Mutex
	entries map[string]executable
}

type executable struct {
	info    os.FileInfo
	digest  string
	changed unix.Timespec
}

func sameFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Cache only executable digests, never listener ownership. The process,
// socket, boot and executable metadata must still match on every check.
func (cache *executableCache) digest(ctx context.Context, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrTarget
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", ErrTarget
	}
	fd, err := unix.Open(canonical, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", ErrTarget
	}
	f := os.NewFile(uintptr(fd), canonical)
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil {
		return "", ErrTarget
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", ErrTarget
	}
	cache.mu.Lock()
	e := cache.entries[canonical]
	cache.mu.Unlock()
	if sameFile(info, e.info) && before.Ctim == e.changed {
		return e.digest, nil
	}
	h := sha256.New()
	io.WriteString(h, canonical+"\x00")
	for {
		if ctx.Err() != nil {
			return "", ErrTarget
		}
		if _, err = io.CopyN(h, f, 1<<20); err == io.EOF {
			break
		} else if err != nil {
			return "", ErrTarget
		}
	}
	if post, err := f.Stat(); err != nil || !sameFile(info, post) || unix.Fstat(fd, &after) != nil || after.Ctim != before.Ctim {
		return "", ErrTarget
	}
	digest := hex.EncodeToString(h.Sum(nil))
	cache.mu.Lock()
	if cache.entries == nil || len(cache.entries) >= maxLeases {
		cache.entries = make(map[string]executable)
	}
	cache.entries[canonical] = executable{info, digest, before.Ctim}
	cache.mu.Unlock()
	return digest, nil
}

func (m *Manager) checkOwner(ctx context.Context, target netip.AddrPort, conn net.Conn, strict bool) (string, error) {
	if m.owner == nil {
		return "", ErrTarget
	}
	if strict {
		ctx = context.WithValue(ctx, proofRequired{}, true)
	}
	owner, err := m.owner(ctx, target, conn)
	if err != nil || ctx.Err() != nil || owner == "" {
		return "", ErrTarget
	}
	if !strict {
		return owner, nil
	}
	// Kernel-derived owners contain a unique process. Synthetic Owner
	// implementations used by isolated tests supply their own opaque proof.
	if strings.HasPrefix(owner, "v1:") {
		path, boot, err := targetProgram(owner)
		if err != nil {
			return "", ErrTarget
		}
		digest, err := m.programs.digest(ctx, path)
		if err != nil {
			return "", ErrTarget
		}
		owner += ":" + boot + ":" + digest
	}
	sum := sha256.Sum256([]byte("hoopa-ring/2/target\x00" + target.String() + "\x00" + owner))
	return hex.EncodeToString(sum[:]), nil
}

// TargetProof is a read-only inspection. It neither dials the target nor
// binds a listener. Only the digest crosses IPC.
func (m *Manager) TargetProof(ctx context.Context, target string) (string, error) {
	ap, err := ValidateTarget(target, []uint16{})
	if err != nil {
		return "", err
	}
	return m.checkOwner(ctx, ap, nil, true)
}

func processID(owner, prefix string) (int, string, error) {
	raw, ok := strings.CutPrefix(owner, prefix+strconv.Itoa(os.Geteuid()))
	if !ok {
		return 0, "", ErrTarget
	}
	raw, ok = strings.CutPrefix(raw, processSeparator)
	proc, _, _ := strings.Cut(raw, ":")
	pidText, start, hasStart := strings.Cut(proc, "@")
	pid, err := strconv.Atoi(pidText)
	if !ok || !hasStart || err != nil || pid <= 0 || start == "" || strings.Contains(raw, ",") {
		return 0, "", ErrTarget
	}
	return pid, start, nil
}
