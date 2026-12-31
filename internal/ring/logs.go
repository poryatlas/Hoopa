package ring

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	ringLogMaxLines     = 2048
	ringLogMaxFileBytes = 256 << 10
	ringLogMaxLineBytes = 512
	ringLogFile         = "ring/ring.log"
	ringLogBackup       = "ring/ring.log.1"
)

var (
	ringLogAuthKeyRe = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)
	ringLogBearerRe  = regexp.MustCompile(`(?i)\b(bearer|authorization)\s+[A-Za-z0-9._~+/=-]+`)
	ringLogURLRe     = regexp.MustCompile(`https?://[^\s"'<>]+`)
	ringLogAbsPathRe = regexp.MustCompile(`(?:/(?:home|Users|private|tmp|var|etc|root|opt)/[^\s"'<>:]+)`)
)

// SanitizeRingLogLine redacts credentials, interactive login URLs, auth keys,
// and machine-local filesystem paths before any line enters Ring logs.
func SanitizeRingLogLine(raw string) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = store.Redact(s)
	s = store.RedactPrivateURLs(s)
	s = ringLogAuthKeyRe.ReplaceAllString(s, "<redacted-key>")
	s = ringLogBearerRe.ReplaceAllString(s, "<redacted-auth>")
	s = ringLogURLRe.ReplaceAllString(s, "<redacted-url>")
	s = ringLogAbsPathRe.ReplaceAllString(s, "<redacted-path>")
	if len(s) > ringLogMaxLineBytes {
		s = s[:ringLogMaxLineBytes]
	}
	return s
}

// RingLogStore retains bounded, redacted, chronological Ring diagnostic logs
// in memory and rotates private 0600 log files under state/ring/ when backed
// by a writable store.Root.
type RingLogStore struct {
	mu    sync.Mutex
	root  *store.Root
	lines []string
}

func NewRingLogStore(root *store.Root) *RingLogStore {
	s := &RingLogStore{root: root}
	s.loadExisting()
	return s
}

func (s *RingLogStore) loadExisting() {
	if s.root == nil {
		return
	}
	base := s.root.Path()
	for _, rel := range []string{ringLogBackup, ringLogFile} {
		path := filepath.Join(base, rel)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, ringLogMaxFileBytes+1))
		sc.Buffer(make([]byte, 0, 4096), 4096)
		for sc.Scan() {
			if clean := SanitizeRingLogLine(sc.Text()); clean != "" {
				s.lines = append(s.lines, clean)
				if len(s.lines) > ringLogMaxLines {
					s.lines = s.lines[len(s.lines)-ringLogMaxLines:]
				}
			}
		}
		_ = f.Close()
	}
}

func (s *RingLogStore) Append(level, message string) {
	clean := SanitizeRingLogLine(message)
	if clean == "" {
		return
	}
	if level == "" {
		level = "info"
	}
	entry := time.Now().UTC().Format(time.RFC3339) + " [" + level + "] " + clean
	if len(entry) > ringLogMaxLineBytes {
		entry = entry[:ringLogMaxLineBytes]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, entry)
	if len(s.lines) > ringLogMaxLines {
		s.lines = s.lines[len(s.lines)-ringLogMaxLines:]
	}
	s.appendDiskLocked(entry)
}

func (s *RingLogStore) appendDiskLocked(entry string) {
	if s.root == nil {
		return
	}
	dir := filepath.Join(s.root.Path(), "ring")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return
	}
	primary := filepath.Join(s.root.Path(), ringLogFile)
	backup := filepath.Join(s.root.Path(), ringLogBackup)
	if info, err := os.Stat(primary); err == nil && info.Size()+int64(len(entry)+1) > ringLogMaxFileBytes {
		_ = os.Remove(backup)
		_ = os.Rename(primary, backup)
	}
	f, err := os.OpenFile(primary, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(bytes.Clone([]byte(entry)), '\n'))
	_ = f.Close()
}

// Tail returns up to limit lines ordered oldest-to-newest within the returned
// tail, plus whether older retained lines were omitted.
func (s *RingLogStore) Tail(limit int) ([]string, bool) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	total := len(s.lines)
	if total == 0 {
		return []string{}, false
	}
	if total <= limit {
		return slices.Clone(s.lines), false
	}
	return slices.Clone(s.lines[total-limit:]), true
}
