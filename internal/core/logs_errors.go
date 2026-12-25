package core

import (
	"cmp"
	"net"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

const (
	DefaultDirectErrorLines = 2000
	DefaultDirectErrorTop   = 20
	MaxDirectErrorTop       = 200
)

// DirectDialErrorSummary aggregates recent Mihomo DIRECT outbound dial failures
// for a single destination host, helping operators spot unproxied domains that
// silently fall through to MATCH,DIRECT and fail with timeout/reset/EOF.
type DirectDialErrorSummary struct {
	Host      string `json:"host"`
	Count     int    `json:"count"`
	LastError string `json:"last_error"`
	LastSeen  string `json:"last_seen,omitempty"`
}

// ReadDirectDialErrors scans up to lines recent warning/error core log entries
// (already redacted) and aggregates DIRECT dial failure hosts.
func ReadDirectDialErrors(state *store.Root, lines, top int) ([]DirectDialErrorSummary, error) {
	if lines <= 0 {
		lines = DefaultDirectErrorLines
	}
	if lines > MaxLogLines {
		lines = MaxLogLines
	}
	if top <= 0 {
		top = DefaultDirectErrorTop
	}
	if top > MaxDirectErrorTop {
		top = MaxDirectErrorTop
	}
	raw, err := ReadLogsFiltered(state, lines, LogFilter{MinLevel: "warning"})
	if err != nil {
		return nil, err
	}
	return AnalyzeDirectDialErrors(raw, top), nil
}

// AnalyzeDirectDialErrors parses redacted Mihomo log lines and returns the
// top failing DIRECT destination hosts ordered by count descending, host ascending.
func AnalyzeDirectDialErrors(lines []string, top int) []DirectDialErrorSummary {
	if top <= 0 {
		top = DefaultDirectErrorTop
	}
	if top > MaxDirectErrorTop {
		top = MaxDirectErrorTop
	}
	agg := make(map[string]*DirectDialErrorSummary)
	for _, line := range lines {
		host, errMsg, ts, ok := parseDirectDialErrorLine(line)
		if !ok {
			continue
		}
		entry, exists := agg[host]
		if !exists {
			entry = &DirectDialErrorSummary{Host: host}
			agg[host] = entry
		}
		entry.Count++
		entry.LastError = errMsg
		if ts != "" {
			entry.LastSeen = ts
		}
	}
	if len(agg) == 0 {
		return []DirectDialErrorSummary{}
	}
	out := make([]DirectDialErrorSummary, 0, len(agg))
	for _, entry := range agg {
		out = append(out, *entry)
	}
	slices.SortFunc(out, func(a, b DirectDialErrorSummary) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		return strings.Compare(a.Host, b.Host)
	})
	if len(out) > top {
		out = out[:top]
	}
	return out
}

func parseDirectDialErrorLine(line string) (host, errMsg, ts string, ok bool) {
	if !strings.Contains(line, "dial DIRECT") {
		return "", "", "", false
	}
	arrowIdx := strings.Index(line, "-->")
	if arrowIdx < 0 {
		return "", "", "", false
	}
	afterArrow := strings.TrimSpace(line[arrowIdx+3:])
	if afterArrow == "" {
		return "", "", "", false
	}
	destToken := afterArrow
	if sp := strings.IndexAny(destToken, " \t\"'"); sp >= 0 {
		destToken = destToken[:sp]
	}
	destToken = strings.TrimRight(destToken, ",;)")
	if destToken == "" {
		return "", "", "", false
	}
	h := destToken
	if splitHost, _, err := net.SplitHostPort(destToken); err == nil {
		h = splitHost
	}
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if h == "" {
		return "", "", "", false
	}

	tail := strings.TrimSpace(afterArrow[len(destToken):])
	if tail == "" {
		return "", "", "", false
	}
	lowerTail := strings.ToLower(tail)
	errIdx := strings.Index(lowerTail, "error:")
	if errIdx >= 0 {
		errMsg = strings.TrimSpace(tail[errIdx+len("error:"):])
	} else if !containsDirectFailureKeyword(lowerTail) {
		return "", "", "", false
	} else {
		errMsg = tail
	}
	errMsg = strings.TrimRight(strings.TrimSpace(errMsg), "\"'")
	if errMsg == "" {
		return "", "", "", false
	}
	errMsg = store.Redact(errMsg)
	if runes := []rune(errMsg); len(runes) > 160 {
		errMsg = string(runes[:160])
	}
	ts = extractLogTimestamp(line)
	return h, errMsg, ts, true
}

func containsDirectFailureKeyword(lower string) bool {
	for _, kw := range []string{
		"i/o timeout",
		"context deadline exceeded",
		"connection reset",
		"unexpected eof",
		"connection refused",
		"no route to host",
		"network is unreachable",
		"tls: handshake",
		"broken pipe",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return containsStandaloneWord(lower, "eof")
}

func containsStandaloneWord(s, word string) bool {
	isWordByte := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
	}
	for off := 0; off < len(s); {
		idx := strings.Index(s[off:], word)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(word)
		leftOK := start == 0 || !isWordByte(s[start-1])
		rightOK := end == len(s) || !isWordByte(s[end])
		if leftOK && rightOK {
			return true
		}
		off = start + 1
	}
	return false
}

func extractLogTimestamp(line string) string {
	idx := strings.Index(line, `time="`)
	if idx < 0 {
		return ""
	}
	rest := line[idx+len(`time="`):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 || end > 64 {
		return ""
	}
	return rest[:end]
}
