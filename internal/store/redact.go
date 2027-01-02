package store

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const redacted = "<redacted>"

const credentialKeys = `secret|password|uuid|psk|auth[-_]str|auth[-_]?key|private[-_]key|pre[-_]shared[-_]key|authorization|(?:(?:access|refresh|id)[-_]?)?token|api[-_]key|x[-_]api[-_]key|(?:raw|subscription|webhook)[-_]?(?:url|token|secret)|client[-_]secret|bot[-_]token|sign(?:ature)?|cookie|set[-_]cookie`

const urlOpeners, urlClosers = "'([{", "')]}"

var (
	credentialKey            = regexp.MustCompile(`(?i)^(?:` + credentialKeys + `)$`)
	credentialLineAssign     = regexp.MustCompile(`(?im)^([ \t]*["']?(?:` + credentialKeys + `)["']?[ \t]*(?:=[ \t]*|:[ \t]+))[^\r\n]+`)
	credentialLineTightColon = regexp.MustCompile(`(?im)^([ \t]*["']?(?:` + credentialKeys + `)["']?:)[^:\r\n][^\r\n]*`)
	credentialTextAssign     = regexp.MustCompile(`(?i)(\b(?:` + credentialKeys + `)\b["']?[ \t]*(?:=[ \t]*|:[ \t]+))(?:"(?:\\.|[^"\\\r\n])*"|'(?:''|[^'\r\n])*'|[^ \t\r\n,;\]}]+)`)
	credentialTextTightColon = regexp.MustCompile(`(?i)(\b(?:` + credentialKeys + `)\b["']?:)(?:"(?:\\.|[^"\\\r\n])*"|'(?:''|[^'\r\n])*'|[^: \t\r\n,;\]}][^ \t\r\n,;\]}]*)`)
	authorizationText        = regexp.MustCompile(`(?i)(\bauthorization\b["']?[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\\r\n])*"|'(?:''|[^'\r\n])*'|[^\r\n]+)`)
	bearerToken              = regexp.MustCompile(`(?i)(\bBearer[ \t]+)[^\s"'<>\\,;\]}]+`)
	tailscaleKeyToken        = regexp.MustCompile(`(?i)(?:tskey-[a-z0-9_-]+|gh[pousr]_[a-z0-9_]+|github_pat_[a-z0-9_]+)`)
	urlSchemeStart           = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)
	urlItemSeparator         = regexp.MustCompile(`[,;)\]}']['(\[{]*(?:[A-Za-z0-9_.-]+[:=]['(\[{]*)?$`)
	privateKeyBlock          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
)

// SensitiveField identifies structured credentials that are redacted in full.
func SensitiveField(name string) bool { return credentialKey.MatchString(name) }

// CredentialBearing reports recognized credentials in an identifier or endpoint,
// including percent-escaped forms that can appear in HTTP paths.
func CredentialBearing(value string, secrets ...string) bool {
	for {
		if Redact(value, secrets...) != value {
			return true
		}
		decoded, err := url.PathUnescape(value)
		if err != nil || decoded == value {
			return false
		}
		value = decoded
	}
}

// RedactIdentifier keeps ordinary scope names and gives sensitive names a
// stable opaque identity for event matching, incident resolution and replay.
func RedactIdentifier(value string, secrets ...string) string {
	if CredentialBearing(value, secrets...) {
		return "redacted-" + SHA256Hex([]byte(value))
	}
	return value
}

// RedactValue copies JSON-shaped data and scrubs credentials at every depth.
// auth_url is handled as a regular URL, preserving a clean interactive login
// URL while still redacting credentials in the URL or in extraSecrets.
func RedactValue(v any, extraSecrets ...string) any {
	switch typed := v.(type) {
	case json.Number:
		return typed
	case json.RawMessage:
		if !json.Valid(typed) {
			return redacted
		}
		decoder := json.NewDecoder(bytes.NewReader(typed))
		decoder.UseNumber()
		var decoded any
		if err := decoder.Decode(&decoded); err != nil {
			return redacted
		}
		return RedactValue(decoded, extraSecrets...)
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.String:
		return Redact(value.String(), extraSecrets...)
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return v
		}
		var cleaned map[string]any
		if !value.IsNil() {
			cleaned = make(map[string]any, value.Len())
			for iter := value.MapRange(); iter.Next(); {
				key := iter.Key().String()
				safeKey := Redact(key, extraSecrets...)
				if SensitiveField(key) {
					cleaned[safeKey] = redacted
				} else {
					cleaned[safeKey] = RedactValue(iter.Value().Interface(), extraSecrets...)
				}
			}
		}
		return cleaned
	case reflect.Array, reflect.Slice:
		if value.Kind() == reflect.Slice && value.IsNil() {
			return v
		}
		cleaned := make([]any, value.Len())
		for i := range cleaned {
			cleaned[i] = RedactValue(value.Index(i).Interface(), extraSecrets...)
		}
		return cleaned
	default:
		return v
	}
}

// Redact removes credentials from diagnostic text. Callers that handle
// subscription URLs or other opaque secrets pass their original values so
// they can be removed even when the value has no recognizable secret syntax.
func Redact(text string, sensitive ...string) string {
	text = privateKeyBlock.ReplaceAllString(text, redacted)
	if len(sensitive) > 0 {
		values := slices.Clone(sensitive)
		sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
		replacements := make([]string, 0, 2*len(values))
		for _, value := range values {
			if value != "" {
				replacements = append(replacements, value, redacted)
			}
		}
		text = strings.NewReplacer(replacements...).Replace(text)
	}
	text = redactURLsInText(text, RedactURL)
	text = authorizationText.ReplaceAllString(text, "${1}"+redacted)
	text = bearerToken.ReplaceAllString(text, "${1}"+redacted)
	text = tailscaleKeyToken.ReplaceAllString(text, redacted)
	text = credentialLineAssign.ReplaceAllString(text, "${1}"+redacted)
	text = credentialLineTightColon.ReplaceAllString(text, "${1}"+redacted)
	text = credentialTextAssign.ReplaceAllString(text, "${1}"+redacted)
	return credentialTextTightColon.ReplaceAllString(text, "${1}"+redacted)
}

// RedactPrivateURLs also hides URL hosts and paths, which can contain opaque
// subscription credentials even when there is no userinfo or query string.
func RedactPrivateURLs(text string) string {
	return Redact(redactURLsInText(text, func(string) string { return redacted }))
}

func redactURLsInText(text string, redactURL func(string) string) string {
	var out strings.Builder
	start := 0
	for end := 0; end < len(text); end++ {
		if isURLHardStop(text[end]) {
			if start < end {
				redactURLToken(&out, text[start:end], redactURL)
			}
			out.WriteByte(text[end])
			start = end + 1
		}
	}
	if start < len(text) {
		redactURLToken(&out, text[start:], redactURL)
	}
	return out.String()
}

func redactURLToken(out *strings.Builder, tok string, redactURL func(string) string) {
	schemes := urlSchemeStart.FindAllStringIndex(tok, -1)
	if len(schemes) == 0 {
		out.WriteString(tok)
		return
	}

	start := schemes[0][0]
	prefix := urlPrefixStart(tok, start, 0)
	out.WriteString(tok[:prefix])
	open, close := urlWrapper(tok[prefix:start])
	query, depth := false, 0

	// Consecutive scheme matches bound each gap. Keep an ambiguous embedded
	// URL in the current query or fragment until an explicit closing delimiter.
	for i := 1; i < len(schemes); i++ {
		prevEnd, nextStart := schemes[i-1][1], schemes[i][0]
		gap := tok[prevEnd:nextStart]
		query = query || strings.ContainsAny(gap, "?#")
		sep := urlItemSeparator.FindStringIndex(gap)
		splitAt := -1
		if sep != nil {
			splitAt = sep[0]
		} else if idx := strings.LastIndexAny(gap, ",;)]}'"); idx >= 0 {
			splitAt = idx
		}
		if query {
			if splitAt < 0 || !urlWrapperClosed(gap, splitAt, open, close, depth) {
				depth = urlWrapperDepth(gap, open, close, depth)
				continue
			}
		} else if splitAt < 0 {
			// Still in authority/path (no ? or # yet): a second scheme:// inside
			// the same token cannot belong to the first URL's path. Split cleanly
			// before the next scheme so its credentials are redacted independently.
			splitAt = len(gap)
		}

		end := prevEnd + splitAt
		out.WriteString(redactTextURL(tok[prefix:start], tok[start:end], redactURL))
		nextFloor := end
		if splitAt < len(gap) {
			nextFloor = end + 1
		}
		prefix = urlPrefixStart(tok, nextStart, nextFloor)
		out.WriteString(tok[end:prefix])
		start = nextStart
		open, close = urlWrapper(tok[prefix:start])
		query, depth = false, 0
	}
	out.WriteString(redactTextURL(tok[prefix:start], tok[start:], redactURL))
}

func urlPrefixStart(tok string, start, floor int) int {
	for start > floor && strings.IndexByte(urlOpeners, tok[start-1]) >= 0 {
		start--
	}
	return start
}

func urlWrapper(prefix string) (open, close byte) {
	if prefix == "" {
		return 0, 0
	}
	open = prefix[len(prefix)-1]
	return open, urlClosers[strings.IndexByte(urlOpeners, open)]
}

func urlWrapperClosed(gap string, sep int, open, close byte, depth int) bool {
	if open == 0 {
		return false
	}
	end := sep
	if strings.IndexByte(urlClosers, gap[sep]) >= 0 {
		end++
	}
	tail := len(strings.TrimRight(gap[:end], urlClosers))
	count := strings.Count(gap[tail:end], string(close))
	if open == '\'' {
		return count > 0
	}
	// A bracket belonging to the URL (such as an IPv6 bracket) cannot
	// close the surrounding wrapper.
	return count > 0 && count > urlWrapperDepth(gap[:tail], open, close, depth)
}

func urlWrapperDepth(gap string, open, close byte, depth int) int {
	if open != 0 && open != '\'' {
		for i := range len(gap) {
			switch gap[i] {
			case open:
				depth++
			case close:
				if depth > 0 {
					depth--
				}
			}
		}
	}
	return depth
}

func isURLHardStop(b byte) bool {
	return b <= ' ' || b == '"' || b == '<' || b == '>' || b == '\\' || b == '`'
}

func redactTextURL(prefix, raw string, redactURL func(string) string) string {
	end := len(raw)
	lo, hi := 0, len(prefix)-1
	// Skip trailing prose punctuation when locating closing delimiters.
	tail := len(strings.TrimRight(raw, ".,;:!?"))
	var excess [3]int
	counted := false
closers:
	for tail > 0 {
		ch := raw[tail-1]
		group := strings.IndexByte(urlClosers[1:], ch)
		switch {
		case lo <= hi && ch == urlClosers[strings.IndexByte(urlOpeners, prefix[lo])]:
			lo++
		case lo <= hi && ch == urlClosers[strings.IndexByte(urlOpeners, prefix[hi])]:
			hi--
		case group >= 0:
			// Peel unbalanced outer closers without disturbing balanced IPv6
			// brackets. Count them once even if the suffix is very long.
			if !counted {
				for i := range excess {
					excess[i] = strings.Count(raw[:tail], string(urlClosers[i+1])) -
						strings.Count(raw[:tail], string(urlOpeners[i+1]))
				}
				counted = true
			}
			if excess[group] <= 0 {
				break closers
			}
		default:
			break closers
		}
		if counted && group >= 0 {
			excess[group]--
		}
		tail--
		end = tail
	}
	return prefix + redactURL(raw[:end]) + raw[end:]
}

// RedactURL retains the displayable endpoint and removes all userinfo, query
// values and fragments. Proxy subscription URIs carry secrets in their body.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return redacted
	}
	switch u.Scheme {
	case "vmess", "vless", "trojan", "ss", "ssr", "hysteria", "hysteria2", "tuic", "snell", "anytls", "mieru", "ssh", "wireguard":
		return redacted
	}
	if u.User == nil && !strings.ContainsAny(raw, "?#") {
		return raw
	}
	u.User = nil
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.ForceQuery = false
	return u.String()
}

// RedactWebhookURL returns only the non-secret origin (scheme://host[:port]),
// stripping paths, queries, userinfo, and fragments so embedded webhook path
// tokens (Slack, Feishu, Telegram, custom) are never exposed.
func RedactWebhookURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return redacted
	}
	return u.Scheme + "://" + u.Host
}

// SanitizeExternalError produces a safe diagnostic string containing only the
// channel name, optional HTTP status code, and typed safe reason code — never
// echoing secret-file contents, raw headers, invalid JSON tokens, or remote
// response bodies.
func SanitizeExternalError(channelName string, httpStatus int, reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "delivery_failed"
	}
	if httpStatus > 0 {
		return "channel " + channelName + ": " + reason + " (http " + itoa(httpStatus) + ")"
	}
	return "channel " + channelName + ": " + reason
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
