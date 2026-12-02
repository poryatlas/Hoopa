package sub

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SubscriptionUserinfo is a provider baseline. Optional limits can be unknown.
type SubscriptionUserinfo struct {
	Upload   int64      `json:"upload"`
	Download int64      `json:"download"`
	Total    *int64     `json:"total"`
	Expire   *time.Time `json:"expire"`
}

type userinfoField struct {
	count    int
	value    int64
	valid    bool
	overflow bool
}

// ParseSubscriptionUserinfo returns a baseline and the highest-precedence error code.
// An optional field can produce an error code alongside a valid baseline.
func ParseSubscriptionUserinfo(headers http.Header) (*SubscriptionUserinfo, string) {
	var header string
	found := false
	for name, values := range headers {
		if !strings.EqualFold(name, "Subscription-Userinfo") || len(values) == 0 {
			continue
		}
		if found || len(values) > 1 {
			return nil, "multiple_userinfo_headers"
		}
		header, found = values[0], true
	}
	if !found {
		return nil, ""
	}
	if len(header) > 1024 {
		return nil, "header_too_large"
	}

	fields := make(map[string]userinfoField, 4)
	for _, pair := range strings.Split(header, ";") {
		key, value, ok := strings.Cut(pair, "=")
		key = strings.ToLower(strings.Trim(key, " \t"))
		if !ok || key == "" || strings.ContainsAny(key, " \t\r\n") || strings.Contains(value, "=") {
			return nil, "invalid_syntax"
		}
		switch key {
		case "upload", "download", "total", "expire":
		default:
			continue
		}
		value = strings.Trim(value, " \t")
		var n int64
		var err error
		decimal := value != "" && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) == -1
		if decimal {
			n, err = strconv.ParseInt(value, 10, 64)
		} else if key == "upload" || key == "download" {
			return nil, "invalid_syntax"
		}
		fields[key] = userinfoField{
			count: fields[key].count + 1, value: n, valid: decimal && err == nil,
			overflow: errors.Is(err, strconv.ErrRange),
		}
	}

	upload, download, total, expire := fields["upload"], fields["download"], fields["total"], fields["expire"]
	if upload.count > 1 || download.count > 1 {
		return nil, "duplicate_userinfo_key"
	}
	code := ""
	if total.count > 1 || expire.count > 1 {
		code = "duplicate_userinfo_key"
	}
	requiredOverflow := upload.overflow || download.overflow || upload.value > math.MaxInt64-download.value
	if code == "" && (requiredOverflow || (upload.valid && download.valid && total.overflow)) {
		code = "userinfo_overflow"
	}
	if requiredOverflow || !upload.valid || !download.valid {
		if code == "" {
			code = "missing_required_fields"
		}
		return nil, code
	}

	info := &SubscriptionUserinfo{Upload: upload.value, Download: download.value}
	if total.count == 1 && total.valid {
		info.Total = &total.value
	}
	if expire.count == 1 {
		const maxExpireSeconds = 253402300799
		switch {
		case expire.overflow || expire.value > maxExpireSeconds:
			if code == "" {
				code = "invalid_expire_timestamp"
			}
		case expire.valid && expire.value > 0:
			timestamp := time.Unix(expire.value, 0).UTC()
			info.Expire = &timestamp
		}
	}
	return info, code
}
