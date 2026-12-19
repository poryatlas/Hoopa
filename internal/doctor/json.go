package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

var errObject = errors.New("invalid diagnostic JSON object")

// DecodeObject validates bounded adapter and echo replies. Their fields are
// lowercase and closed, unlike the additive v1 control protocol.
func DecodeObject(data []byte, dst any, strict bool) error {
	return DecodeObjectContext(context.Background(), data, dst, strict)
}

// DecodeObjectContext also checks ignored fields. encoding/json otherwise
// silently accepts duplicate keys, case aliases and malformed UTF-8.
func DecodeObjectContext(ctx context.Context, data []byte, dst any, strict bool) error {
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 || trim[0] != '{' || !utf8.Valid(data) {
		return errObject
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !uniqueValue(ctx, dec, strict) {
		return errObject
	}
	if _, err := dec.Token(); err != io.EOF {
		return errObject
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if strict {
		dec.DisallowUnknownFields()
	}
	if dec.Decode(dst) != nil {
		return errObject
	}
	return ctx.Err()
}

// encoding/json matches struct fields with Unicode simple folding. Use one
// representative per fold cycle, choosing lowercase for ASCII protocol keys.
func foldField(r rune) rune {
	if r >= utf8.RuneSelf {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
	}
	if 'A' <= r && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

func uniqueValue(ctx context.Context, dec *json.Decoder, strict bool) bool {
	if ctx.Err() != nil {
		return false
	}
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			folded := strings.Map(foldField, name)
			if err != nil || !ok || strict && name != folded || seen[folded] {
				return false
			}
			seen[folded] = true
			if !uniqueValue(ctx, dec, strict) {
				return false
			}
		}
	case json.Delim('['):
		for dec.More() {
			if !uniqueValue(ctx, dec, strict) {
				return false
			}
		}
	default:
		return true
	}
	_, err = dec.Token()
	return err == nil
}
