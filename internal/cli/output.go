package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/poryatlas/hoopa/internal/store"
)

type envelope struct {
	SchemaVersion string           `json:"schema_version"`
	OK            bool             `json:"ok"`
	Data          any              `json:"data,omitempty"`
	Error         *store.ErrorInfo `json:"error,omitempty"`
}

func WriteSuccess(w io.Writer, data any, sensitive ...string) error {
	value, err := redactJSON(data, sensitive)
	if err != nil {
		return err
	}
	if value == nil {
		value = map[string]any{}
	}
	return writeJSON(w, envelope{SchemaVersion: store.SchemaVersion, OK: true, Data: value})
}

func WriteError(w io.Writer, err error, sensitive ...string) error {
	info := describeError(err)
	info.Message = store.Redact(info.Message, sensitive...)
	if info.Details != nil {
		data, err := redactJSON(info.Details, sensitive)
		if err != nil {
			return err
		}
		info.Details = data.(map[string]any)
	}
	return writeJSON(w, envelope{SchemaVersion: store.SchemaVersion, Error: &info})
}

// WriteEvent emits one versioned NDJSON object and preserves its event fields.
func WriteEvent(w io.Writer, fields map[string]any, sensitive ...string) error {
	event := make(map[string]any, len(fields)+1)
	for key, value := range fields {
		event[key] = value
	}
	event["schema_version"] = store.SchemaVersion
	value, err := redactJSON(event, sensitive)
	if err != nil {
		return err
	}
	return writeJSON(w, value)
}

func writeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(value)
}

func redactJSON(data any, sensitive []string) (any, error) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return redactValue(value, sensitive), nil
}

func redactValue(value any, sensitive []string) any {
	switch value := value.(type) {
	case string:
		if strings.Contains(value, "://") && !strings.ContainsFunc(value, unicode.IsSpace) {
			// Supplied secrets may cover a whole URL, including its query.
			hasSecret := slices.ContainsFunc(sensitive, func(secret string) bool {
				return secret != "" && strings.Contains(value, secret)
			})
			if parsed, err := url.Parse(value); !hasSecret && err == nil && parsed.Scheme != "" {
				value = store.RedactURL(value)
			}
		}
		return store.Redact(value, sensitive...)
	case []any:
		for i, item := range value {
			value[i] = redactValue(item, sensitive)
		}
	case map[string]any:
		for key, item := range value {
			if store.SensitiveField(key) {
				value[key] = "<redacted>"
			} else {
				value[key] = redactValue(item, sensitive)
			}
		}
	}
	return value
}
