package cli

import (
	"encoding/json"
	"io"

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
	return store.RedactValue(json.RawMessage(encoded), sensitive...), nil
}
