package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

// RenderEvent contains the persisted event and its associated incident context
// used to render a delivery. Context is a JSON object.
type RenderEvent struct {
	EventID           string          `json:"event_id"`
	EventType         string          `json:"event_type"`
	Severity          string          `json:"severity"`
	Transition        string          `json:"transition"`
	ScopeKind         string          `json:"scope_kind"`
	ScopeName         string          `json:"scope_name"`
	AffectedRoutes    []string        `json:"affected_routes"`
	Summary           string          `json:"summary"`
	Context           json.RawMessage `json:"context"`
	DiagnosticCommand string          `json:"diagnostic_command"`
	DoctorCommand     string          `json:"doctor_command"`
	OccurrenceCount   int             `json:"occurrence_count"`
	CreatedAt         string          `json:"created_at"`
}

// RenderPayload renders the channel's frozen preset and the supplied event as JSON.
func RenderPayload(target FrozenTarget, ev RenderEvent) ([]byte, error) {
	if ev.AffectedRoutes == nil {
		ev.AffectedRoutes = []string{}
	}
	if len(ev.Context) == 0 {
		ev.Context = json.RawMessage("{}")
	}
	var contextFields map[string]json.RawMessage
	if err := json.Unmarshal(ev.Context, &contextFields); err != nil || contextFields == nil {
		return nil, notifyValidation("invalid_event_context")
	}
	if createdAt, err := meter.ParseTimestamp(ev.CreatedAt); err == nil {
		ev.CreatedAt = meter.FormatWireTimestamp(createdAt)
	}

	type textBody struct {
		Text string `json:"text"`
	}
	if target.ChannelType == "dingtalk" {
		type markdown struct {
			Title string `json:"title"`
			Text  string `json:"text"`
		}
		title, body := renderAlertText(ev, contextFields, true)
		return json.Marshal(struct {
			MsgType  string   `json:"msgtype"`
			Markdown markdown `json:"markdown"`
		}{MsgType: "markdown", Markdown: markdown{Title: title, Text: body}})
	}
	if target.ChannelType != "webhook" {
		return nil, notifyValidation("unsupported_channel_type")
	}

	switch target.Preset {
	case "", "generic":
		return json.Marshal(struct {
			SchemaVersion string `json:"schema_version"`
			RenderEvent
		}{SchemaVersion: store.SchemaVersion, RenderEvent: ev})
	case "feishu":
		title, body := renderAlertText(ev, contextFields, false)
		return json.Marshal(struct {
			MsgType string   `json:"msg_type"`
			Content textBody `json:"content"`
		}{MsgType: "text", Content: textBody{Text: title + "\n" + body}})
	case "slack":
		title, body := renderAlertText(ev, contextFields, true)
		return json.Marshal(textBody{Text: title + "\n" + body})
	case "telegram":
		title, body := renderAlertText(ev, contextFields, false)
		return json.Marshal(struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}{ChatID: target.TelegramChatID, Text: title + "\n" + body})
	case "custom":
		return renderCustomPayload(target.CustomBodyTemplate, ev)
	default:
		return nil, notifyValidation("unsupported_webhook_preset")
	}
}

func renderAlertText(ev RenderEvent, fields map[string]json.RawMessage, markdown bool) (title, body string) {
	title = fmt.Sprintf("[Hoopa %s] %s (%s)", ev.Severity, ev.EventType, ev.ScopeName)
	check, doctor := ev.DiagnosticCommand, ev.DoctorCommand
	if markdown {
		check, doctor = "`"+check+"`", "`"+doctor+"`"
	}
	parts := make([]string, 0, len(fields))
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		raw := fields[key]
		var value string
		var items []string
		switch {
		case raw[0] == '"' && json.Unmarshal(raw, &value) == nil:
		case raw[0] == '[' && json.Unmarshal(raw, &items) == nil:
			value = "[" + strings.Join(items, ", ") + "]"
		default:
			var compact bytes.Buffer
			_ = json.Compact(&compact, raw)
			value = compact.String()
		}
		parts = append(parts, key+"="+value)
	}
	summary := strings.Join(parts, ", ")
	if summary == "" {
		summary = "{}"
	}
	body = fmt.Sprintf("%s\nContext: %s\nEvent ID: %s\nCheck: %s\nDoctor: %s",
		ev.Summary, summary, ev.EventID, check, doctor)
	return title, body
}

func renderCustomPayload(template string, ev RenderEvent) ([]byte, error) {
	if err := validateCustomBody(template); err != nil {
		return nil, err
	}
	// Encode the typed values together, then replace only template tokens.
	// Substitution never rescans content introduced by the event.
	data, err := json.Marshal(ev)
	if err != nil {
		return nil, notifyValidation("invalid_event_payload")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, notifyValidation("invalid_event_payload")
	}
	body := customTemplateToken.ReplaceAllStringFunc(template, func(token string) string {
		if token[0] == '"' {
			return token
		}
		return string(fields[token[2:len(token)-2]])
	})
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(body)); err != nil {
		return nil, notifyValidation("invalid_event_payload")
	}
	return compact.Bytes(), nil
}

// SignDingTalkURL sets the attempt timestamp and URL-encoded signature.
// The returned sign is the raw Base64 value.
func SignDingTalkURL(baseURL, secret string, now time.Time) (signedURL string, timestampMS int64, sign string, err error) {
	if err := store.ValidateFetchURL(baseURL); err != nil {
		return "", 0, "", notifyValidation("invalid_webhook_url")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.User != nil {
		return "", 0, "", notifyValidation("invalid_webhook_url")
	}
	timestampMS = now.UnixMilli()
	timestamp := strconv.FormatInt(timestampMS, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "\n" + secret))
	sign = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	query := u.Query()
	query.Set("timestamp", timestamp)
	query.Set("sign", sign)
	u.RawQuery = query.Encode()
	return u.String(), timestampMS, sign, nil
}
