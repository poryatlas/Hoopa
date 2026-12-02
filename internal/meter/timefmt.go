package meter

import (
	"fmt"
	"time"
)

// TimestampLayout is the canonical fixed-width 9-digit fractional UTC ISO-8601
// layout (exact 30-byte ASCII) required for all SQLite TEXT timestamp columns
// so SQLite lexical ordering (<, <=, >=, >, BETWEEN, ORDER BY) matches exact
// chronological order across all years 0001..9999 including whole seconds.
const (
	TimestampLayout = "2006-01-02T15:04:05.000000000Z"
	DayLayout       = "2006-01-02"
)

// FormatTimestamp encodes t in UTC using fixed-width 9-digit nanosecond layout.
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format(TimestampLayout)
}

// FormatTimestampPtr encodes a nullable timestamp pointer.
func FormatTimestampPtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := FormatTimestamp(*t)
	return &s
}

// ParseTimestamp decodes a fixed-width UTC timestamp (or valid RFC3339Nano).
func ParseTimestamp(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	t, err := time.Parse(TimestampLayout, raw)
	if err == nil {
		return t.UTC(), nil
	}
	t, err = time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}

// FormatHourBucket returns the fixed-width 9-digit UTC hour start timestamp
// ("YYYY-MM-DDTHH:00:00.000000000Z") matching data-model.md §2.5.
func FormatHourBucket(t time.Time) string {
	u := t.UTC()
	hour := time.Date(u.Year(), u.Month(), u.Day(), u.Hour(), 0, 0, 0, time.UTC)
	return hour.Format(TimestampLayout)
}

// FormatUTCDay returns the UTC calendar day key ("YYYY-MM-DD").
func FormatUTCDay(t time.Time) string {
	return t.UTC().Format(DayLayout)
}

// FormatWireTimestamp formats a timestamp for JSON API responses (RFC3339Nano UTC).
func FormatWireTimestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}
