package meter

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// UsageQueryOptions describes the requested calendar window and collection state.
type UsageQueryOptions struct {
	Window                   string
	By                       string
	Compare                  bool
	Now                      time.Time
	Source                   string
	DaemonState              string
	SampleIntervalMS         int
	LiveCollectorInterrupted bool
	CoreStopped              bool
}

// UsageResponse is the shared data payload for live and offline usage views.
type UsageResponse struct {
	Source           string           `json:"source"`
	DaemonState      string           `json:"daemon_state"`
	CommitSeq        *uint64          `json:"commit_seq"`
	HasObservations  bool             `json:"has_observations"`
	LatestObservedAt *string          `json:"latest_observed_at"`
	PublishedAt      *string          `json:"published_at"`
	Window           UsageWindow      `json:"window"`
	Totals           UsageTotals      `json:"totals"`
	OverlappingGaps  []UsageGap       `json:"overlapping_gaps"`
	By               string           `json:"by"`
	Items            []UsageItem      `json:"items"`
	Comparison       *UsageComparison `json:"comparison"`
}

type UsageWindow struct {
	Kind              string `json:"kind"`
	StartAt           string `json:"start_at"`
	EndAt             string `json:"end_at"`
	Timezone          string `json:"timezone"`
	Coverage          string `json:"coverage"`
	HasGap            bool   `json:"has_gap"`
	SamplingAmbiguous bool   `json:"sampling_ambiguous"`
	OverflowTruncated bool   `json:"overflow_truncated"`
}

type UsageTotals struct {
	UploadBytes       int64 `json:"upload_bytes"`
	DownloadBytes     int64 `json:"download_bytes"`
	TotalBytes        int64 `json:"total_bytes"`
	ProxiedBytes      int64 `json:"proxied_bytes"`
	DirectBytes       int64 `json:"direct_bytes"`
	UnattributedBytes int64 `json:"unattributed_bytes"`
	GapIncludedBytes  int64 `json:"gap_included_bytes"`
	UnseenTailUnknown bool  `json:"unseen_tail_unknown"`
}

type UsageGap struct {
	GapID              int64  `json:"gap_id"`
	StartAt            string `json:"start_at"`
	EndAt              string `json:"end_at"`
	Reason             string `json:"reason"`
	ContinuousUpload   bool   `json:"continuous_upload"`
	ContinuousDownload bool   `json:"continuous_download"`
	StartUploadTotal   *int64 `json:"start_upload_total"`
	EndUploadTotal     *int64 `json:"end_upload_total"`
	GapUploadBytes     *int64 `json:"gap_upload_bytes"`
	StartDownloadTotal *int64 `json:"start_download_total"`
	EndDownloadTotal   *int64 `json:"end_download_total"`
	GapDownloadBytes   *int64 `json:"gap_download_bytes"`
}

type UsageItem struct {
	Key             string `json:"key"`
	TrafficClass    string `json:"traffic_class"`
	UploadBytes     *int64 `json:"upload_bytes"`
	DownloadBytes   *int64 `json:"download_bytes"`
	TotalBytes      *int64 `json:"total_bytes"`
	TelemetryStatus string `json:"telemetry_status"`
	Reason          string `json:"reason,omitempty"`
}

type UsageCompletedPeriod struct {
	StartAt       string `json:"start_at"`
	EndAt         string `json:"end_at"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	Coverage      string `json:"coverage"`
	HasGap        bool   `json:"has_gap"`
}

type UsageComparison struct {
	CurrentCompleted  UsageCompletedPeriod `json:"current_completed"`
	PreviousCompleted UsageCompletedPeriod `json:"previous_completed"`
	DeltaBytes        int64                `json:"delta_bytes"`
	DeltaPct          *float64             `json:"delta_pct"`
}

type calendarPeriod struct{ start, end time.Time }

func calendarStart(kind string, now time.Time) time.Time {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch kind {
	case "week":
		daysFromMonday := (int(day.Weekday()) + 6) % 7
		return day.AddDate(0, 0, -daysFromMonday)
	case "month":
		return time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, time.UTC)
	default:
		return day
	}
}

func calendarShift(kind string, start time.Time, periods int) time.Time {
	switch kind {
	case "week":
		return start.AddDate(0, 0, 7*periods)
	case "month":
		return start.AddDate(0, periods, 0)
	default:
		return start.AddDate(0, 0, periods)
	}
}

func completePeriods(kind string, start time.Time) (current, previous calendarPeriod) {
	last := calendarShift(kind, start, -1)
	return calendarPeriod{last, start}, calendarPeriod{calendarShift(kind, last, -1), last}
}

func usageDefaults(opts UsageQueryOptions) UsageQueryOptions {
	if opts.Window == "" {
		opts.Window = "day"
	}
	if opts.By == "" {
		opts.By = "summary"
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.Source == "" {
		opts.Source = "offline_snapshot"
	}
	if opts.DaemonState == "" {
		opts.DaemonState = "unknown"
		if opts.Source == "live_daemon" {
			opts.DaemonState = "running"
		}
	}
	return opts
}

func usageWindow(kind string, period calendarPeriod) UsageWindow {
	return UsageWindow{
		Kind: kind, Timezone: "UTC", Coverage: "incomplete",
		StartAt: FormatWireTimestamp(period.start), EndAt: FormatWireTimestamp(period.end),
	}
}

func newUsageResponse(opts UsageQueryOptions, period calendarPeriod) UsageResponse {
	return UsageResponse{
		Source: opts.Source, DaemonState: opts.DaemonState, By: opts.By,
		Window: usageWindow(opts.Window, period), Items: []UsageItem{}, OverlappingGaps: []UsageGap{},
	}
}

func completedPeriod(r UsageResponse) UsageCompletedPeriod {
	return UsageCompletedPeriod{
		StartAt: r.Window.StartAt, EndAt: r.Window.EndAt, Coverage: r.Window.Coverage, HasGap: r.Window.HasGap,
		UploadBytes: r.Totals.UploadBytes, DownloadBytes: r.Totals.DownloadBytes, TotalBytes: r.Totals.TotalBytes,
	}
}

func comparePeriods(current, previous UsageResponse) *UsageComparison {
	c := &UsageComparison{
		CurrentCompleted: completedPeriod(current), PreviousCompleted: completedPeriod(previous),
		DeltaBytes: current.Totals.TotalBytes - previous.Totals.TotalBytes,
	}
	if previous.Totals.TotalBytes != 0 {
		pct := math.Round(float64(c.DeltaBytes)/float64(previous.Totals.TotalBytes)*10000) / 100
		c.DeltaPct = &pct
	}
	return c
}

// QueryUsageEmpty projects an uninitialized home using the same calendar and wire schema.
func QueryUsageEmpty(opts UsageQueryOptions) UsageResponse {
	opts = usageDefaults(opts)
	start := calendarStart(opts.Window, opts.Now)
	result := newUsageResponse(opts, calendarPeriod{start, calendarShift(opts.Window, start, 1)})
	if opts.Compare {
		current, previous := completePeriods(opts.Window, start)
		result.Comparison = comparePeriods(newUsageResponse(opts, current), newUsageResponse(opts, previous))
	}
	return result
}

type usageMetadata struct {
	commitSeq                      uint64
	startedAt, lastAt, publishedAt sql.NullString
	dailyFloor                     sql.NullString
	enabled                        bool
}

// QueryUsage reads metadata, totals, gaps, and dimensions from one consistent
// SQLite snapshot. It accepts either a live writer or an offline reader handle.
func QueryUsage(ctx context.Context, db *sql.DB, opts UsageQueryOptions) (UsageResponse, error) {
	opts = usageDefaults(opts)
	switch opts.Window {
	case "day", "week", "month":
	default:
		return UsageResponse{}, fmt.Errorf("invalid usage window %q", opts.Window)
	}
	if opts.By != "summary" && !slices.Contains(dimensions[1:], opts.By) {
		return UsageResponse{}, fmt.Errorf("invalid usage dimension %q", opts.By)
	}
	if db == nil {
		return QueryUsageEmpty(opts), nil
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return UsageResponse{}, err
	}
	defer tx.Rollback()
	var meta usageMetadata
	if err := tx.QueryRowContext(ctx, `
		SELECT commit_seq, metering_started_at, metering_last_observed_at, published_at,
		       retention_daily_floor, COALESCE((SELECT metering_enabled FROM monitoring_config_snapshot WHERE id = 1), 1)
		FROM snapshot_meta WHERE id = 1
	`).Scan(&meta.commitSeq, &meta.startedAt, &meta.lastAt, &meta.publishedAt, &meta.dailyFloor, &meta.enabled); err != nil {
		return UsageResponse{}, err
	}

	start := calendarStart(opts.Window, opts.Now)
	result, err := readUsagePeriod(ctx, tx, opts, meta, calendarPeriod{start, calendarShift(opts.Window, start, 1)})
	if err != nil {
		return UsageResponse{}, err
	}
	result.CommitSeq = &meta.commitSeq
	result.HasObservations = meta.startedAt.Valid
	if result.LatestObservedAt, err = wireNullableTimestamp(meta.lastAt); err != nil {
		return UsageResponse{}, err
	}
	if opts.Source == "offline_snapshot" {
		if result.PublishedAt, err = wireNullableTimestamp(meta.publishedAt); err != nil {
			return UsageResponse{}, err
		}
	}
	if opts.Compare {
		current, previous := completePeriods(opts.Window, start)
		comparisonOpts := opts
		comparisonOpts.By = "summary"
		currentResult, err := readUsagePeriod(ctx, tx, comparisonOpts, meta, current)
		if err != nil {
			return UsageResponse{}, err
		}
		previousResult, err := readUsagePeriod(ctx, tx, comparisonOpts, meta, previous)
		if err != nil {
			return UsageResponse{}, err
		}
		result.Comparison = comparePeriods(currentResult, previousResult)
	}
	return result, tx.Commit()
}

func wireNullableTimestamp(value sql.NullString) (*string, error) {
	if !value.Valid {
		return nil, nil
	}
	t, err := ParseTimestamp(value.String)
	if err != nil {
		return nil, err
	}
	s := FormatWireTimestamp(t)
	return &s, nil
}

func verifiedWindow(opts UsageQueryOptions, meta usageMetadata, period calendarPeriod) (bool, error) {
	if !meta.enabled || !meta.startedAt.Valid || !meta.lastAt.Valid ||
		FormatTimestamp(period.start) < meta.startedAt.String ||
		(meta.dailyFloor.Valid && FormatUTCDay(period.start) < meta.dailyFloor.String) {
		return false, nil
	}
	latest, err := ParseTimestamp(meta.lastAt.String)
	if err != nil {
		return false, err
	}
	if !opts.Now.Before(period.end) {
		return !latest.Before(period.end), nil
	}
	if latest.Before(period.start) {
		return false, nil
	}
	if opts.Source == "offline_snapshot" {
		return !latest.Before(opts.Now), nil
	}
	freshFor := max(2*time.Duration(opts.SampleIntervalMS)*time.Millisecond, 5*time.Second)
	return opts.Now.Sub(latest) <= freshFor && !opts.LiveCollectorInterrupted && !opts.CoreStopped, nil
}

func readUsagePeriod(ctx context.Context, tx *sql.Tx, opts UsageQueryOptions, meta usageMetadata, period calendarPeriod) (UsageResponse, error) {
	r := newUsageResponse(opts, period)
	verified, err := verifiedWindow(opts, meta, period)
	if err != nil {
		return r, err
	}
	if verified {
		r.Window.Coverage = "complete"
	}
	startDay := FormatUTCDay(period.start)
	// An empty bound keeps the final supported day in the SQLite range.
	var endDay string
	if period.end.Year() <= 9999 {
		endDay = FormatUTCDay(period.end)
	}
	if err := r.readTotals(ctx, tx, startDay, endDay); err != nil {
		return r, err
	}
	if err := r.readGaps(ctx, tx, period); err != nil {
		return r, err
	}
	if opts.By != "summary" {
		if err := r.readItems(ctx, tx, startDay, endDay); err != nil {
			return r, err
		}
	}
	return r, nil
}

func (r *UsageResponse) addTotal(up, down int64, class string, fromGap bool) error {
	t := &r.Totals
	sum, err := (usageCounts{upload: t.UploadBytes, download: t.DownloadBytes}).add(usageCounts{upload: up, download: down})
	if err != nil {
		return err
	}
	t.UploadBytes, t.DownloadBytes = sum.upload, sum.download
	t.TotalBytes = sum.upload + sum.download
	switch class {
	case "proxied":
		t.ProxiedBytes += up + down
	case "direct":
		t.DirectBytes += up + down
	case "unattributed":
		t.UnattributedBytes += up + down
	}
	if fromGap {
		t.GapIncludedBytes += up + down
	}
	return nil
}

func (r *UsageResponse) readTotals(ctx context.Context, tx *sql.Tx, startDay, endDay string) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT traffic_class, upload_bytes, download_bytes, sampling_ambiguous, overflow_truncated
		FROM usage_daily WHERE utc_day >= ?1 AND (?2 = '' OR utc_day < ?2) AND dimension = 'total'
	`, startDay, endDay)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var class string
		var up, down int64
		var ambiguous, truncated bool
		if err := rows.Scan(&class, &up, &down, &ambiguous, &truncated); err != nil {
			return err
		}
		if err := r.addTotal(up, down, class, false); err != nil {
			return err
		}
		r.Window.SamplingAmbiguous = r.Window.SamplingAmbiguous || ambiguous
		r.Window.OverflowTruncated = r.Window.OverflowTruncated || truncated
	}
	return rows.Err()
}

func (r *UsageResponse) readGaps(ctx context.Context, tx *sql.Tx, period calendarPeriod) error {
	start := FormatTimestamp(period.start)
	var end string
	if period.end.Year() <= 9999 {
		end = FormatTimestamp(period.end)
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT gap_id, start_at, end_at, reason, continuous_upload, continuous_download,
		       start_upload_total, end_upload_total, gap_upload_bytes,
		       start_download_total, end_download_total, gap_download_bytes
		FROM telemetry_gaps WHERE (?1 = '' OR start_at < ?1)
		  AND (end_at > ?2 OR (start_at = end_at AND end_at = ?2))
		ORDER BY start_at, end_at, gap_id
	`, end, start)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var g UsageGap
		if err := rows.Scan(&g.GapID, &g.StartAt, &g.EndAt, &g.Reason, &g.ContinuousUpload, &g.ContinuousDownload,
			&g.StartUploadTotal, &g.EndUploadTotal, &g.GapUploadBytes, &g.StartDownloadTotal,
			&g.EndDownloadTotal, &g.GapDownloadBytes); err != nil {
			return err
		}
		r.Window.HasGap = true
		r.Totals.UnseenTailUnknown = r.Totals.UnseenTailUnknown || g.Reason == "core_replaced_tail"
		contained := g.StartAt >= start && (end == "" || g.EndAt <= end)
		if contained {
			var up, down int64
			if g.GapUploadBytes != nil {
				up = *g.GapUploadBytes
			}
			if g.GapDownloadBytes != nil {
				down = *g.GapDownloadBytes
			}
			if err := r.addTotal(up, down, "unattributed", true); err != nil {
				return err
			}
		}
		if !contained || !g.ContinuousUpload || !g.ContinuousDownload {
			r.Window.Coverage = "incomplete"
			s, err := wireNullableTimestamp(sql.NullString{String: g.StartAt, Valid: true})
			if err != nil {
				return err
			}
			e, err := wireNullableTimestamp(sql.NullString{String: g.EndAt, Valid: true})
			if err != nil {
				return err
			}
			g.StartAt, g.EndAt = *s, *e
			r.OverlappingGaps = append(r.OverlappingGaps, g)
		}
	}
	return rows.Err()
}

func (r *UsageResponse) readItems(ctx context.Context, tx *sql.Tx, startDay, endDay string) error {
	byKey, err := readItemBuckets(ctx, tx, r.By, startDay, endDay)
	if err != nil {
		return err
	}
	for key, counts := range byKey {
		total := counts.upload + counts.download
		status := "measured"
		if key.class == "unknown" {
			status = "unknown"
		}
		r.Items = append(r.Items, UsageItem{
			Key: key.key, TrafficClass: key.class, UploadBytes: &counts.upload,
			DownloadBytes: &counts.download, TotalBytes: &total, TelemetryStatus: status,
		})
	}
	if r.By == "route" {
		rows, err := tx.QueryContext(ctx, `SELECT route_name FROM route_inventory_snapshot WHERE route_type = 'external'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := UsageItem{TrafficClass: "unknown", TelemetryStatus: "unknown", Reason: "external_route"}
			if err := rows.Scan(&item.Key); err != nil {
				return err
			}
			r.Items = append(r.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	slices.SortFunc(r.Items, func(a, b UsageItem) int {
		var aBytes, bBytes int64 = -1, -1
		if a.TotalBytes != nil {
			aBytes = *a.TotalBytes
		}
		if b.TotalBytes != nil {
			bBytes = *b.TotalBytes
		}
		switch {
		case aBytes > bBytes:
			return -1
		case aBytes < bBytes:
			return 1
		case a.Key != b.Key:
			return strings.Compare(a.Key, b.Key)
		default:
			return strings.Compare(a.TrafficClass, b.TrafficClass)
		}
	})
	return nil
}

func readItemBuckets(ctx context.Context, tx *sql.Tx, dimension, startDay, endDay string) (bucketRows, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT dim_key, traffic_class, upload_bytes, download_bytes
		FROM usage_daily WHERE utc_day >= ?1 AND (?2 = '' OR utc_day < ?2) AND dimension = ?3
	`, startDay, endDay, dimension)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make(bucketRows)
	for rows.Next() {
		var key bucketKey
		var counts usageCounts
		if err := rows.Scan(&key.key, &key.class, &counts.upload, &counts.download); err != nil {
			return nil, err
		}
		if key.key == "" || (key.key == "unknown" && (dimension == "process" || dimension == "domain" || dimension == "node")) {
			key.key, key.class = "unknown", "unknown"
		}
		if err := items.add(key, counts); err != nil {
			return nil, err
		}
	}
	return items, rows.Err()
}

// RouteInventoryEntry is the desired or published route state captured by the daemon.
type RouteInventoryEntry struct {
	RouteName string
	RouteType string
	Status    string
	Reason    string
}

// SyncRouteInventorySnapshot atomically replaces the current route inventory when it changes.
func SyncRouteInventorySnapshot(ctx context.Context, s *Store, routes []RouteInventoryEntry, now time.Time) error {
	wanted := make(map[string]RouteInventoryEntry, len(routes))
	for _, route := range routes {
		if _, exists := wanted[route.RouteName]; exists {
			return fmt.Errorf("duplicate route inventory entry %q", route.RouteName)
		}
		wanted[route.RouteName] = route
	}
	tx, err := s.writerDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := readRouteInventory(ctx, tx)
	if err != nil {
		return err
	}
	equal := len(current) == len(wanted)
	for _, entry := range current {
		want, found := wanted[entry.RouteName]
		if !found || want != entry {
			equal = false
			break
		}
	}
	if equal {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM route_inventory_snapshot`); err != nil {
		return err
	}
	for _, route := range routes {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO route_inventory_snapshot (route_name, route_type, status, reason, updated_at)
			VALUES (?, ?, ?, ?, ?)
		`, route.RouteName, route.RouteType, route.Status, route.Reason, FormatTimestamp(now)); err != nil {
			return err
		}
	}
	if _, err := BumpCommitSeqTx(ctx, tx, nil, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.MarkDirty()
	return nil
}

func readRouteInventory(ctx context.Context, tx *sql.Tx) ([]RouteInventoryEntry, error) {
	rows, err := tx.QueryContext(ctx, `SELECT route_name, route_type, status, reason FROM route_inventory_snapshot`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var inventory []RouteInventoryEntry
	for rows.Next() {
		var entry RouteInventoryEntry
		if err := rows.Scan(&entry.RouteName, &entry.RouteType, &entry.Status, &entry.Reason); err != nil {
			return nil, err
		}
		inventory = append(inventory, entry)
	}
	return inventory, rows.Err()
}
