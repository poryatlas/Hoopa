package meter

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"time"
)

// UsageQueryOptions describes the requested calendar window and collection state.
type UsageQueryOptions struct {
	Window                   string
	By                       string
	Compare                  bool
	Timezone                 string
	Location                 *time.Location
	Top                      int
	Trend                    string
	Now                      time.Time
	Source                   string
	DaemonState              string
	SampleIntervalMS         int
	LiveCollectorInterrupted bool
	CoreStopped              bool
}

// UsageResponse is the shared data payload for live and offline usage views.
type UsageResponse struct {
	Source           string            `json:"source"`
	DaemonState      string            `json:"daemon_state"`
	CommitSeq        *uint64           `json:"commit_seq"`
	HasObservations  bool              `json:"has_observations"`
	LatestObservedAt *string           `json:"latest_observed_at"`
	PublishedAt      *string           `json:"published_at"`
	Window           UsageWindow       `json:"window"`
	Totals           UsageTotals       `json:"totals"`
	OverlappingGaps  []UsageGap        `json:"overlapping_gaps"`
	By               string            `json:"by"`
	Items            []UsageItem       `json:"items"`
	Comparison       *UsageComparison  `json:"comparison"`
	Trend            []UsageTrendPoint `json:"trend,omitempty"`
}

type UsageWindow struct {
	Kind              string `json:"kind"`
	StartAt           string `json:"start_at"`
	EndAt             string `json:"end_at"`
	Timezone          string `json:"timezone"`
	TimezoneFallback  string `json:"timezone_fallback,omitempty"`
	Coverage          string `json:"coverage"`
	HasGap            bool   `json:"has_gap"`
	SamplingAmbiguous bool   `json:"sampling_ambiguous"`
	OverflowTruncated bool   `json:"overflow_truncated"`
}

type UsageTotals struct {
	UploadBytes       int64  `json:"upload_bytes"`
	DownloadBytes     int64  `json:"download_bytes"`
	TotalBytes        int64  `json:"total_bytes"`
	ProxiedBytes      int64  `json:"proxied_bytes"`
	DirectBytes       int64  `json:"direct_bytes"`
	UnattributedBytes int64  `json:"unattributed_bytes"`
	GapIncludedBytes  int64  `json:"gap_included_bytes"`
	UnseenTailUnknown bool   `json:"unseen_tail_unknown"`
	ObservedConns     *int64 `json:"observed_conns,omitempty"`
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
	ObservedConns   *int64 `json:"observed_conns,omitempty"`
	TelemetryStatus string `json:"telemetry_status"`
	Reason          string `json:"reason,omitempty"`
}

type UsageTrendPoint struct {
	Bucket        string `json:"bucket"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
	TotalBytes    int64  `json:"total_bytes"`
	ProxiedBytes  int64  `json:"proxied_bytes"`
	DirectBytes   int64  `json:"direct_bytes"`
	ObservedConns *int64 `json:"observed_conns,omitempty"`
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
	return calendarStartIn(kind, now, time.UTC)
}

func calendarStartIn(kind string, now time.Time, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	switch kind {
	case "week":
		daysFromMonday := (int(day.Weekday()) + 6) % 7
		return day.AddDate(0, 0, -daysFromMonday)
	case "month":
		return time.Date(day.Year(), day.Month(), 1, 0, 0, 0, 0, loc)
	default:
		return day
	}
}

func wholeHourUTC(t time.Time) bool {
	u := t.UTC()
	return u.Minute() == 0 && u.Second() == 0 && u.Nanosecond() == 0
}

func formatPeriodTimestamp(t time.Time, loc *time.Location) string {
	if loc == nil || loc == time.UTC {
		return FormatWireTimestamp(t)
	}
	return t.In(loc).Format(time.RFC3339Nano)
}

func timezoneLabel(t time.Time, loc *time.Location) string {
	if loc == nil || loc == time.UTC {
		return "UTC"
	}
	if name := loc.String(); name != "" && name != "Local" {
		return name
	}
	local := t.In(loc)
	zone, _ := local.Zone()
	offset := local.Format("-07:00")
	if zone != "" && zone != offset {
		return fmt.Sprintf("%s (%s)", zone, offset)
	}
	return offset
}

type usageCalendar struct {
	loc       *time.Location
	useHourly bool
	fallback  string
	start     time.Time
	primary   calendarPeriod
	current   calendarPeriod
	previous  calendarPeriod
}

func resolveUsageCalendar(opts UsageQueryOptions, detailFloor sql.NullString) usageCalendar {
	utcStart := calendarStartIn(opts.Window, opts.Now, time.UTC)
	utcCur, utcPrev := completePeriods(opts.Window, utcStart)
	utcCal := usageCalendar{
		loc:      time.UTC,
		start:    utcStart,
		primary:  calendarPeriod{utcStart, calendarShift(opts.Window, utcStart, 1)},
		current:  utcCur,
		previous: utcPrev,
	}
	if opts.Timezone != "local" {
		return utcCal
	}
	loc := opts.Location
	if loc == nil {
		loc = time.Local
	}
	localStart := calendarStartIn(opts.Window, opts.Now, loc)
	localEnd := calendarShift(opts.Window, localStart, 1)
	localCur, localPrev := completePeriods(opts.Window, localStart)

	_, startOff := localStart.Zone()
	_, endOff := localEnd.Zone()
	earliest := localStart
	boundaries := []time.Time{localStart, localEnd}
	if opts.Compare {
		earliest = localPrev.start
		boundaries = append(boundaries, localCur.start, localCur.end, localPrev.start, localPrev.end)
	}
	wholeHours := true
	allZeroOffset := startOff == 0 && endOff == 0
	for _, b := range boundaries {
		if !wholeHourUTC(b) {
			wholeHours = false
		}
		_, off := b.Zone()
		if off != 0 {
			allZeroOffset = false
		}
	}
	if allZeroOffset {
		return utcCal
	}
	hourlyCovered := !detailFloor.Valid || FormatTimestamp(earliest.UTC()) >= detailFloor.String
	if wholeHours && hourlyCovered {
		return usageCalendar{
			loc:       loc,
			useHourly: true,
			start:     localStart,
			primary:   calendarPeriod{localStart, localEnd},
			current:   localCur,
			previous:  localPrev,
		}
	}
	utcCal.fallback = "utc_daily_fallback"
	return utcCal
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
	if opts.Timezone == "" {
		opts.Timezone = "utc"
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

func usageWindow(kind string, period calendarPeriod, loc *time.Location, fallback string) UsageWindow {
	return UsageWindow{
		Kind:             kind,
		Timezone:         timezoneLabel(period.start, loc),
		TimezoneFallback: fallback,
		Coverage:         "incomplete",
		StartAt:          formatPeriodTimestamp(period.start, loc),
		EndAt:            formatPeriodTimestamp(period.end, loc),
	}
}

func newUsageResponse(opts UsageQueryOptions, period calendarPeriod, loc *time.Location, fallback string) UsageResponse {
	return UsageResponse{
		Source: opts.Source, DaemonState: opts.DaemonState, By: opts.By,
		Window: usageWindow(opts.Window, period, loc, fallback), Items: []UsageItem{}, OverlappingGaps: []UsageGap{},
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
	cal := resolveUsageCalendar(opts, sql.NullString{})
	result := newUsageResponse(opts, cal.primary, cal.loc, cal.fallback)
	if opts.Compare {
		result.Comparison = comparePeriods(
			newUsageResponse(opts, cal.current, cal.loc, cal.fallback),
			newUsageResponse(opts, cal.previous, cal.loc, cal.fallback),
		)
	}
	return result
}

type usageMetadata struct {
	commitSeq                      uint64
	startedAt, lastAt, publishedAt sql.NullString
	dailyFloor, detailFloor        sql.NullString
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
	if opts.By != "summary" && opts.By != "pool" && func() bool {
		for _, d := range dimensions[1:] {
			if d == opts.By {
				return false
			}
		}
		return true
	}() {
		return UsageResponse{}, fmt.Errorf("invalid usage dimension %q", opts.By)
	}
	switch opts.Timezone {
	case "utc", "local":
	default:
		return UsageResponse{}, fmt.Errorf("invalid usage timezone %q", opts.Timezone)
	}
	switch opts.Trend {
	case "", "hourly", "daily":
	default:
		return UsageResponse{}, fmt.Errorf("invalid usage trend %q", opts.Trend)
	}
	if opts.Top < 0 {
		return UsageResponse{}, fmt.Errorf("invalid usage top %d", opts.Top)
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
		       retention_daily_floor, detail_coverage_floor,
		       COALESCE((SELECT metering_enabled FROM monitoring_config_snapshot WHERE id = 1), 1)
		FROM snapshot_meta WHERE id = 1
	`).Scan(&meta.commitSeq, &meta.startedAt, &meta.lastAt, &meta.publishedAt, &meta.dailyFloor, &meta.detailFloor, &meta.enabled); err != nil {
		return UsageResponse{}, err
	}

	cal := resolveUsageCalendar(opts, meta.detailFloor)
	result, err := readUsagePeriod(ctx, tx, opts, meta, cal, cal.primary, true)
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
		comparisonOpts := opts
		comparisonOpts.By = "summary"
		comparisonOpts.Top = 0
		comparisonOpts.Trend = ""
		currentResult, err := readUsagePeriod(ctx, tx, comparisonOpts, meta, cal, cal.current, false)
		if err != nil {
			return UsageResponse{}, err
		}
		previousResult, err := readUsagePeriod(ctx, tx, comparisonOpts, meta, cal, cal.previous, false)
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

func verifiedWindow(opts UsageQueryOptions, meta usageMetadata, period calendarPeriod, useHourly bool) (bool, error) {
	if !meta.enabled || !meta.startedAt.Valid || !meta.lastAt.Valid ||
		FormatTimestamp(period.start) < meta.startedAt.String ||
		(meta.dailyFloor.Valid && FormatUTCDay(period.start) < meta.dailyFloor.String) ||
		(useHourly && meta.detailFloor.Valid && FormatTimestamp(period.start) < meta.detailFloor.String) {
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

func readUsagePeriod(ctx context.Context, tx *sql.Tx, opts UsageQueryOptions, meta usageMetadata, cal usageCalendar, period calendarPeriod, includeTrend bool) (UsageResponse, error) {
	r := newUsageResponse(opts, period, cal.loc, cal.fallback)
	verified, err := verifiedWindow(opts, meta, period, cal.useHourly)
	if err != nil {
		return r, err
	}
	if verified {
		r.Window.Coverage = "complete"
	}
	var startKey, endKey string
	if cal.useHourly {
		startKey = FormatHourBucket(period.start)
		if period.end.UTC().Year() <= 9999 {
			endKey = FormatHourBucket(period.end)
		}
	} else {
		startKey = FormatUTCDay(period.start)
		// An empty bound keeps the final supported day in the SQLite range.
		if period.end.Year() <= 9999 {
			endKey = FormatUTCDay(period.end)
		}
	}
	if err := r.readTotals(ctx, tx, cal.useHourly, period, startKey, endKey); err != nil {
		return r, err
	}
	if err := r.readGaps(ctx, tx, period); err != nil {
		return r, err
	}
	if opts.By != "summary" {
		if err := r.readItems(ctx, tx, cal.useHourly, period, startKey, endKey, opts.Top); err != nil {
			return r, err
		}
	}
	if includeTrend && opts.Trend != "" {
		if err := r.readTrend(ctx, tx, opts.Trend, cal, period); err != nil {
			return r, err
		}
	}
	return r, nil
}

func (r *UsageResponse) addTotal(up, down, conns int64, class string, fromGap bool) error {
	t := &r.Totals
	var curConns int64
	if t.ObservedConns != nil {
		curConns = *t.ObservedConns
	}
	sum, err := (usageCounts{upload: t.UploadBytes, download: t.DownloadBytes, conns: curConns}).add(usageCounts{upload: up, download: down, conns: conns})
	if err != nil {
		return err
	}
	t.UploadBytes, t.DownloadBytes = sum.upload, sum.download
	t.TotalBytes = sum.upload + sum.download
	if sum.conns > 0 {
		v := sum.conns
		t.ObservedConns = &v
	}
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

func (r *UsageResponse) readTotals(ctx context.Context, tx *sql.Tx, useHourly bool, period calendarPeriod, startKey, endKey string) error {
	table, col := "usage_daily", "utc_day"
	if useHourly {
		table, col = "usage_hourly", "bucket_hour"
	}
	hasConns, err := hasTelemetryColumn(ctx, tx, table, "conn_count")
	if err != nil {
		return err
	}
	connExpr := "0"
	if hasConns {
		connExpr = "conn_count"
	}
	truncExpr := "overflow_truncated"
	if useHourly {
		truncExpr = "0"
	}
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
		SELECT traffic_class, upload_bytes, download_bytes, %s, sampling_ambiguous, %s
		FROM %s WHERE %s >= ?1 AND (?2 = '' OR %s < ?2) AND dimension = 'total'
	`, connExpr, truncExpr, table, col, col), startKey, endKey)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var class string
		var up, down, conns int64
		var ambiguous, truncated bool
		if err := rows.Scan(&class, &up, &down, &conns, &ambiguous, &truncated); err != nil {
			return err
		}
		if err := r.addTotal(up, down, conns, class, false); err != nil {
			return err
		}
		r.Window.SamplingAmbiguous = r.Window.SamplingAmbiguous || ambiguous
		r.Window.OverflowTruncated = r.Window.OverflowTruncated || truncated
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if useHourly {
		startDay := FormatUTCDay(period.start)
		endDay := FormatUTCDay(period.end.Add(-time.Nanosecond))
		var hasOverflow bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM usage_daily
				WHERE utc_day >= ?1 AND utc_day <= ?2 AND dimension = 'total' AND overflow_truncated = 1
			)
		`, startDay, endDay).Scan(&hasOverflow); err != nil {
			return err
		}
		r.Window.OverflowTruncated = r.Window.OverflowTruncated || hasOverflow
	}
	return nil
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
			if err := r.addTotal(up, down, 0, "unattributed", true); err != nil {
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

func (r *UsageResponse) readItems(ctx context.Context, tx *sql.Tx, useHourly bool, period calendarPeriod, startKey, endKey string, top int) error {
	byKey, err := readItemBuckets(ctx, tx, useHourly, r.By, startKey, endKey)
	if err != nil {
		return err
	}
	if r.By == "pool" {
		hasPoolDaily, err := hasTelemetryTable(ctx, tx, "usage_pool_daily")
		if err != nil {
			return err
		}
		if hasPoolDaily {
			startDay := FormatUTCDay(period.start)
			endDay := FormatUTCDay(period.end.Add(-time.Nanosecond))
			var hasOverflow bool
			if err := tx.QueryRowContext(ctx, `
				SELECT EXISTS (
					SELECT 1 FROM usage_pool_daily
					WHERE utc_day >= ?1 AND utc_day <= ?2 AND overflow_truncated = 1
				)
			`, startDay, endDay).Scan(&hasOverflow); err != nil {
				return err
			}
			r.Window.OverflowTruncated = r.Window.OverflowTruncated || hasOverflow
		}
	}
	for key, counts := range byKey {
		total := counts.upload + counts.download
		status := "measured"
		if key.class == "unknown" {
			status = "unknown"
		}
		item := UsageItem{
			Key: key.key, TrafficClass: key.class, UploadBytes: &counts.upload,
			DownloadBytes: &counts.download, TotalBytes: &total, TelemetryStatus: status,
		}
		if counts.conns > 0 {
			conns := counts.conns
			item.ObservedConns = &conns
		}
		r.Items = append(r.Items, item)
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
	sort.Slice(r.Items, func(i, j int) bool {
		a, b := r.Items[i], r.Items[j]
		var aBytes, bBytes int64 = -1, -1
		if a.TotalBytes != nil {
			aBytes = *a.TotalBytes
		}
		if b.TotalBytes != nil {
			bBytes = *b.TotalBytes
		}
		switch {
		case aBytes != bBytes:
			return aBytes > bBytes
		case a.Key != b.Key:
			return a.Key < b.Key
		default:
			return a.TrafficClass < b.TrafficClass
		}
	})
	if top > 0 && len(r.Items) > top {
		r.Items = r.Items[:top]
	}
	return nil
}

func readItemBuckets(ctx context.Context, tx *sql.Tx, useHourly bool, dimension, startKey, endKey string) (bucketRows, error) {
	if dimension == "pool" {
		table, col := "usage_pool_daily", "utc_day"
		if useHourly {
			table, col = "usage_pool_hourly", "bucket_hour"
		}
		hasTable, err := hasTelemetryTable(ctx, tx, table)
		if err != nil || !hasTable {
			return make(bucketRows), err
		}
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
			SELECT dim_key, traffic_class, upload_bytes, download_bytes, conn_count
			FROM %s WHERE %s >= ?1 AND (?2 = '' OR %s < ?2)
		`, table, col, col), startKey, endKey)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		items := make(bucketRows)
		for rows.Next() {
			var key bucketKey
			var counts usageCounts
			if err := rows.Scan(&key.key, &key.class, &counts.upload, &counts.download, &counts.conns); err != nil {
				return nil, err
			}
			if key.key == "" || key.key == "unknown" {
				key.key, key.class = "unknown", "unknown"
			}
			if err := items.add(key, counts); err != nil {
				return nil, err
			}
		}
		return items, rows.Err()
	}
	table, col := "usage_daily", "utc_day"
	if useHourly {
		table, col = "usage_hourly", "bucket_hour"
	}
	hasConns, err := hasTelemetryColumn(ctx, tx, table, "conn_count")
	if err != nil {
		return nil, err
	}
	connExpr := "0"
	if hasConns {
		connExpr = "conn_count"
	}
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
		SELECT dim_key, traffic_class, upload_bytes, download_bytes, %s
		FROM %s WHERE %s >= ?1 AND (?2 = '' OR %s < ?2) AND dimension = ?3
	`, connExpr, table, col, col), startKey, endKey, dimension)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make(bucketRows)
	for rows.Next() {
		var key bucketKey
		var counts usageCounts
		if err := rows.Scan(&key.key, &key.class, &counts.upload, &counts.download, &counts.conns); err != nil {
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

func (r *UsageResponse) readTrend(ctx context.Context, tx *sql.Tx, trend string, cal usageCalendar, period calendarPeriod) error {
	useHourlyTable := trend == "hourly" || cal.useHourly
	table, col := "usage_daily", "utc_day"
	startKey := FormatUTCDay(period.start)
	var endKey string
	if period.end.Year() <= 9999 {
		endKey = FormatUTCDay(period.end)
	}
	if useHourlyTable {
		table, col = "usage_hourly", "bucket_hour"
		startKey = FormatHourBucket(period.start)
		endKey = ""
		if period.end.UTC().Year() <= 9999 {
			endKey = FormatHourBucket(period.end)
		}
	}
	hasConns, err := hasTelemetryColumn(ctx, tx, table, "conn_count")
	if err != nil {
		return err
	}
	connExpr := "0"
	if hasConns {
		connExpr = "conn_count"
	}
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`
		SELECT %s, traffic_class, upload_bytes, download_bytes, %s
		FROM %s WHERE %s >= ?1 AND (?2 = '' OR %s < ?2) AND dimension = 'total'
		ORDER BY %s
	`, col, connExpr, table, col, col, col), startKey, endKey)
	if err != nil {
		return err
	}
	defer rows.Close()

	type trendAccum struct {
		up, down, proxied, direct, conns int64
		minTS                            time.Time
	}
	byBucket := make(map[string]trendAccum)
	for rows.Next() {
		var rawBucket, class string
		var up, down, conns int64
		if err := rows.Scan(&rawBucket, &class, &up, &down, &conns); err != nil {
			return err
		}
		bucket := rawBucket
		var bucketTS time.Time
		if useHourlyTable {
			ts, err := ParseTimestamp(rawBucket)
			if err != nil {
				return err
			}
			bucketTS = ts.UTC()
			if trend == "daily" {
				bucket = ts.In(cal.loc).Format("2006-01-02")
			} else if cal.loc == nil || cal.loc == time.UTC {
				bucket = ts.UTC().Format("2006-01-02T15:00Z")
			} else {
				bucket = ts.In(cal.loc).Format("2006-01-02T15:00-07:00")
			}
		} else if parsedDay, err := time.Parse("2006-01-02", rawBucket); err == nil {
			bucketTS = parsedDay.UTC()
		}
		acc := byBucket[bucket]
		if !bucketTS.IsZero() && (acc.minTS.IsZero() || bucketTS.Before(acc.minTS)) {
			acc.minTS = bucketTS
		}
		acc.up += up
		acc.down += down
		acc.conns += conns
		switch class {
		case "proxied":
			acc.proxied += up + down
		case "direct":
			acc.direct += up + down
		}
		byBucket[bucket] = acc
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(byBucket) == 0 {
		return nil
	}
	keys := make([]string, 0, len(byBucket))
	for k := range byBucket {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		ta, tb := byBucket[a].minTS, byBucket[b].minTS
		if !ta.IsZero() && !tb.IsZero() && !ta.Equal(tb) {
			return ta.Before(tb)
		}
		return a < b
	})
	r.Trend = make([]UsageTrendPoint, 0, len(keys))
	for _, k := range keys {
		acc := byBucket[k]
		pt := UsageTrendPoint{
			Bucket:        k,
			UploadBytes:   acc.up,
			DownloadBytes: acc.down,
			TotalBytes:    acc.up + acc.down,
			ProxiedBytes:  acc.proxied,
			DirectBytes:   acc.direct,
		}
		if acc.conns > 0 {
			c := acc.conns
			pt.ObservedConns = &c
		}
		r.Trend = append(r.Trend, pt)
	}
	return nil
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
