package daemon

import (
	"errors"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/meter"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestStartupClassifiesLiveTelemetryCorruption(t *testing.T) {
	s, _ := unitServer(t)
	us1Must(t, s.state.WriteFileAtomic(meter.TelemetryDBFile, []byte("private-fixture"), 0600))
	var info *store.ErrorInfo
	if err := s.startTelemetry(t.Context()); !errors.As(err, &info) || info.Code != "telemetry_live_corrupt" || !strings.Contains(info.Message, "hoopa telemetry check") || strings.Contains(info.Message, "private-fixture") {
		t.Fatalf("live database startup error %v", err)
	}
}
