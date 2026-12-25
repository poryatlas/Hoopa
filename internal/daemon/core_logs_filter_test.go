package daemon

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContractRegressionCoreLogsFilter(t *testing.T) {
	f := newContractLifecycle(t)
	logPath := filepath.Join(f.paths.StateDir, "logs", "mihomo.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	content := "" +
		"time=\"2026-12-01T00:00:01Z\" level=info msg=\"normal info\"\n" +
		"time=\"2026-12-01T00:00:02Z\" level=warning msg=\"dial DIRECT to slow.example:443 i/o timeout\"\n" +
		"time=\"2026-12-01T00:00:03Z\" level=error msg=\"dial proxy refused\"\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	rec := f.request(context.Background(), http.MethodGet, "/v1/core/logs?lines=10&level=warning&match=slow.example", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered logs status=%d body=%s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "slow.example") || strings.Contains(body, "normal info") || strings.Contains(body, "refused") {
		t.Fatalf("unexpected filtered logs body: %s", body)
	}

	bad := f.request(context.Background(), http.MethodGet, "/v1/core/logs?level=bogus", "", true)
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), `"invalid_request"`) {
		t.Fatalf("expected invalid_request for bogus level, got %d %s", bad.Code, bad.Body)
	}
}
