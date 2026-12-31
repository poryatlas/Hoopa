package notify

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestV4EventsGateNotify(t *testing.T) {
	cfgRoot, err := store.OpenRoot(filepath.Join(canonicalTempDir(t), "config"), true)
	if err != nil {
		t.Fatalf("open config root: %v", err)
	}
	defer cfgRoot.Close()

	yamlDoc := `schema_version: v1
channels: []
rules:
  - name: preview-gate-rule
    gates:
      - preview
    events:
      - gate_opened
      - gate_expiring
      - gate_closed
      - gate_expired
      - gate_cleanup_failed
    min_severity: info
    channels:
      - terminal-log
  - name: route-only-rule
    routes:
      - work
    min_severity: info
    channels:
      - terminal-log
`
	if err := os.WriteFile(filepath.Join(cfgRoot.Path(), NotifyConfigFile), []byte(yamlDoc), store.PrivateFileMode); err != nil {
		t.Fatalf("write notify.yaml: %v", err)
	}

	cfg, exists, err := LoadNotifyConfig(cfgRoot)
	if err != nil || !exists {
		t.Fatalf("LoadNotifyConfig: exists=%v err=%v", exists, err)
	}

	// Matching gate lease name receives notification.
	for _, evType := range []string{"gate_opened", "gate_expiring", "gate_closed", "gate_expired", "gate_cleanup_failed"} {
		rec := MatchRules(cfg, MatchEventInput{
			EventType:  evType,
			Transition: TransitionCompleted,
			Severity:   "info",
			ScopeKind:  "gate",
			ScopeName:  "preview",
		})
		if len(rec) != 1 || rec[0].Channel.Name != TerminalLogName {
			t.Fatalf("event %s for gate preview matched %+v, want [terminal-log]", evType, rec)
		}
	}

	// Non-matching gate lease name is filtered out.
	recOther := MatchRules(cfg, MatchEventInput{
		EventType:  "gate_opened",
		Transition: TransitionCompleted,
		Severity:   "info",
		ScopeKind:  "gate",
		ScopeName:  "other-gate",
	})
	if len(recOther) != 0 {
		t.Fatalf("expected other-gate not to match preview-gate-rule, got %+v", recOther)
	}

	// Gate-scoped rule does NOT match route events, and route-scoped rule does NOT match gate events.
	recRoute := MatchRules(cfg, MatchEventInput{
		EventType:  "route_outage",
		Transition: TransitionOpened,
		Severity:   "critical",
		ScopeKind:  "route",
		ScopeName:  "other-route",
	})
	if len(recRoute) != 0 {
		t.Fatalf("expected other-route not to match preview-gate-rule, got %+v", recRoute)
	}
}
