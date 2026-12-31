package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/poryatlas/hoopa/internal/core"
	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
)

func TestSSHReadinessSelectorChain(t *testing.T) {
	parent, child, leaf := "hoopa-pool::parent", "hoopa-pool::child", "leaf"
	groups := []groupView{
		{GroupName: parent, Now: &child, ResolvedNode: &leaf, ResolvedChain: []string{child, leaf}, SelectionSynced: true},
		{GroupName: child, Now: &leaf},
		{GroupName: "other", Now: &leaf, SelectionSynced: true},
	}
	if got := verifiedSelections(groups); len(got) != 1 || got["other"] != leaf {
		t.Fatalf("unconfirmed child: %v", got)
	}
	groups[1].SelectionSynced = true
	if got := verifiedSelections(groups); len(got) != 3 || got[parent] != leaf {
		t.Fatalf("confirmed chain: %v", got)
	}
}

func TestSSHReadinessAfterLostSelectorReply(t *testing.T) {
	f := newContractLifecycle(t)
	ports := us1Ports(t, 3)
	a, b, custom := contractRoute("a", ports[0]), contractRoute("b", ports[1]), contractRoute("custom", ports[2])
	custom.Type = route.RuleRouted
	f.writeRoutes(a, b, custom)
	if rec := f.request(t.Context(), http.MethodPost, "/v1/apply", "{}", true); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	f.server.opts.putSelector = func(ctx context.Context, client *core.Client, group, node string) (core.MutationResult, error) {
		result, err := client.PutGroup(ctx, group, node)
		if err != nil {
			return result, err
		}
		return core.MutationResult{WroteAnyByte: result.WroteAnyByte}, io.ErrUnexpectedEOF
	}
	rec := f.request(t.Context(), http.MethodPut, "/v1/groups/a/select", fmt.Sprintf(`{"node":%q}`, contractSecond), true)
	if rec.Code != 409 || !bytes.Contains(rec.Body.Bytes(), []byte("selector_write_unconfirmed")) {
		t.Fatalf("select: %d %s", rec.Code, rec.Body)
	}
	statusRec := f.request(t.Context(), http.MethodGet, "/v1/status", "", true)
	if statusRec.Code != 200 {
		t.Fatalf("status: %d %s", statusRec.Code, statusRec.Body)
	}
	var reply struct {
		Data struct {
			Routes []routeView `json:"routes"`
		} `json:"data"`
	}
	us1Must(t, json.Unmarshal(statusRec.Body.Bytes(), &reply))
	rows := map[string]store.RouteReadiness{}
	for _, r := range reply.Data.Routes {
		if r.Readiness == nil {
			t.Fatalf("no readiness for %s", r.Name)
		}
		rows[r.Name] = *r.Readiness
	}
	if rows["a"].State == "ready" || rows["a"].Reason != "selection_unverified" || rows["b"].State != "ready" || rows["custom"].Candidates != 0 || rows["custom"].Reason != "no_proxy_target" {
		t.Fatalf("unexpected selections %+v", rows)
	}
}
