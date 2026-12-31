package route

import (
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"strings"

	"github.com/poryatlas/hoopa/internal/store"
)

type RuntimeStateReader interface {
	ReadRuntimeState() (store.RuntimeState, error)
}

type InFlightTxReader interface {
	ReadInFlightTx() (*store.ApplyTransaction, error)
}

type TaintReader interface {
	IsTainted(groupName string) (bool, error)
}

// LocalCoreLiveness verifies the recorded core identity and ownership of a
// TCP_LISTEN endpoint locally, without requiring daemon RPC.
type LocalCoreLiveness interface {
	OwnsListener(host string, port uint16) (bool, error)
}

type DiskRuntime struct {
	State     *store.Root
	ConfigDir string
}

func (r DiskRuntime) ReadRuntimeState() (store.RuntimeState, error) {
	return store.ReadRuntimeState(r.State, r.ConfigDir)
}

func (r DiskRuntime) ReadInFlightTx() (*store.ApplyTransaction, error) {
	return store.ReadApplyTransaction(r.State)
}

type CoreIdentity struct {
	BootID      string `json:"boot_id,omitempty"`
	PID         int    `json:"pid"`
	Starttime   uint64 `json:"starttime,omitempty"`
	BootSession string `json:"boot_session,omitempty"`
	StartTime   uint64 `json:"start_time,omitempty"`
}

// NativeCoreIdentity encodes a kernel process identity for the current OS.
func NativeCoreIdentity(pid int, boot string, start uint64) CoreIdentity {
	if runtime.GOOS == "darwin" {
		return CoreIdentity{PID: pid, BootSession: boot, StartTime: start}
	}
	return CoreIdentity{BootID: boot, PID: pid, Starttime: start}
}

// Valid reports whether c carries a well-formed identity for the current OS.
func (c CoreIdentity) Valid() bool {
	if c.PID <= 0 {
		return false
	}
	if runtime.GOOS == "darwin" {
		return c.BootSession != "" && c.StartTime != 0 && c.BootID == "" && c.Starttime == 0
	}
	return c.BootID != "" && c.Starttime != 0 && c.BootSession == "" && c.StartTime == 0
}

// BootToken returns the OS-native boot identifier.
func (c CoreIdentity) BootToken() string {
	if c.BootSession != "" {
		return c.BootSession
	}
	return c.BootID
}

// StartToken returns the OS-native process start time.
func (c CoreIdentity) StartToken() uint64 {
	if c.StartTime != 0 {
		return c.StartTime
	}
	return c.Starttime
}

type SelectorTaint struct {
	CoreIdentity
	TaintedGroups []string `json:"tainted_groups"`
}

const SelectorTaintFile = "selector-taint.json"

func ReadSelectorTaint(state *store.Root) (*SelectorTaint, error) {
	var wire struct {
		CoreIdentity
		TaintedGroups []*string `json:"tainted_groups"`
	}
	err := state.ReadJSON(SelectorTaintFile, &wire)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !wire.CoreIdentity.Valid() || wire.TaintedGroups == nil {
		return nil, errors.New("invalid selector taint record")
	}
	taint := SelectorTaint{CoreIdentity: wire.CoreIdentity, TaintedGroups: make([]string, len(wire.TaintedGroups))}
	for i, group := range wire.TaintedGroups {
		if group == nil || strings.TrimSpace(*group) == "" {
			return nil, errors.New("invalid selector taint group")
		}
		taint.TaintedGroups[i] = *group
	}
	return &taint, nil
}

type DiskTaintReader struct {
	State *store.Root
	// Alive checks the boot and start time of the recorded PID using OS probes.
	Alive func(CoreIdentity) (bool, error)
}

func (r DiskTaintReader) IsTainted(groupName string) (bool, error) {
	taint, err := ReadSelectorTaint(r.State)
	if err != nil || taint == nil || !slices.Contains(taint.TaintedGroups, groupName) {
		return false, err
	}
	var core CoreIdentity
	if err := r.State.ReadJSON("core.json", &core); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !core.Valid() {
		return false, errors.New("invalid core identity in taint check")
	}
	if core != taint.CoreIdentity {
		return false, nil
	}
	if r.Alive == nil {
		return false, errors.New("selector taint process liveness cannot be verified")
	}
	return r.Alive(core)
}

type Resolver struct {
	State RuntimeStateReader
	Tx    InFlightTxReader
	Taint TaintReader
	Core  LocalCoreLiveness
}

type ResolvedRoute struct {
	Route       string   `json:"route"`
	Type        Type     `json:"type"`
	ProxyURL    string   `json:"proxy_url"`
	NoProxy     string   `json:"no_proxy"`
	NoProxyList []string `json:"no_proxy_list"`
}

// ValidateEnvironment checks the effective bypass list before exporting it
// or using it for a child process. Managed routes use the published list.
func (r ResolvedRoute) ValidateEnvironment() error {
	if strings.ContainsRune(r.NoProxy, 0) {
		return invalidf("no_proxy cannot contain a NUL byte")
	}
	return nil
}

type UnavailableError struct {
	Route  string
	Code   string
	Reason string
}

func (e *UnavailableError) Error() string {
	if e.Code == "route_not_found" {
		return "route not found"
	}
	return store.Redact(fmt.Sprintf("route %q unavailable (%s)", e.Route, e.Reason))
}

func unavailable(name, reason string) error {
	return &UnavailableError{Route: name, Code: "route_unavailable", Reason: reason}
}

// Resolve returns the current external declaration or a verified, published
// managed endpoint. Unapplied managed edits cannot change the output.
func (r Resolver) Resolve(declared Route, cfg store.Config) (ResolvedRoute, error) {
	if declared.Name == "" {
		return ResolvedRoute{}, &UnavailableError{Code: "route_not_found"}
	}
	if declared.Type == External {
		if err := declared.Validate(); err != nil {
			return ResolvedRoute{}, err
		}
		// The WAL is read first so a name reserved there remains visible
		// when publication hands the reservation over to state.json.
		if r.Tx != nil {
			tx, err := r.Tx.ReadInFlightTx()
			if err != nil || (tx != nil && slices.Contains(tx.CandidateRouteNames, declared.Name)) {
				return ResolvedRoute{}, unavailable(declared.Name, "apply_in_progress")
			}
		}
		if r.State != nil {
			state, err := r.State.ReadRuntimeState()
			if err != nil {
				return ResolvedRoute{}, err
			}
			if active, ok := state.Routes[declared.Name]; ok && Type(active.Type) != External {
				return ResolvedRoute{}, unavailable(declared.Name, "route_type_conflict")
			}
		}
		noProxy := MergeNoProxy(cfg.Env.DefaultNoProxy, declared.NoProxy)
		return resolved(declared, declared.ProxyURL, noProxy), nil
	}
	if declared.Type != RuleRouted && declared.Type != Pinned {
		return ResolvedRoute{}, invalidf("invalid route type")
	}
	if r.State == nil || r.Tx == nil || r.Taint == nil || r.Core == nil {
		return ResolvedRoute{}, unavailable(declared.Name, "identity_unverified")
	}

	for range 3 {
		if err := r.checkGuards(declared.Name); err != nil {
			return ResolvedRoute{}, err
		}
		before, err := r.State.ReadRuntimeState()
		if err != nil {
			return ResolvedRoute{}, err
		}
		active, exists := before.Routes[declared.Name]
		if !exists || Type(active.Type) != declared.Type {
			return ResolvedRoute{}, unavailable(declared.Name, "unpublished")
		}
		if active.Status != "available" {
			reason := active.Reason
			if reason == "" {
				reason = "unavailable"
			}
			return ResolvedRoute{}, unavailable(declared.Name, reason)
		}
		if _, err := store.ParseLoopbackAddr(active.ListenHost); err != nil ||
			active.ListenPort == 0 || active.ProxyURL != ListenProxyURL(active.ListenHost, active.ListenPort) {
			return ResolvedRoute{}, unavailable(declared.Name, "invalid_published_endpoint")
		}
		alive, err := r.Core.OwnsListener(active.ListenHost, active.ListenPort)
		if err != nil {
			return ResolvedRoute{}, unavailable(declared.Name, "identity_unverified")
		}
		if !alive {
			return ResolvedRoute{}, unavailable(declared.Name, "listener_missing")
		}
		if err := r.checkGuards(declared.Name); err != nil {
			return ResolvedRoute{}, err
		}
		after, err := r.State.ReadRuntimeState()
		if err != nil {
			return ResolvedRoute{}, err
		}
		if before.Generation == after.Generation {
			return resolved(declared, active.ProxyURL, active.NoProxy), nil
		}
	}
	return ResolvedRoute{}, unavailable(declared.Name, "apply_in_progress")
}

func (r Resolver) checkGuards(name string) error {
	tx, err := r.Tx.ReadInFlightTx()
	if err != nil || (tx != nil && slices.Contains(tx.AffectedRoutes, name)) {
		return unavailable(name, "apply_in_progress")
	}
	tainted, err := r.Taint.IsTainted("hoopa-route::" + name)
	if err != nil || tainted {
		return unavailable(name, "selector_write_unconfirmed")
	}
	return nil
}

func resolved(r Route, proxyURL string, noProxy []string) ResolvedRoute {
	return ResolvedRoute{
		Route: r.Name, Type: r.Type, ProxyURL: proxyURL,
		NoProxy: strings.Join(noProxy, ","), NoProxyList: append([]string{}, noProxy...),
	}
}

func MergeNoProxy(defaults, additions []string) []string {
	merged := make([]string, 0, len(defaults)+len(additions))
	seen := make(map[string]struct{}, cap(merged))
	for _, list := range [][]string{defaults, additions} {
		for _, item := range list {
			if _, exists := seen[item]; !exists {
				seen[item] = struct{}{}
				merged = append(merged, item)
			}
		}
	}
	return merged
}
