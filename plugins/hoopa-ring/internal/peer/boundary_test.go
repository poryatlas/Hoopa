package peer

import (
	"context"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"tailscale.com/net/tsdial"
	"tailscale.com/tsd"
	"tailscale.com/tsnet"
)

func TestNetstackCallbacks(t *testing.T) {
	ctx := t.Context()
	dst := netip.MustParseAddrPort("[::ffff:100.64.0.7]:443")
	for _, s := range []*tsnet.Server{nil, {}} {
		if _, err := NewNetstackDialer(s).DialPeerTCP(ctx, dst); !errors.Is(err, ErrNetstackUnavailable) {
			t.Fatal(err)
		}
	}
	sys := new(tsd.System)
	if _, err := dial(ctx, sys, dst); err != ErrNetstackUnavailable {
		t.Fatal(err)
	}
	sys.Dialer.Set(nil)
	if _, err := dial(ctx, sys, dst); err != ErrNetstackUnavailable {
		t.Fatal(err)
	}
	sys = new(tsd.System)
	d := new(tsdial.Dialer)
	sys.Dialer.Set(d)
	if _, err := dial(ctx, sys, dst); err != ErrNetstackUnavailable {
		t.Fatal(err)
	}
	var called int
	want := netip.MustParseAddrPort("100.64.0.7:443")
	connect := func(_ context.Context, got netip.AddrPort) (net.Conn, error) {
		called++
		if got != want {
			t.Fatal(got)
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	d.NetstackDialTCP = connect
	if _, err := dial(ctx, sys, dst); err != ErrNetstackUnavailable {
		t.Fatal(err)
	}
	owns := false
	d.UseNetstackForIP = func(ip netip.Addr) bool { return owns && ip == want.Addr() }
	d.NetstackDialTCP = nil
	if _, err := dial(ctx, sys, dst); err != ErrNetstackUnavailable {
		t.Fatal(err)
	}
	d.NetstackDialTCP = connect
	owns = true
	c, err := dial(ctx, sys, dst)
	if err != nil || c == nil {
		t.Fatal(err)
	}
	c.Close()
	for _, bad := range []netip.AddrPort{{}, netip.AddrPortFrom(dst.Addr(), 0), netip.MustParseAddrPort("[::ffff:100.64.0.7%zone]:443")} {
		if _, err := dial(ctx, sys, bad); err != ErrPeerDenied {
			t.Fatal(bad, err)
		}
	}
	owns = false
	if _, err := dial(ctx, sys, dst); err != ErrPeerDenied || called != 1 {
		t.Fatal("withdrawn route", err, called)
	}
}

// Use compiler export data from the pinned toolchain. importer.Default alone
// cannot resolve module packages, and checking just go list's GoFiles would
// silently omit files for other architectures and build tags.
func boundaryImporter(t *testing.T, fset *token.FileSet, imports []string) types.Importer {
	t.Helper()
	args := append([]string{"list", "-mod=readonly", "-deps", "-export", "-f", "{{.ImportPath}} {{.Export}}"}, imports...)
	cmd := exec.CommandContext(t.Context(), filepath.Join(runtime.GOROOT(), "bin", "go"), args...)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	paths := map[string]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		path, file, _ := strings.Cut(line, " ")
		paths[path] = file
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(paths[path]) })
}

func forbidden(obj types.Object, adapter bool) bool {
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	name := obj.Name()
	switch name {
	case "Sys", "NetstackDialTCP", "UseNetstackForIP":
		return !adapter
	case "Dial", "DialContext", "UserDial":
		return true
	}
	switch obj.Pkg().Path() {
	case "net":
		return strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Lookup") || strings.HasPrefix(name, "Resolve") || name == "DefaultResolver"
	case "net/http":
		if fn, ok := obj.(*types.Func); ok && fn.Signature().Recv() != nil {
			return name == "Do" || name == "RoundTrip"
		}
		switch name {
		case "DefaultTransport", "DefaultClient", "Transport", "Client", "Get", "Head", "Post", "PostForm", "ProxyURL", "ProxyFromEnvironment", "RoundTrip", "Do":
			return true
		}
	case "golang.org/x/net/proxy":
		return true
	}
	return false
}

// Treat references as edges too. This over-approximates calls through method
// values, closures and local aliases. Report both the source and every wrapper
// that reaches it, including unused functions and package initializers.
func boundaryViolations(t *testing.T, fset *token.FileSet, imp types.Importer, files []*ast.File) map[string]bool {
	t.Helper()
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
	config := types.Config{Importer: imp}
	if _, err := config.Check(files[0].Name.Name, fset, files, info); err != nil {
		t.Fatal(err)
	}
	edges := map[types.Object][]types.Object{}
	bad := map[types.Object]bool{}
	for _, file := range files {
		adapter := filepath.Clean(fset.PositionFor(file.Pos(), false).Filename) == "netstack.go"
		for _, decl := range file.Decls {
			var caller types.Object
			if fn, ok := decl.(*ast.FuncDecl); ok {
				caller = info.Defs[fn.Name]
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				obj := info.Uses[id]
				if forbidden(obj, adapter) {
					bad[caller] = true
				}
				if _, ok := obj.(*types.Func); ok {
					edges[caller] = append(edges[caller], obj)
				}
				return true
			})
		}
	}
	for changed := true; changed; {
		changed = false
		for caller, refs := range edges {
			for _, callee := range refs {
				if bad[callee] && !bad[caller] {
					bad[caller], changed = true, true
				}
			}
		}
	}
	found := map[string]bool{}
	for obj := range bad {
		if obj == nil {
			found["package declaration"] = true
		} else {
			found[obj.Name()] = true
		}
	}
	return found
}

func TestOutboundBoundary(t *testing.T) {
	fset := token.NewFileSet()
	groups := map[string][]*ast.File{}
	imports := map[string]bool{"net": true, "net/http": true, "tailscale.com/tsnet": true}
	for _, root := range []string{".", "../outbound"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			key := filepath.Dir(path)
			groups[key] = append(groups[key], file)
			for _, spec := range file.Imports {
				path, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				imports[path] = true
			}
			return nil
		})
		if err != nil || len(groups[root]) == 0 {
			t.Fatalf("%s: missing source or walk failed: %v", root, err)
		}
	}
	var paths []string
	for path := range imports {
		paths = append(paths, path)
	}
	imp := boundaryImporter(t, fset, paths)
	for dir, files := range groups {
		if got := boundaryViolations(t, fset, imp, files); len(got) != 0 {
			t.Errorf("%s: forbidden network access via %v", dir, got)
		}
	}
	const unsafeSource = `package sample
import ( n "net"; h "net/http"; ts "tailscale.com/tsnet" )
type S = ts.Server
func host(){ _ = n.DialTimeout }
func wrapped(){ host() }
func method(s *S){ _ = s.Dial }
func sys(s *S){ _ = s.Sys }
func resolver(){ _ = n.LookupIP }
func transport(){ _ = h.DefaultTransport }
var _ = n.Dialer{}
`
	fixture, err := parser.ParseFile(fset, "bad.go", unsafeSource, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := boundaryViolations(t, fset, imp, []*ast.File{fixture})
	for _, name := range []string{"host", "wrapped", "method", "sys", "resolver", "transport", "package declaration"} {
		if !got[name] {
			t.Errorf("missed forbidden reference in %s", name)
		}
	}
}
