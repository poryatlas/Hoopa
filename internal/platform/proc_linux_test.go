package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

func testProcessIdentity(t *testing.T, pid int) ProcessIdentity {
	t.Helper()
	boot, err := BootID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := ProcessStarttime(pid)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, err := ProcessExeIdentity(pid)
	if err != nil {
		t.Fatal(err)
	}
	return ProcessIdentity{
		CoreIdentity: route.CoreIdentity{BootID: boot, PID: pid, Starttime: start},
		UID:          os.Geteuid(), ExeDev: dev, ExeIno: ino,
	}
}

func TestUnitPlatformPidfdAndDeletedExecutable(t *testing.T) {
	// A copied multicall utility can depend on its executable path during
	// startup. Run our own child and wait for it to be ready before unlinking.
	const ready = "ready"
	if os.Getenv("HOOPA_TEST_PIDFD_CHILD") == "1" {
		fmt.Print(ready)
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	exe, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pidfd-child")
	if err := os.WriteFile(path, exe, 0o700); err != nil {
		t.Fatal(err)
	}
	childCtx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	cmd := exec.CommandContext(childCtx, path, "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_PIDFD_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	var msg [len(ready)]byte
	if _, err := io.ReadFull(stdout, msg[:]); err != nil || string(msg[:]) != ready {
		t.Fatalf("pidfd child readiness: %q, %v", msg, err)
	}
	id := testProcessIdentity(t, cmd.Process.Pid)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	dev, ino, err := ProcessExeIdentity(id.PID)
	if err != nil || dev != id.ExeDev || ino != id.ExeIno {
		t.Fatalf("deleted executable lost its identity (%d:%d): %v", dev, ino, err)
	}
	fd, err := OpenVerifiedPidfd(id)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := PollPidfd(ctx, fd); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexited PID wait: %v", err)
	}
	if err := PidfdSendSignal(fd, unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := PollPidfd(ctx, fd); err != nil {
		t.Fatalf("exited PID wait: %v", err)
	}
	if alive, err := TaintAlive(id.CoreIdentity); err != nil || alive {
		t.Fatalf("exited process still owns selector taint: %v %v", alive, err)
	}

	stat := "17 (name (with) parentheses)) S " + strings.Repeat("0 ", 18) + "123456 0"
	if start, err := parseStarttime(stat); err != nil || start != 123456 {
		t.Fatalf("parse /proc stat with parentheses: %d %v", start, err)
	}
}

func TestUnitPlatformLoopbackListenerOwnership(t *testing.T) {
	id := testProcessIdentity(t, os.Getpid())
	other := exec.Command("/bin/sleep", "20")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = other.Process.Kill()
		_ = other.Wait()
	})
	otherID := testProcessIdentity(t, other.Process.Pid)
	root, err := store.OpenRoot(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteJSONAtomic("core.json", id); err != nil {
		t.Fatal(err)
	}
	liveness := LocalCoreLiveness{State: root}
	for _, tc := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:0"}, {"tcp6", "[::1]:0"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			address := ln.Addr().(*net.TCPAddr).AddrPort()
			if found, err := liveness.OwnsListener(address.Addr().String(), address.Port()); err != nil || !found {
				t.Fatalf("expected exact TCP_LISTEN owner: %v %v", found, err)
			}
			if found, err := VerifyTCPListener(otherID, address); err != nil || found {
				t.Fatalf("accepted a socket merely visible in another PID network namespace: %v %v", found, err)
			}
			wrongHost := netip.IPv6Loopback()
			if address.Addr().Is6() {
				wrongHost = netip.AddrFrom4([4]byte{127, 0, 0, 1})
			}
			if found, err := VerifyTCPListener(id, netip.AddrPortFrom(wrongHost, address.Port())); err != nil || found {
				t.Fatalf("wrong address family matched TCP_LISTEN: %v %v", found, err)
			}
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
			if found, err := VerifyTCPListener(id, address); err != nil || found {
				t.Fatalf("closed TCP_LISTEN still matched: %v %v", found, err)
			}
		})
	}

	wild, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wild.Close()
	wildPort := wild.Addr().(*net.TCPAddr).Port
	if found, err := liveness.OwnsListener("127.0.0.1", uint16(wildPort)); err != nil || found {
		t.Fatalf("wildcard socket matched exact IPv4 loopback: %v %v", found, err)
	}

	if err := root.WriteJSONAtomic("selector-taint.json", route.SelectorTaint{CoreIdentity: id.CoreIdentity, TaintedGroups: []string{"hoopa-route::split"}}); err != nil {
		t.Fatal(err)
	}
	reader := route.DiskTaintReader{State: root, Alive: TaintAlive}
	if tainted, err := reader.IsTainted("hoopa-route::split"); err != nil || !tainted {
		t.Fatalf("verified selector taint: %v %v", tainted, err)
	}
	id.Starttime++
	if alive, err := TaintAlive(id.CoreIdentity); err != nil || alive {
		t.Fatalf("wrong PID start time verified: %v %v", alive, err)
	}
}

func TestUnitPlatformIPv6WildcardConflict(t *testing.T) {
	for _, tc := range []struct {
		name, network string
		wantIPv4      bool
	}{
		{"v6_only", "tcp6", false},
		{"dual_stack", "tcp", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen(tc.network, "[::]:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			port := uint16(listener.Addr().(*net.TCPAddr).Port)
			v4 := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)
			if conflict, err := TCPListenConflict(v4); err != nil || conflict != tc.wantIPv4 {
				t.Fatalf("IPv4 conflict=%t, want %t, error %v", conflict, tc.wantIPv4, err)
			}
			v6 := netip.AddrPortFrom(netip.IPv6Loopback(), port)
			if conflict, err := TCPListenConflict(v6); err != nil || !conflict {
				t.Fatalf("IPv6 wildcard did not cover %s: %t %v", v6, conflict, err)
			}
		})
	}
}

func TestUnitPlatformCanceledProcScans(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	addr := netip.MustParseAddrPort("127.0.0.1:31909")
	if _, err := TCPListenConflictContext(ctx, addr); !errors.Is(err, context.Canceled) {
		t.Fatalf("listener conflict scan returned %v", err)
	}
	if err := matchingTCPInodes(ctx, procPath(os.Getpid(), "net/tcp"), addr, netip.AddrPort{}, tcpListen, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("process socket scan returned %v", err)
	}
	if _, err := hasSocketFD(ctx, procPath(os.Getpid(), "fd"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("process FD scan returned %v", err)
	}
}

func TestUnitPlatformAcceptedPeerRequiresExactFourTuple(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	id := testProcessIdentity(t, os.Getpid())
	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp4", addr.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	conn := dial()
	done := make(chan error, 1)
	go func() { done <- VerifyTCPPeer(context.Background(), conn, id) }()
	select {
	case err := <-done:
		t.Fatalf("unaccepted socket verified: %v", err)
	case <-time.After(15 * time.Millisecond):
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if err := <-done; err != nil {
		t.Fatalf("accept-window retry did not verify: %v", err)
	}
	if err := accepted.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := accepted.Read(make([]byte, 1)); n != 0 || errors.Is(err, io.EOF) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("peer verification transmitted bytes or closed the connection: n=%d err=%v", n, err)
	}

	unaccepted := dial()
	start := time.Now()
	if err := VerifyTCPPeer(context.Background(), unaccepted, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a different connection to the same listener verified: %v", err)
	}
	if elapsed := time.Since(start); elapsed < peerWindow || elapsed > time.Second {
		t.Fatalf("unexpected TCP accept retry duration %s", elapsed)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if found, err := VerifyTCPListener(id, addr); err != nil || found {
		t.Fatalf("accepted TCP_ESTABLISHED socket counted as listener: %v %v", found, err)
	}
}

func TestUnitPlatformDropCapabilitiesAndNoNewPrivs(t *testing.T) {
	if os.Getenv("HOOPA_TEST_DROP_PRIVILEGES") == "1" {
		runtime.LockOSThread()
		if err := DropCapabilitiesAndLockNoNewPrivs(); err != nil {
			t.Fatal(err)
		}
		nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
		if err != nil || nnp != 1 {
			t.Fatalf("no_new_privs = %d: %v", nnp, err)
		}
		head := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var caps [2]unix.CapUserData
		if err := unix.Capget(&head, &caps[0]); err != nil {
			t.Fatal(err)
		}
		if (caps[0].Effective|caps[0].Permitted|caps[0].Inheritable)&(1<<unix.CAP_DAC_OVERRIDE) != 0 {
			t.Fatal("CAP_DAC_OVERRIDE was not cleared")
		}
		if got := unix.Umask(0o077); got != 0o077 {
			t.Fatalf("launcher umask = %#o", got)
		}
		return
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestUnitPlatformDropCapabilitiesAndNoNewPrivs$")
	cmd.Env = append(os.Environ(), "HOOPA_TEST_DROP_PRIVILEGES=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("privilege drop subprocess: %v\n%s", err, out)
	}
}

func TestV2UnitPlatformProcResolveRealLoopbackTCP(t *testing.T) {
	comm, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimRight(string(comm), "\r\n")
	for _, tc := range []struct{ network, listen string }{
		{"tcp4", "127.0.0.1:0"},
		{"tcp6", "[::1]:0"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			addr := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(tc.listen))
			listener, err := net.ListenTCP(tc.network, addr)
			if tc.network == "tcp6" && (errors.Is(err, unix.EAFNOSUPPORT) ||
				errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EADDRNOTAVAIL)) {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			conn, err := net.DialTimeout(tc.network, listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			accepted, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			client := conn.LocalAddr().(*net.TCPAddr).AddrPort()
			proxy := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			got := ResolveLoopbackTCPProcess(context.Background(), client, proxy)
			if got == "unknown" || got != want {
				t.Fatalf("resolve %s -> %s = %q, want %q", client, proxy, got, want)
			}
		})
	}
}

func TestV2UnitPlatformProcEdgeCases(t *testing.T) {
	client4 := netip.MustParseAddrPort("127.0.0.1:42001")
	proxy4 := netip.MustParseAddrPort("127.0.0.1:42002")
	client6 := netip.MustParseAddrPort("[::1]:42001")
	proxy6 := netip.MustParseAddrPort("[::1]:42002")
	mappedClient := netip.MustParseAddrPort("[::ffff:127.0.0.1]:42001")
	mappedProxy := netip.MustParseAddrPort("[::ffff:127.0.0.1]:42002")
	nonLoopback := netip.MustParseAddrPort("192.0.2.1:42001")
	zeroPort := netip.AddrPortFrom(proxy4.Addr(), 0)

	type row struct {
		table         string
		local, remote netip.AddrPort
		state, inode  string
	}
	type process struct {
		pid, comm string
		fdTargets []string
	}
	const unknown = "unknown"
	v4 := row{"tcp", client4, proxy4, "01", "77"}
	v6 := row{"tcp6", client6, proxy6, "01", "77"}
	mapped := row{"tcp6", mappedClient, mappedProxy, "01", "77"}
	owner := process{"101", "client worker\r\n", []string{"socket:[77]", "socket:[77]"}}
	other := process{"102", "proxy worker\n", []string{"socket:[78]"}}
	singleOwner := []process{owner}
	for _, tc := range []struct {
		name                  string
		client, proxy         netip.AddrPort
		rows                  []row
		processes             []process
		denyFD, cancelContext bool
		want                  string
	}{
		{
			name: "ipv4_client_side", client: client4, proxy: proxy4,
			rows:      []row{v4, {"tcp", proxy4, client4, "01", "78"}},
			processes: []process{owner, other, {"non-pid", "not a process\n", owner.fdTargets}}, want: "client worker",
		},
		{
			name: "ipv6", client: client6, proxy: proxy6,
			rows: []row{v6}, processes: singleOwner, want: "client worker",
		},
		{
			name: "mapped_ipv6_table", client: client4, proxy: proxy4,
			rows: []row{mapped}, processes: singleOwner, want: "client worker",
		},
		{
			name: "mapped_ipv6_input_and_duplicate_inode", client: mappedClient, proxy: mappedProxy,
			rows: []row{v4, mapped}, processes: singleOwner, want: "client worker",
		},
		{
			name: "multiple_matching_inodes", client: client4, proxy: proxy4,
			rows:      []row{v4, {"tcp6", mappedClient, mappedProxy, "01", "78"}},
			processes: singleOwner, want: unknown,
		},
		{
			name: "multiple_owning_pids", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{owner, {"102", "second owner\n", []string{"socket:[77]"}}}, want: unknown,
		},
		{
			name: "wrong_proxy_port", client: client4, proxy: netip.AddrPortFrom(proxy4.Addr(), 42003),
			rows: []row{v4}, processes: singleOwner, want: unknown,
		},
		{
			name: "non_loopback", client: nonLoopback, proxy: proxy4,
			rows: []row{{"tcp", nonLoopback, proxy4, "01", "77"}}, processes: singleOwner, want: unknown,
		},
		{
			name: "zero_port", client: client4, proxy: zeroPort,
			rows: []row{{"tcp", client4, zeroPort, "01", "77"}}, processes: singleOwner, want: unknown,
		},
		{
			name: "invalid_address", proxy: proxy4,
			rows: []row{v4}, processes: singleOwner, want: unknown,
		},
		{
			name: "non_established", client: client4, proxy: proxy4,
			rows: []row{{"tcp", client4, proxy4, "06", "77"}}, processes: singleOwner, want: unknown,
		},
		{
			name: "zero_inode", client: client4, proxy: proxy4,
			rows:      []row{{"tcp", client4, proxy4, "01", "0"}},
			processes: []process{{"101", owner.comm, []string{"socket:[0]"}}}, want: unknown,
		},
		{
			name: "udp_only", client: client4, proxy: proxy4,
			rows: []row{{"udp", client4, proxy4, "01", "77"}}, processes: singleOwner, want: unknown,
		},
		{
			name: "missing_pid", client: client4, proxy: proxy4, rows: []row{v4},
			want: unknown,
		},
		{
			name: "missing_fd_directory", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{{"101", owner.comm, nil}}, want: unknown,
		},
		{
			name: "unreadable_fd_directory", client: client4, proxy: proxy4, rows: []row{v4},
			processes: singleOwner, denyFD: true, want: unknown,
		},
		{
			name: "exited_before_comm_read", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{{"101", "", owner.fdTargets}}, want: unknown,
		},
		{
			name: "not_a_socket_link", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{{"101", owner.comm, []string{"/tmp/socket:[77]", "socket:[77]extra"}}}, want: unknown,
		},
		{
			name: "controls_in_comm", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{{"101", "client\x1b\t\u202e\nworker\r\n", owner.fdTargets}}, want: "clientworker",
		},
		{
			name: "empty_comm", client: client4, proxy: proxy4, rows: []row{v4},
			processes: []process{{"101", "\r\n", owner.fdTargets}}, want: unknown,
		},
		{
			name: "canceled_context", client: client4, proxy: proxy4, rows: []row{v4},
			processes: singleOwner, cancelContext: true, want: unknown,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mkdir := func(path string) {
				t.Helper()
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(path, data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			mkdir(filepath.Join(root, "net"))
			tables := make(map[string]string)
			for _, row := range tc.rows {
				tables[row.table] += fmt.Sprintf("0: %s %s %s 0:0 0:0 0 1002 0 %s\n",
					testProcTCPEndpoint(row.local), testProcTCPEndpoint(row.remote), row.state, row.inode)
			}
			for table, rows := range tables {
				write(filepath.Join(root, "net", table), "sl local_address rem_address st\n"+rows)
			}
			for _, p := range tc.processes {
				pidPath := filepath.Join(root, p.pid)
				mkdir(pidPath)
				if p.comm != "" {
					write(filepath.Join(pidPath, "comm"), p.comm)
				}
				fdPath := filepath.Join(pidPath, "fd")
				if len(p.fdTargets) > 0 {
					mkdir(fdPath)
				}
				for fd, target := range p.fdTargets {
					if err := os.Symlink(target, filepath.Join(fdPath, strconv.Itoa(fd))); err != nil {
						t.Fatal(err)
					}
				}
				if tc.denyFD {
					if err := os.Chmod(fdPath, 0); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(fdPath, 0o700) })
					if _, err := os.ReadDir(fdPath); !errors.Is(err, os.ErrPermission) {
						t.Skipf("fixture directory does not deny access: %v", err)
					}
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancelContext {
				cancel()
			}
			if got := resolveLoopbackTCPProcessFrom(ctx, root, tc.client, tc.proxy); got != tc.want {
				t.Fatalf("resolve %s -> %s = %q, want %q", tc.client, tc.proxy, got, tc.want)
			}
		})
	}
}

func testProcTCPEndpoint(endpoint netip.AddrPort) string {
	address := endpoint.Addr().AsSlice()
	var encoded strings.Builder
	for offset := 0; offset < len(address); offset += 4 {
		fmt.Fprintf(&encoded, "%08X", binary.NativeEndian.Uint32(address[offset:offset+4]))
	}
	return fmt.Sprintf("%s:%04X", encoded.String(), endpoint.Port())
}
