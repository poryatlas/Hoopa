package platform

import (
	"context"
	"net"
	"os"
	"testing"
)

func TestDarwinLibprocSockets(t *testing.T) {
	pid := os.Getpid()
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
	id := ProcessIdentity{Platform: "darwin", BootSession: boot, StartTime: start, UID: os.Geteuid(), ExeDev: dev, ExeIno: ino}
	id.PID = pid
	for _, host := range []string{"127.0.0.1", "::1"} {
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(host)})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		endpoint := ln.Addr().(*net.TCPAddr).AddrPort()
		if ok, err := VerifyTCPListener(id, endpoint); err != nil || !ok {
			t.Fatalf("TCP %v: %v", endpoint, err)
		}
		client, err := net.DialTCP("tcp", nil, ln.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		if err := VerifyTCPPeer(t.Context(), client, id); err != nil {
			t.Fatal(err)
		}
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
		if err != nil {
			t.Fatal(err)
		}
		addr := udp.LocalAddr().(*net.UDPAddr).AddrPort()
		if ok, err := VerifyUDPListener(context.Background(), id, addr); err != nil || !ok {
			t.Fatalf("UDP %v: %v", addr, err)
		}
		udp.Close()
		if ok, err := VerifyUDPListener(t.Context(), id, addr); err != nil || ok {
			t.Fatalf("closed UDP %v: %v", addr, err)
		}
	}
}
