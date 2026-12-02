package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
)

func TestV2UnitCoreWSDecodeConnectionsSample(t *testing.T) {
	const connection = `{"id":"conn-1","start":"2026-12-02T00:00:00Z","upload":0,"download":27,` +
		`"metadata":{"network":"tcp","sourceIP":"127.0.0.1","sourcePort":"54321","destinationIP":"192.0.2.1",` +
		`"destinationPort":443,"host":"fixture.test","inboundName":"route","inboundIP":"127.0.0.1","inboundPort":7890,` +
		`"process":"curl","processPath":"/usr/bin/curl","uid":1002},"chains":["node","route"],"rule":"Match"}`
	const valid = `{"uploadTotal":0,"downloadTotal":27,"connections":[` + connection + `],"memory":400}`
	want := ValidatedConnectionsSample{
		DownloadTotal: 27,
		Connections: []ValidatedConnection{{
			ID:       "conn-1",
			Start:    "2026-12-02T00:00:00Z",
			Download: 27,
			Metadata: RawConnectionMetadata{
				Network: "tcp", SourceIP: "127.0.0.1", SourcePort: 54321, DestinationIP: "192.0.2.1", DestinationPort: 443,
				Host: "fixture.test", InboundName: "route", InboundIP: "127.0.0.1", InboundPort: 7890,
				Process: "curl", ProcessPath: "/usr/bin/curl", UID: 1002,
			},
			Chains: []string{"node", "route"},
			Rule:   "Match",
		}},
	}
	got, err := DecodeConnectionsSample([]byte(valid))
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded sample = %+v, %v, want %+v", got, err, want)
	}
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"missing_upload_total", strings.Replace(valid, `"uploadTotal":0,`, "", 1)},
		{"missing_download_total", strings.Replace(valid, `"downloadTotal":27,`, "", 1)},
		{"null_total", strings.Replace(valid, `"uploadTotal":0`, `"uploadTotal":null`, 1)},
		{"missing_connection_upload", strings.Replace(valid, `"upload":0,`, "", 1)},
		{"missing_connection_download", strings.Replace(valid, `"download":27,`, "", 1)},
		{"null_connection_counter", strings.Replace(valid, `"download":27`, `"download":null`, 1)},
		{"negative_counter", strings.Replace(valid, `"download":27`, `"download":-1`, 1)},
		{"empty_connection_id", strings.Replace(valid, "conn-1", "", 1)},
		{"empty_connection_start", strings.Replace(valid, "2026-12-02T00:00:00Z", "", 1)},
		{"malformed_json", valid[:len(valid)-1]},
		{"trailing_json", valid + `{}`},
		{"invalid_utf8", strings.Replace(valid, "curl", "\xff", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeConnectionsSample([]byte(tc.raw))
			if !errors.Is(err, ErrInvalidConnectionsSample) || !reflect.DeepEqual(got, ValidatedConnectionsSample{}) {
				t.Fatalf("decoded invalid sample = %+v, %v", got, err)
			}
		})
	}
}

func TestV2UnitCoreWSStreamFramesAndFragmentation(t *testing.T) {
	t.Run("text_fragments_extended_lengths_and_ping", func(t *testing.T) {
		address := serveCoreWSFixture(t, func(conn net.Conn) error {
			normal := coreWSFixtureFrame(0x81, []byte(`{"uploadTotal":1,"downloadTotal":0}`))
			reader, err := upgradeCoreWSFixture(conn, "100", normal)
			if err != nil {
				return err
			}
			start := coreWSFixtureFrame(0x01, []byte(`{"uploadTotal":`))
			ping := []byte("controller ping")
			if _, err := conn.Write(append(start, coreWSFixtureFrame(0x89, ping)...)); err != nil {
				return err
			}
			if err := expectCoreWSFixtureMaskedControl(reader, 0x8a, ping); err != nil {
				return err
			}
			frames := coreWSFixtureFrame(0x00, []byte(`2,"download`))
			frames = append(frames, coreWSFixtureFrame(0x80, []byte(`Total":0}`))...)
			for i, padding := range []int{130, 1 << 16} {
				payload := fmt.Appendf(nil, `{"uploadTotal":%d,"downloadTotal":0}%s`, i+3, strings.Repeat(" ", padding))
				frames = append(frames, coreWSFixtureFrame(0x81, payload)...)
			}
			closePayload := []byte{0x03, 0xe8, 'b', 'y', 'e'}
			frames = append(frames, coreWSFixtureFrame(0x88, closePayload)...)
			if _, err := conn.Write(frames); err != nil {
				return err
			}
			return expectCoreWSFixtureMaskedControl(reader, 0x88, closePayload)
		})
		client := newCoreWSFixtureClient(t, address, allowCoreWSFixturePeer)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var totals []uint64
		err := client.StreamConnections(ctx, 100, func(sample ValidatedConnectionsSample) error {
			totals = append(totals, sample.UploadTotal)
			return nil
		})
		if err != nil || !reflect.DeepEqual(totals, []uint64{1, 2, 3, 4}) {
			t.Fatalf("stream totals = %v, %v", totals, err)
		}
	})

	t.Run("invalid_sample", func(t *testing.T) {
		address := serveCoreWSFixture(t, func(conn net.Conn) error {
			_, err := upgradeCoreWSFixture(conn, "50", coreWSFixtureFrame(0x81, []byte(`{"downloadTotal":0}`)))
			return err
		})
		client := newCoreWSFixtureClient(t, address, allowCoreWSFixturePeer)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := client.StreamConnections(ctx, 50, func(ValidatedConnectionsSample) error {
			t.Error("invalid sample reached callback")
			return nil
		})
		if !errors.Is(err, ErrInvalidConnectionsSample) || errors.Is(err, ErrConnectionsWSUnavailable) {
			t.Fatalf("invalid stream sample returned %v", err)
		}
	})

	t.Run("cancellation_closes_idle_stream", func(t *testing.T) {
		address := serveCoreWSFixture(t, func(conn net.Conn) error {
			frame := coreWSFixtureFrame(0x81, []byte(`{"uploadTotal":0,"downloadTotal":0}`))
			reader, err := upgradeCoreWSFixture(conn, "1000", frame)
			if err != nil {
				return err
			}
			if b, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				return fmt.Errorf("idle connection not closed after cancellation: byte %d, %v", b, err)
			}
			return nil
		})
		client := newCoreWSFixtureClient(t, address, allowCoreWSFixturePeer)
		deadlineCtx, cancelDeadline := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancelDeadline()
		ctx, cancel := context.WithCancel(deadlineCtx)
		defer cancel()
		sampled := make(chan struct{}, 1)
		result := make(chan error, 1)
		go func() {
			result <- client.StreamConnections(ctx, 0, func(ValidatedConnectionsSample) error {
				sampled <- struct{}{}
				return nil
			})
		}()
		select {
		case <-sampled:
			cancel()
		case err := <-result:
			t.Fatalf("stream returned before sample: %v", err)
		case <-deadlineCtx.Done():
			t.Fatal("stream did not deliver a sample")
		}
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled stream returned %v", err)
			}
		case <-deadlineCtx.Done():
			t.Fatal("cancellation did not unblock stream")
		}
	})
}

func TestV2UnitCoreWSPeerVerifyAndFallback(t *testing.T) {
	t.Run("rejected_peer_receives_zero_bytes", func(t *testing.T) {
		address := serveCoreWSFixture(t, func(conn net.Conn) error {
			if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				return fmt.Errorf("rejected peer read %d bytes, %v", n, err)
			}
			return nil
		})
		rejected := errors.New("fixture rejected peer")
		client := newCoreWSFixtureClient(t, address, func(context.Context, net.Conn, platform.ProcessIdentity) error {
			return rejected
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := client.StreamConnections(ctx, 100, func(ValidatedConnectionsSample) error { return nil })
		if !errors.Is(err, rejected) || !errors.Is(err, ErrConnectionsWSUnavailable) {
			t.Fatalf("rejected peer returned %v", err)
		}
	})

	t.Run("rejected_upgrade_can_poll", func(t *testing.T) {
		var verified, polled atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/connections" ||
				r.Header.Get("Authorization") != "Bearer ws-fixture" {
				t.Error("unexpected fallback request")
			}
			if r.Header.Get("Upgrade") == "websocket" {
				if r.URL.RawQuery != "interval=100" {
					t.Error("unexpected interval on upgrade")
				}
				w.WriteHeader(http.StatusUpgradeRequired)
				return
			}
			if r.URL.RawQuery != "" || verified.Load() < 2 {
				t.Error("fallback did not use a verified HTTP connection")
			}
			if polled.Add(1) == 1 {
				_, _ = io.WriteString(w, `{"uploadTotal":5,"downloadTotal":12,"connections":null}`)
				return
			}
			_, _ = io.WriteString(w, `{"uploadTotal":5,"connections":[]}`)
		}))
		defer server.Close()
		client := newCoreWSFixtureClient(t, server.Listener.Addr().String(), func(context.Context, net.Conn, platform.ProcessIdentity) error {
			verified.Add(1)
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := client.StreamConnections(ctx, 49, func(ValidatedConnectionsSample) error { return nil }); err == nil || verified.Load() != 0 {
			t.Fatalf("invalid interval returned %v or dialed the controller", err)
		}
		if err := client.StreamConnections(ctx, 100, func(ValidatedConnectionsSample) error { return nil }); !errors.Is(err, ErrConnectionsWSUnavailable) {
			t.Fatalf("upgrade rejection returned %v", err)
		}
		got, err := client.RawConnections(ctx)
		if err != nil || got.UploadTotal != 5 || got.DownloadTotal != 12 || len(got.Connections) != 0 {
			t.Fatalf("fallback sample = %+v, %v", got, err)
		}
		if _, err := client.RawConnections(ctx); !errors.Is(err, ErrInvalidConnectionsSample) {
			t.Fatalf("invalid fallback sample returned %v", err)
		}
	})
}

func TestV2UnitCoreWSRejectInvalidUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		value  string
	}{
		{"upgrade", "Upgrade", "h2c"},
		{"connection", "Connection", "not-upgrade"},
		{"accept", "Sec-WebSocket-Accept", "bad-digest"},
		{"unsolicited_extension", "Sec-WebSocket-Extensions", "permessage-deflate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Upgrade", "websocket")
				w.Header().Set("Connection", "Upgrade")
				w.Header().Set("Sec-WebSocket-Accept", coreWSFixtureAccept(r.Header.Get("Sec-WebSocket-Key")))
				w.Header().Set(tc.header, tc.value)
				w.WriteHeader(http.StatusSwitchingProtocols)
			}))
			defer server.Close()
			client := newCoreWSFixtureClient(t, server.Listener.Addr().String(), allowCoreWSFixturePeer)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := client.StreamConnections(ctx, 100, func(ValidatedConnectionsSample) error { return nil })
			if !errors.Is(err, ErrConnectionsWSUnavailable) {
				t.Fatalf("invalid upgrade returned %v", err)
			}
		})
	}
}

func TestV2UnitCoreWSRejectInvalidFrames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frames []byte
	}{
		{"masked_server_frame", []byte{0x81, 0x80}},
		{"unexpected_continuation", []byte{0x80, 0}},
		{"reserved_bit", []byte{0xc1, 0}},
		{"fragmented_ping", []byte{0x09, 0}},
		{"nonminimal_payload_length", []byte{0x81, 126, 0, 125}},
		{"invalid_close_payload", []byte{0x88, 1, 0}},
		{"oversized_fragmented_message", binary.BigEndian.AppendUint64([]byte{0x01, 1, 'x', 0x80, 127}, maxConnectionsSampleSize)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readConnectionsWSMessage(bytes.NewReader(tc.frames), io.Discard, nil)
			if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("invalid frame returned %v", err)
			}
		})
	}
}

func allowCoreWSFixturePeer(context.Context, net.Conn, platform.ProcessIdentity) error { return nil }

func newCoreWSFixtureClient(t *testing.T, address string, verify PeerVerifyFunc) *Client {
	t.Helper()
	client, err := NewClient(address, "ws-fixture", platform.ProcessIdentity{}, ClientOptions{VerifyPeer: verify})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func serveCoreWSFixture(t *testing.T, serve func(net.Conn) error) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			done <- err
			return
		}
		done <- serve(conn)
	}()
	t.Cleanup(func() {
		listener.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return listener.Addr().String()
}

func upgradeCoreWSFixture(conn net.Conn, interval string, firstFrame []byte) (*bufio.Reader, error) {
	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return nil, err
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	nonce, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(nonce) != 16 || req.Method != http.MethodGet ||
		req.URL.RequestURI() != "/connections?interval="+interval ||
		req.Header.Get("Authorization") != "Bearer ws-fixture" ||
		req.Header.Get("Upgrade") != "websocket" || req.Header.Get("Connection") != "Upgrade" ||
		req.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errors.New("unexpected WebSocket upgrade request")
	}
	response := fmt.Appendf(nil, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n"+
		"Connection: keep-alive, uPgRaDe\r\nSec-WebSocket-Accept: %s\r\n\r\n", coreWSFixtureAccept(key))
	_, err = conn.Write(append(response, firstFrame...))
	return reader, err
}

func coreWSFixtureAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func coreWSFixtureFrame(flags byte, payload []byte) []byte {
	frame := []byte{flags}
	switch {
	case len(payload) <= 125:
		frame = append(frame, byte(len(payload)))
	case len(payload) <= 65535:
		frame = binary.BigEndian.AppendUint16(append(frame, 126), uint16(len(payload)))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, 127), uint64(len(payload)))
	}
	return append(frame, payload...)
}

func expectCoreWSFixtureMaskedControl(r io.Reader, flags byte, want []byte) error {
	var header [6]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	if header[0] != flags || header[1] != (0x80|byte(len(want))) {
		return fmt.Errorf("unexpected client control header %x", header[:2])
	}
	payload := make([]byte, len(want))
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	for i := range payload {
		payload[i] ^= header[2+i%4]
	}
	if !bytes.Equal(payload, want) {
		return fmt.Errorf("unmasked client control payload = %x, want %x", payload, want)
	}
	return nil
}
