package ipc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBootstrapLength(t *testing.T) {
	for _, size := range []int{0, 91, 92, 93} {
		b := bootstrap{Protocol: Protocol, PID: uint32(os.Getppid()), UID: uint32(os.Geteuid())}
		var err error
		b.Token, err = startToken(b.PID, b.UID)
		if err != nil {
			t.Fatal(err)
		}
		copy(b.Key[:], random(32))
		raw := make([]byte, 93)
		if _, err = binary.Encode(raw, binary.BigEndian, b); err != nil {
			t.Fatal(err)
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(raw[:size]); err != nil {
			t.Fatal(err)
		}
		w.Close()
		var got bootstrap
		if err = got.read(r); (err == nil) != (size == 92) {
			t.Fatal(size, err)
		}
		if _, err = r.Stat(); err == nil {
			t.Fatal("FD 3 retained")
		}
	}
}

func TestChildIPC(t *testing.T) {
	if dir := os.Getenv("HOOPA_RING_TEST_CHILD"); dir != "" {
		if err := Run(context.Background(), dir, "fixture", &fakeNode{id: Identity{State: "stopped"}}, Hooks{}); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, mode := range []string{"eof", "unexpected_data", "shutdown"} {
		t.Run(mode, func(t *testing.T) { exerciseChild(t, mode) })
	}
}

func exerciseChild(t *testing.T, mode string) {
	root := "/tmp"
	if runtime.GOOS == "darwin" {
		root = "/private/tmp"
	}
	dir := filepath.Join(root, fmt.Sprintf("hr-%x", random(16)))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	b := bootstrap{Protocol: Protocol, PID: uint32(os.Getpid()), UID: uint32(os.Geteuid())}
	var err error
	b.Token, err = startToken(b.PID, b.UID)
	if err != nil {
		t.Fatal(err)
	}
	copy(b.Key[:], random(32))
	copy(b.Instance[:], random(16))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	parent, death, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer death.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChildIPC$")
	cmd.ExtraFiles = []*os.File{r, parent}
	cmd.Env = append(os.Environ(), "HOOPA_RING_TEST_CHILD="+dir, "GORACE=atexit_sleep_ms=0")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	r.Close()
	parent.Close()
	if err = binary.Write(w, binary.BigEndian, b); err != nil {
		t.Fatal(err)
	}
	w.Close()
	for _, name := range []string{"c", "d"} {
		for {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err == nil {
				if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0600 {
					t.Fatal("socket permissions", fi.Mode())
				}
				break
			}
			if ctx.Err() != nil {
				t.Fatal("no socket", name)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	dial := func(name string) net.Conn {
		c, err := net.DialTimeout("unix", filepath.Join(dir, name), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	c := dial("c")
	defer c.Close()
	br := bufio.NewReader(c)
	exchange := func(method, path string, h http.Header, body []byte) (*http.Response, []byte) {
		t.Helper()
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\nHost: hoopa-ring\r\nContent-Length: %d\r\n", method, path, len(body))
		if err := h.Write(&buf); err != nil {
			t.Fatal(err)
		}
		buf.WriteString("\r\n")
		buf.Write(body)
		if _, err := buf.WriteTo(c); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return res, data
	}
	daemon := random(32)
	h := hello{"challenge", Protocol, "fixture", encode(b.Instance[:]), encode(daemon), ""}
	res, raw := exchange("POST", "/v2/hello", nil, marshal(h))
	var resp struct {
		Nonce string `json:"plugin_nonce"`
		Proof string `json:"nonce_proof"`
	}
	if res.StatusCode != 200 || json.Unmarshal(raw, &resp) != nil {
		t.Fatal("challenge", res.StatusCode)
	}
	var caps []byte
	for _, c := range CapabilitiesList {
		caps = append(caps, tuple(c)...)
	}
	transcript := tuple(uint32(Protocol), "fixture", Upstream, b.Instance[:], b.PID, uint32(cmd.Process.Pid), daemon, binaryField(resp.Nonce, 32), caps)
	if !hmac.Equal(binaryField(resp.Proof, 32), mac(b.Key[:], "hoopa-ring/2/hello", "challenge", "plugin", transcript)) {
		t.Fatal("challenge proof")
	}
	var k keys
	if err = k.derive(b.Key[:], transcript, b.Instance[:]); err != nil {
		t.Fatal(err)
	}
	h.Nonce = ""
	h.Phase = "finish"
	h.Proof = encode(mac(b.Key[:], "hoopa-ring/2/hello", "finish", "daemon", transcript))
	res, raw = exchange("POST", "/v2/hello", nil, marshal(h))
	if res.StatusCode != 200 || !bytes.Contains(raw, []byte(encode(mac(k.response, "hoopa-ring/2/hello", "ack", "plugin", transcript)))) {
		t.Fatal("ack proof")
	}
	c.Close()
	ms := uint64(time.Now().UnixMilli())
	a := attempt{"GET", "/v2/status?view=summary", NewID(), NewID(), "", 0, 1, ms, ms}
	for i, status := range []int{200, 401} {
		c = dial("c")
		br = bufio.NewReader(c)
		res, raw = exchange(a.method, a.path, signed(&b, k, a, nil).Header, nil)
		c.Close()
		hdr := res.Header
		seq := uint64(i + 1)
		sum := sha256.Sum256(raw)
		proof := mac(k.response, "hoopa-ring/2/control/response", uint32(status), a.method, a.path, b.Instance[:], a.gen, binaryField(a.id, 16), seq, a.seq, binaryField(a.nonce, 16), sum[:])
		if res.StatusCode != status || hdr.Get("Ring-Resp-Seq") != decimal(seq) || hdr.Get("Ring-Echo-Seq") != "1" || hdr.Get("Ring-Echo-Nonce") != a.nonce || !hmac.Equal(binaryField(hdr.Get("Ring-Server-MAC"), 32), proof) {
			t.Fatal("response proof", res.StatusCode)
		}
	}
	c = dial("d")
	br = bufio.NewReader(c)
	res, _ = exchange("POST", "/v2/tunnel", nil, []byte("{}"))
	c.Close()
	if res.StatusCode != 400 {
		t.Fatal("bad tunnel admitted")
	}
	start := time.Now()
	switch mode {
	case "eof":
		death.Close()
	case "unexpected_data":
		if _, err := death.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	case "shutdown":
		c = dial("c")
		br = bufio.NewReader(c)
		a = attempt{"POST", "/v2/shutdown", NewID(), NewID(), "", 0, 2, ms, ms}
		body := []byte(`{"reason_code":"stop"}`)
		res, _ = exchange(a.method, a.path, signed(&b, k, a, body).Header, body)
		c.Close()
		if res.StatusCode != 202 {
			t.Fatal("shutdown", res.StatusCode)
		}
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("late parent loss teardown")
	}
	for _, name := range []string{"c", "d"} {
		if _, err = os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatal("socket retained", name)
		}
	}
}
