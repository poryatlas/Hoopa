// Package deps checks and manages optional, workspace-local dependencies.
package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/deps/binselect"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const maxArchive = 80 << 20

// No arbitrary URL, caller-provided checksum, transparent decompression,
// credentials, proxy inheritance or downgrade to HTTP.
func source(ctx context.Context, r binselect.Release, local string) (io.ReadCloser, error) {
	if local != "" {
		fd, err := unix.Open(local, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, invalid("cannot open the local archive")
		}
		f := os.NewFile(uintptr(fd), "archive")
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxArchive {
			f.Close()
			return nil, invalid("expected a regular local archive of at most 80 MiB")
		}
		return f, nil
	}
	return download(ctx, r.URL())
}

func download(ctx context.Context, url string) (io.ReadCloser, error) {
	client := http.Client{
		Timeout: 180 * time.Second,
		Transport: &http.Transport{
			DisableCompression: true, DisableKeepAlives: true,
			DialContext:           (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || req.URL.User != nil || len(via) > 5 {
				return errors.New("unexpected download redirect")
			}
			switch req.URL.Host {
			case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
				return nil
			}
			return errors.New("unexpected download host")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, invalid("invalid release URL")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, invalid("official download failed; try an offline archive with --file")
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxArchive {
		resp.Body.Close()
		return nil, invalid("official archive unavailable or oversized")
	}
	return resp.Body, nil
}

func verifyArchive(src io.Reader, dst io.Writer, expected string) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, maxArchive+1))
	if err != nil || n > maxArchive || hex.EncodeToString(h.Sum(nil)) != expected {
		return invalid("archive read failed or SHA-256 did not match the pinned release")
	}
	return nil
}

func extractExecutable(dir *store.Root, name string, src io.Reader, digest string) error {
	out, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer out.Close()
	sum, err := binselect.Digest(io.TeeReader(src, out), binselect.MaxExecutable)
	if err != nil || sum != digest {
		return binselect.ErrInvalid
	}
	if err = out.Chmod(0700); err != nil {
		return err
	}
	return out.Sync()
}

func extract(stage *store.Root, src io.Reader, r binselect.Release) error {
	if r.Tool != "mihomo" {
		return binselect.ErrInvalid
	}
	gz, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	defer gz.Close()
	return extractExecutable(stage, "mihomo", gz, r.Files["mihomo"])
}

func install(ctx context.Context, root *store.Root, r binselect.Release, local string) error {
	src, err := source(ctx, r, local)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := ".download-" + rand.Text()
	archive, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		return err
	}
	defer archive.Close()
	// Only the open FD retains the archive, even after a crash.
	if err = root.RemoveFile(tmp); err != nil {
		return err
	}
	if err = verifyArchive(src, archive, r.SHA256); err != nil {
		return err
	}
	if _, err = archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return publish(ctx, root, r.Version, r.Files, r, func(stage *store.Root) error {
		return extract(stage, archive, r)
	})
}

func publish(ctx context.Context, root *store.Root, version string, files map[string]string, receipt any, unpack func(*store.Root) error) error {
	name := ".stage-" + rand.Text()
	stage, err := root.CreateDir(name)
	if err != nil {
		return err
	}
	defer stage.Close()
	published := false
	defer func() {
		if !published {
			for n := range files {
				_ = stage.RemoveFile(n)
			}
			_ = stage.RemoveFile("installed.json")
			_ = root.RemoveDir(name)
		}
	}()
	if err = unpack(stage); err != nil {
		return invalid("could not extract the verified executables")
	}
	if err = stage.WriteJSONAtomic("installed.json", receipt); err != nil {
		return err
	}
	if err = stage.Sync(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = store.RenameExclusive(root.FD(), name, root.FD(), version); err != nil {
		return err
	}
	published = true
	return root.Sync()
}

// Walk from / with pinned parents. An untrusted writable ancestor could
// otherwise redirect an archive or a managed installation between opens.
func ringOpenPath(path string, directory bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil || path == "" {
		return nil, binselect.ErrInvalid
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.TrimPrefix(abs, "/"), "/")
	for i, part := range parts {
		dir := directory || i < len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if dir {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || dir && (st.Uid != 0 && st.Uid != uint32(os.Geteuid()) ||
			st.Mode&0022 != 0 && !(st.Uid == 0 && st.Mode&unix.S_ISVTX != 0)) ||
			!dir && (st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Mode&unix.S_IFMT != unix.S_IFREG ||
				uint32(st.Mode)&07777&^0644 != 0 || st.Mode&0400 == 0 || st.Size > maxArchive) {
			unix.Close(fd)
			return nil, binselect.ErrInvalid
		}
	}
	return os.NewFile(uintptr(fd), "ring input"), nil
}

// The same bounded verifier is used for --file previews, reuse and install.
// Authenticate compressed bytes before handing them to an archive parser.
func ringArchive(ctx context.Context, r binselect.RingRelease, local string) ([]byte, error) {
	if !r.Pinned() {
		return nil, binselect.ErrInvalid
	}
	var src io.ReadCloser
	var err error
	if local == "" {
		src, err = download(ctx, r.URL())
	} else {
		src, err = ringOpenPath(local, false)
		if err != nil {
			return nil, invalid("unsafe or unavailable local Ring archive")
		}
	}
	if err != nil {
		return nil, err
	}
	defer src.Close()
	var compressed bytes.Buffer
	if err := verifyArchive(src, &compressed, r.ArchiveSHA256); err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(&compressed)
	if err != nil {
		return nil, binselect.ErrInvalid
	}
	defer gz.Close()
	gz.Multistream(false)
	bounded := &io.LimitedReader{R: gz, N: binselect.MaxExecutable + (1 << 20)}
	tr := tar.NewReader(bounded)
	h, err := tr.Next()
	if err != nil || h.Name != binselect.RingTool || h.Typeflag != tar.TypeReg || h.Linkname != "" ||
		h.Size <= 0 || h.Size > binselect.MaxExecutable || h.Uid != 0 || h.Gid != 0 ||
		h.Mode&0500 != 0500 || h.Mode&^0755 != 0 {
		return nil, binselect.ErrInvalid
	}
	image := make([]byte, h.Size)
	if _, err := io.ReadFull(tr, image); err != nil || store.SHA256Hex(image) != r.ExecutableSHA256 {
		return nil, binselect.ErrInvalid
	}
	if _, err := tr.Next(); err != io.EOF {
		return nil, binselect.ErrInvalid
	}
	// Consume zero padding and check the gzip trailer, rejecting a second stream.
	var buf [4096]byte
	for {
		n, err := bounded.Read(buf[:])
		if !allZero(buf[:n]) || bounded.N == 0 {
			return nil, binselect.ErrInvalid
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, binselect.ErrInvalid
		}
	}
	if compressed.Len() != 0 || !ringImage(bytes.NewReader(image), r) {
		return nil, binselect.ErrInvalid
	}
	return image, nil
}

func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}
