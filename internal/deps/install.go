// Package deps checks and manages optional, workspace-local Linux dependencies.
package deps

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
			case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com", "pkgs.tailscale.com", "dl.tailscale.com":
				return nil
			}
			return errors.New("unexpected download host")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL(), nil)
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
	gz, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	defer gz.Close()
	if r.Tool == "mihomo" {
		return extractExecutable(stage, "mihomo", gz, r.Files["mihomo"])
	}
	// Only copy the two allowlisted regular entries, never archive paths,
	// links, permissions, surrounding directories or service files.
	root := fmt.Sprintf("tailscale_%s_%s/", r.Version, r.Arch)
	tr := tar.NewReader(io.LimitReader(gz, 2*binselect.MaxExecutable+1<<20))
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		hdr, err := tr.Next()
		if err == io.EOF && len(seen) == 2 {
			return nil
		}
		if err != nil {
			return binselect.ErrInvalid
		}
		name := filepath.Base(hdr.Name)
		digest, ok := r.Files[name]
		if !ok || hdr.Name != root+name {
			continue
		}
		if hdr.Typeflag != tar.TypeReg || seen[name] || hdr.Size > binselect.MaxExecutable {
			return binselect.ErrInvalid
		}
		if err := extractExecutable(stage, name, tr, digest); err != nil {
			return err
		}
		seen[name] = true
	}
	return binselect.ErrInvalid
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
	name := ".stage-" + rand.Text()
	stage, err := root.CreateDir(name)
	if err != nil {
		return err
	}
	defer stage.Close()
	published := false
	defer func() {
		if !published {
			for n := range r.Files {
				_ = stage.RemoveFile(n)
			}
			_ = stage.RemoveFile("installed.json")
			_ = root.RemoveDir(name)
		}
	}()
	if err = extract(stage, archive, r); err != nil {
		return invalid("could not extract the verified executables")
	}
	if err = stage.WriteJSONAtomic("installed.json", r); err != nil {
		return err
	}
	if err = stage.Sync(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = unix.Renameat2(root.FD(), name, root.FD(), r.Version, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	published = true
	return root.Sync()
}
