package sub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const urlFileLimit = 16 << 10

type remoteFetchError struct{ error }

func (e remoteFetchError) Unwrap() error { return e.error }

func fetch(ctx context.Context, fetcher route.Fetcher, source SubscriptionSource, mode store.FetchConfig) (route.HTTPResponse, error) {
	file, err := fetcher.Paths.OpenInputFile(filepath.Clean(source.SourcePath))
	if err != nil {
		return route.HTTPResponse{}, sourceFileError("open", err)
	}
	limit := route.DefaultFetchLimit
	if source.SourceType == "url_file" {
		var info unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &info); err != nil {
			file.Close()
			return route.HTTPResponse{}, sourceFileError("inspect", err)
		}
		if info.Uid != uint32(os.Geteuid()) || info.Mode != unix.S_IFREG|0o600 {
			file.Close()
			return route.HTTPResponse{}, invalidf("url_file must be owned by the current user with mode 0600")
		}
		limit = urlFileLimit
	}
	data, err := store.ReadBounded(file, limit)
	file.Close()
	if errors.Is(err, store.ErrInputTooLarge) {
		return route.HTTPResponse{}, invalidf("subscription source file exceeds %d bytes", limit)
	}
	if err != nil {
		return route.HTTPResponse{}, sourceFileError("read", err)
	}
	if source.SourceType == "file" {
		return route.HTTPResponse{Body: data, FetchedAt: time.Now().UTC()}, nil
	}
	resp, err := fetcher.GetResponse(ctx, strings.TrimSpace(string(data)), mode, route.DefaultFetchLimit)
	if err != nil {
		return resp, remoteFetchError{err}
	}
	return resp, nil
}

func sourceFileError(op string, err error) error {
	if errors.Is(err, store.ErrValidation) {
		return invalidf("cannot %s subscription source file: expected a confined regular file", op)
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("cannot %s subscription source file: %w", op, err)
}
