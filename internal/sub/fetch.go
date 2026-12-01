package sub

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const urlFileLimit = 16 << 10

type remoteFetchError struct{ error }

func (e remoteFetchError) Unwrap() error { return e.error }

func fetch(ctx context.Context, fetcher route.Fetcher, source SubscriptionSource, mode store.FetchConfig) ([]byte, error) {
	file, err := fetcher.Paths.OpenInputFile(filepath.Clean(source.SourcePath))
	if err != nil {
		return nil, sourceFileError("open", err)
	}
	limit := route.DefaultFetchLimit
	if source.SourceType == "url_file" {
		var info unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &info); err != nil {
			file.Close()
			return nil, sourceFileError("inspect", err)
		}
		if info.Uid != uint32(os.Geteuid()) || info.Mode != unix.S_IFREG|0o600 {
			file.Close()
			return nil, invalidf("url_file must be owned by the current user with mode 0600")
		}
		limit = urlFileLimit
	}
	data, err := store.ReadBounded(file, limit)
	file.Close()
	if errors.Is(err, store.ErrInputTooLarge) {
		return nil, invalidf("subscription source file exceeds %d bytes", limit)
	}
	if err != nil {
		return nil, sourceFileError("read", err)
	}
	if source.SourceType == "file" {
		return data, nil
	}
	data, err = fetcher.Get(ctx, strings.TrimSpace(string(data)), mode, route.DefaultFetchLimit)
	if err != nil {
		return nil, remoteFetchError{err}
	}
	return data, nil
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
