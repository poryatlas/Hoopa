package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/poryatlas/hoopa/internal/route"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

const (
	GeoIPFile         = "geoip.metadb"
	GeoSiteFile       = "geosite.dat"
	geoDataDir        = "geodata"
	geoDataFetchLimit = 128 << 20
)

type GeoDataStatus struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Present bool   `json:"present"`
	Valid   bool   `json:"valid"`
	Error   string `json:"error,omitempty"`
}

type geoDataDownload struct {
	name string
	data []byte
}

// ReadGeoData uses the configured read-only fallback only when the cache
// file is absent. A malformed or unsafe cache entry must be surfaced.
func ReadGeoData(cache *store.Root, fallback, name string) (data []byte, fromCache bool, err error) {
	if !store.IsGeoDataFile(name) {
		return nil, false, fmt.Errorf("%w: unsupported GeoData file", store.ErrValidation)
	}
	data, err = cache.ReadFile(filepath.Join(geoDataDir, name))
	if errors.Is(err, fs.ErrNotExist) && fallback != "" {
		data, err = store.ReadExternalFile(fallback, name)
		return data, false, err
	}
	return data, true, err
}

// CheckGeoData checks both supported files without spawning Mihomo or
// performing network I/O.
func CheckGeoData(paths store.Paths) ([]GeoDataStatus, error) {
	lock, err := paths.LockConfig(false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	cfg, err := lock.LoadConfig()
	if err != nil {
		return nil, err
	}
	if err := paths.ValidateRoleDirectories(); err != nil {
		return nil, err
	}
	cache, err := store.OpenRoot(paths.CacheDir, false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if cache != nil {
		defer cache.Close()
	}
	var invalid []error
	files := make([]GeoDataStatus, 0, 2)
	for _, name := range []string{GeoIPFile, GeoSiteFile} {
		data, fromCache, err := ReadGeoData(cache, cfg.Core.GeoDataDir, name)
		dir := cfg.Core.GeoDataDir
		if fromCache {
			dir = filepath.Join(paths.CacheDir, geoDataDir)
		}
		status := GeoDataStatus{Name: name, Path: filepath.Join(dir, name), Present: err == nil}
		if err == nil {
			err = ValidateGeoData(name, data, nil)
		}
		status.Valid = err == nil
		if err != nil {
			status.Error = store.Redact(err.Error())
			invalid = append(invalid, fmt.Errorf("%s: %s", name, status.Error))
		}
		files = append(files, status)
	}
	if len(invalid) != 0 {
		return files, errors.Join(append([]error{store.ErrValidation}, invalid...)...)
	}
	return files, nil
}

// DownloadGeoData fetches and validates every configured source before
// taking the writer lock. Managed cores use separate, pinned snapshots.
func DownloadGeoData(ctx context.Context, paths store.Paths, fetcher route.Fetcher, sources store.GeoDataSources, mode store.FetchConfig) ([]GeoDataStatus, error) {
	defaultMode := mode.Mode == ""
	if defaultMode {
		mode = sources.Fetch
	}
	if mode.Mode == "" {
		mode.Mode = "direct"
	}
	if err := mode.Validate(); err != nil {
		return nil, err
	}
	if err := paths.ValidateRoleDirectories(); err != nil {
		return nil, err
	}
	downloads := make([]geoDataDownload, 0, 2)
	fetcher.Paths = paths
	for _, source := range []struct{ name, url string }{
		{GeoIPFile, sources.GeoIPURL}, {GeoSiteFile, sources.GeoSiteURL},
	} {
		if source.url == "" {
			continue
		}
		data, err := fetcher.Get(ctx, source.url, mode, geoDataFetchLimit)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", source.name, err)
		}
		if err := ValidateGeoData(source.name, data, nil); err != nil {
			return nil, err
		}
		downloads = append(downloads, geoDataDownload{source.name, data})
	}
	if len(downloads) == 0 {
		return nil, fmt.Errorf("%w: configure at least one core.geodata_sources URL", store.ErrValidation)
	}

	lock, err := paths.LockConfigContext(ctx, true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	cfg, err := lock.LoadConfig()
	if err != nil {
		return nil, err
	}
	configured := cfg.Core.GeoDataSources
	if configured.GeoIPURL != sources.GeoIPURL || configured.GeoSiteURL != sources.GeoSiteURL ||
		(defaultMode && configured.Fetch != sources.Fetch) {
		return nil, store.ControlError("generation_conflict", "GeoData sources changed during download", nil)
	}
	if err := paths.ValidateRoleDirectories(); err != nil {
		return nil, err
	}
	cache, err := store.OpenRoot(paths.CacheDir, true)
	if err != nil {
		return nil, err
	}
	defer cache.Close()
	dir, err := cache.MkdirAll(geoDataDir)
	if err != nil {
		return nil, err
	}
	dir.Close()
	fd, err := cache.OpenDirFD(geoDataDir)
	if err != nil {
		return nil, err
	}
	dir, err = store.RootFromDirFD(fd)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := replaceGeoData(dir, fd, downloads, unix.Renameat); err != nil {
		return nil, err
	}
	files := make([]GeoDataStatus, 0, len(downloads))
	for _, entry := range downloads {
		files = append(files, GeoDataStatus{
			Name: entry.name, Path: filepath.Join(paths.CacheDir, geoDataDir, entry.name), Present: true, Valid: true,
		})
	}
	return files, nil
}

func replaceGeoData(dir *store.Root, dirFile *os.File, downloads []geoDataDownload, rename func(int, string, int, string) error) (err error) {
	type replacement struct {
		name, temp, backup string
	}
	entries := make([]replacement, len(downloads))
	fd := int(dirFile.Fd())
	replaced := 0
	defer func() {
		if err != nil {
			for i := replaced - 1; i >= 0; i-- {
				entry := &entries[i]
				if entry.backup == "" {
					err = errors.Join(err, unix.Unlinkat(fd, entry.name, 0))
				} else {
					err = errors.Join(err, unix.Renameat(fd, entry.backup, fd, entry.name))
					// If restoration failed, leave the original at its backup name.
					entry.backup = ""
				}
			}
		}
		for _, entry := range entries {
			for _, name := range []string{entry.temp, entry.backup} {
				if name != "" {
					err = errors.Join(err, unix.Unlinkat(fd, name, 0))
				}
			}
		}
		if replaced != 0 {
			if syncErr := dir.Sync(); syncErr != nil {
				err = errors.Join(err, &store.ErrDirSyncUnconfirmed{Dir: dirFile.Name(), Err: syncErr})
			}
		}
	}()
	// Sync every replacement before touching any target, so a staging error
	// leaves the previous cache entries and their metadata intact.
	for i, download := range downloads {
		temp := ".hoopa-geodata-" + rand.Text()
		file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return err
		}
		entries[i] = replacement{name: download.name, temp: temp}
		if _, err := file.Write(download.data); err != nil {
			return errors.Join(err, file.Close())
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			return err
		}
	}
	for i := range entries {
		entry := &entries[i]
		entry.backup, err = backUpGeoData(dir, fd, entry.name)
		if err != nil {
			return err
		}
	}
	for i := range entries {
		entry := &entries[i]
		if err := rename(fd, entry.temp, fd, entry.name); err != nil {
			return fmt.Errorf("replace %s: %w", entry.name, err)
		}
		entry.temp = ""
		replaced++
	}
	return nil
}

// Keep the original inode available for rollback without removing the target.
func backUpGeoData(dir *store.Root, fd int, name string) (string, error) {
	file, err := dir.OpenFile(name, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	var original, linked unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &original); err != nil {
		return "", err
	}
	backup := ".hoopa-geodata-" + rand.Text()
	if err := unix.Linkat(fd, name, fd, backup, 0); err != nil {
		return "", err
	}
	if err := unix.Fstatat(fd, backup, &linked, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return backup, err
	}
	if linked.Dev != original.Dev || linked.Ino != original.Ino {
		return backup, validationFailed("GeoData cache entry changed during replacement")
	}
	return backup, nil
}
