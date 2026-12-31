package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type serviceReport struct {
	Action    string `json:"action"`
	DryRun    bool   `json:"dry_run"`
	Installed bool   `json:"installed"`
	Manager   string `json:"manager"`
	Active    string `json:"active"`
	Enabled   string `json:"enabled"`
	Linger    string `json:"linger"`
	Hint      string `json:"hint"`
}

func manageService(inv Invocation, args []string) error {
	flags := commandFlags("service")
	dry := flags.Bool("dry-run", false, "preview without calling the manager")
	if !slices.Contains(strings.Fields("install enable disable start stop restart status uninstall"), args[0]) || flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return commandUsage("Invalid service arguments", serviceUsage)
	}
	r, err := userService(inv.Paths, args[0], *dry)
	if err != nil {
		return err
	}
	if inv.JSON {
		return WriteSuccess(inv.Stdout, r)
	}
	_, err = fmt.Fprintf(inv.Stdout, "User service %s dry_run=%t installed=%t manager=%s active=%s enabled=%s linger=%s\n%s\n", r.Action, r.DryRun, r.Installed, r.Manager, r.Active, r.Enabled, r.Linger, r.Hint)
	return err
}

func systemdQuery(name string, args ...string) (string, error) {
	timeout := 10 * time.Second
	if slices.Contains(args, "stop") || slices.Contains(args, "restart") || slices.Contains(args, "start") {
		timeout = 105 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	data, err := cmd.Output()
	return strings.TrimSpace(string(data)), err
}

func checkUserServicePlatform(goos string) error {
	if goos == "linux" {
		return nil
	}
	return fmt.Errorf("%w: systemd --user services are supported on Linux only; on %s run hoopa daemon run in the foreground", store.ErrValidation, goos)
}

func userService(paths store.Paths, action string, dry bool) (serviceReport, error) {
	r := serviceReport{Action: action, DryRun: dry, Manager: "unknown", Active: "unknown", Enabled: "unknown", Linger: "unknown",
		Hint: "Enable for user-manager startup. Staying up after SSH logout depends on linger and host policy. Hoopa never enables linger."}
	if err := checkUserServicePlatform(runtime.GOOS); err != nil {
		r.Manager = "unsupported"
		r.Hint = "Run hoopa daemon run in the foreground on macOS/non-Linux hosts."
		return r, err
	}
	base, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(base) {
		return r, fmt.Errorf("%w: missing user configuration directory", store.ErrValidation)
	}
	path := filepath.Join(base, "systemd/user/hoopa.service")
	unit, _, err := renderUserUnit(paths, "")
	if err != nil {
		return r, err
	}
	if action == "install" && !dry {
		if err := installUnit(path, unit); err != nil {
			return r, err
		}
	}
	existing, err := readUserFile(path)
	r.Installed = err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, err
	}
	if r.Installed && !bytes.Equal(existing, []byte(unit)) {
		return r, fmt.Errorf("%w: a different hoopa.service already exists. Inspect it with systemctl --user cat hoopa", store.ErrValidation)
	}
	if dry {
		return r, nil
	}
	run := func(args ...string) (string, error) {
		return systemdQuery("systemctl", append([]string{"--user", "--no-ask-password"}, args...)...)
	}
	if _, err := run("show", "-p", "Version", "--value"); err != nil {
		r.Manager = "unavailable"
		r.Hint = "No user manager. Run hoopa daemon run in a persistent session. Check the user bus and linger with your administrator."
		if action == "install" || action == "status" {
			return r, nil
		}
		return r, errors.New(r.Hint)
	}
	r.Manager = "available"
	if action == "install" {
		if _, err := run("daemon-reload"); err != nil {
			return r, errors.New("Unit installed. User manager reload failed")
		}
	}
	if state, _ := systemdQuery("loginctl", "show-user", strconv.Itoa(os.Getuid()), "-p", "Linger", "--value"); state == "yes" || state == "no" {
		r.Linger = state
	}
	refresh := func() {
		if state, _ := run("is-active", "hoopa.service"); slices.Contains([]string{"active", "inactive", "failed", "activating", "deactivating", "reloading"}, state) {
			r.Active = state
		}
		if state, _ := run("is-enabled", "hoopa.service"); slices.Contains([]string{"enabled", "disabled", "static", "masked", "enabled-runtime"}, state) {
			r.Enabled = state
		}
	}
	if action == "status" || action == "install" {
		refresh()
		return r, nil
	}
	if !r.Installed && action == "uninstall" {
		return r, nil
	}
	fragment, err := run("show", "hoopa.service", "-p", "FragmentPath", "--value")
	if !r.Installed || err != nil || fragment != path {
		return r, fmt.Errorf("%w: user manager cannot confirm this workspace's unit", store.ErrValidation)
	}
	if action == "uninstall" {
		refresh()
		if r.Active != "inactive" || r.Enabled != "disabled" {
			return r, errors.New("Stop and disable the unit before uninstalling")
		}
		if current, err := readUserFile(path); err != nil || !bytes.Equal(current, existing) {
			return r, fmt.Errorf("%w: service unit changed during uninstall", store.ErrValidation)
		}
		if err := os.Remove(path); err != nil {
			return r, err
		}
		r.Installed = false
		_, err = run("daemon-reload")
	} else {
		_, err = run(action, "hoopa.service")
	}
	if err != nil {
		return r, errors.New("User service action failed. Check hoopa service status and the user journal")
	}
	refresh()
	return r, nil
}

// Publish by link so a concurrently installed or hand-written unit always wins.
func installUnit(path, unit string) error {
	dir, err := openUserDirectory(filepath.Dir(path), true)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	name := ".hoopa-" + rand.Text()
	fd, err := unix.Openat(dir, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	tmp := os.NewFile(uintptr(fd), name)
	defer unix.Unlinkat(dir, name, 0)
	_, err = io.WriteString(tmp, unit)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err = unix.Linkat(dir, name, dir, filepath.Base(path), 0); errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

func openUserFile(path string, flags int) (*os.File, error) {
	dir, err := openUserDirectory(filepath.Dir(path), flags&unix.O_CREAT != 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dir)
	fd, err := unix.Openat(dir, filepath.Base(path), flags|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: cannot safely open user file", store.ErrValidation)
	}
	file := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink < 1 || st.Nlink > 1 && flags&unix.O_APPEND != 0 || st.Uid != uint32(os.Getuid()) || st.Mode&0022 != 0 || st.Size > 1<<20 {
		file.Close()
		return nil, fmt.Errorf("%w: expected an owned regular user file without shared write access", store.ErrValidation)
	}
	return file, nil
}

func readUserFile(path string) ([]byte, error) {
	f, err := openUserFile(path, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// Walk the absolute directory from an open parent. A linked ancestor must
// never cause even an empty config or shell directory to be made elsewhere.
func openUserDirectory(path string, create bool) (int, error) {
	if !filepath.IsAbs(path) {
		return -1, store.ErrValidation
	}
	flags := unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW | platform.PathOpenFlag
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(filepath.Clean(path), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, flags, 0)
		if create && errors.Is(err, fs.ErrNotExist) {
			if err = unix.Mkdirat(fd, part, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
				unix.Close(fd)
				return -1, err
			}
			next, err = unix.Openat(fd, part, flags, 0)
		}
		unix.Close(fd)
		if errors.Is(err, fs.ErrNotExist) {
			return -1, err
		}
		if err != nil {
			return -1, fmt.Errorf("%w: unsafe user directory", store.ErrValidation)
		}
		fd = next
	}
	return fd, nil
}
