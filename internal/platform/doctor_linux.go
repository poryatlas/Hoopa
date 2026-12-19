package platform

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Trial describes a foreground diagnostic invocation. A zero output limit
// discards stdout. Stdin and stderr always use the null device.
type Trial struct {
	Argv, Env   []string
	OutputLimit int
	Path        string // Optional pre-resolved executable, preserving literal argv[0].
}

type TrialResult struct {
	Output                               []byte
	Success, Overflow, Started, TimedOut bool
}

const trialCleanup = 300 * time.Millisecond

// RunTrial owns the new process group until Wait reaps the leader. In
// particular, no group signal can be sent after its ID could have been reused.
// watch must return on cancellation, including normal direct child exit.
func RunTrial(ctx context.Context, t Trial, watch func(context.Context, int) error) (TrialResult, error) {
	var result TrialResult
	if len(t.Argv) == 0 || t.Argv[0] == "" {
		return result, fs.ErrNotExist
	}
	work := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		work, cancel = context.WithDeadline(ctx, deadline.Add(-trialCleanup))
		defer cancel()
	}
	path := t.Path
	if path == "" {
		path = t.Argv[0]
	}
	cmd := exec.Command(path, t.Argv[1:]...)
	cmd.Args[0] = t.Argv[0]
	cmd.Env = t.Env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var reader, writer *os.File
	if t.OutputLimit > 0 {
		var err error
		reader, writer, err = os.Pipe()
		if err != nil {
			return result, err
		}
		defer reader.Close()
		cmd.Stdout = writer
	}

	err := work.Err()
	if err == nil {
		err = cmd.Start()
	}
	if writer != nil {
		writer.Close()
	}
	if err != nil {
		if work.Err() != nil {
			result.TimedOut = work.Err() == context.DeadlineExceeded
			return result, work.Err()
		}
		if errors.Is(err, exec.ErrNotFound) {
			err = fs.ErrNotExist
		}
		if errors.Is(err, fs.ErrNotExist) {
			if _, statErr := os.Stat(cmd.Path); statErr == nil {
				err = unix.ENOEXEC
			}
		}
		return result, err
	}
	result.Started = true
	pid := cmd.Process.Pid
	watchCtx, stopWatch := context.WithCancel(work)
	defer stopWatch()
	var watched chan error
	if watch != nil {
		watched = make(chan error, 1)
		go func(done chan error) { done <- watch(watchCtx, pid) }(watched)
	}
	var output chan []byte
	if reader != nil {
		output = make(chan []byte, 1)
		go func(done chan []byte) {
			data, err := io.ReadAll(io.LimitReader(reader, int64(t.OutputLimit)+1))
			if err != nil {
				data = nil
			}
			done <- data
		}(output)
	}
	exited := make(chan error, 1)
	go func(done chan error) {
		// Keep the direct child waitable until all group cleanup is complete.
		var status unix.Siginfo
		for {
			err := unix.Waitid(unix.P_PID, pid, &status, unix.WEXITED|unix.WNOWAIT, nil)
			if !errors.Is(err, unix.EINTR) {
				stopWatch()
				done <- err
				return
			}
		}
	}(exited)

	var cause error
	for exited != nil || output != nil || watched != nil {
		select {
		case err := <-exited:
			exited = nil
			cause = err
		case err := <-watched:
			watched = nil
			cause = err
		case data := <-output:
			output = nil
			result.Overflow = len(data) > t.OutputLimit
			if !result.Overflow {
				result.Output = data
			}
		case <-work.Done():
			cause = work.Err()
		}
		if cause != nil || result.Overflow {
			break
		}
	}
	if cause == nil && !result.Overflow {
		cause = work.Err()
	}
	stopWatch()
	if reader != nil {
		reader.Close()
	}
	if exited != nil {
		_ = unix.Kill(-pid, unix.SIGTERM)
		// A short graceful stop leaves room for forced termination, reaping,
		// adapter guards and reporting within the same deadline.
		select {
		case <-exited:
			exited = nil
		case <-time.After(60 * time.Millisecond):
		}
	}
	_ = unix.Kill(-pid, unix.SIGKILL)
	if exited != nil {
		// The child can move to a different group. The unreaped leader is
		// still ours, but no other member of its new group is ours to signal.
		_ = cmd.Process.Kill()
		<-exited
	}
	waitErr := cmd.Wait()
	if watched != nil {
		if watchErr := <-watched; watchErr != nil && cause == nil {
			cause = watchErr
		}
	}
	if output != nil {
		<-output
	}
	result.Success = waitErr == nil && !result.Overflow
	result.TimedOut = errors.Is(cause, context.DeadlineExceeded)
	return result, cause
}

// TrialPort holds a non-listening, exclusive IPv4 bind for a negative control.
type TrialPort struct {
	fd       int
	endpoint netip.AddrPort
}

func ReserveTrialPort() (*TrialPort, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, err
	}
	addr := [4]byte{127, 0, 0, 1}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: addr}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	bound, err := unix.Getsockname(fd)
	a, ok := bound.(*unix.SockaddrInet4)
	if err != nil || !ok || a.Port == 0 || a.Addr != addr {
		unix.Close(fd)
		return nil, unix.EADDRNOTAVAIL
	}
	return &TrialPort{fd: fd, endpoint: netip.AddrPortFrom(netip.AddrFrom4(addr), uint16(a.Port))}, nil
}

func (p *TrialPort) Endpoint() netip.AddrPort { return p.endpoint }
func (p *TrialPort) Close() error {
	if p.fd < 0 {
		return nil
	}
	err := unix.Close(p.fd)
	p.fd = -1
	return err
}
func (p *TrialPort) Refused(ctx context.Context) bool {
	if p.fd < 0 || ctx.Err() != nil {
		return false
	}
	bound, err := unix.Getsockname(p.fd)
	a, ok := bound.(*unix.SockaddrInet4)
	if err != nil || !ok || a.Port != int(p.endpoint.Port()) || a.Addr != p.endpoint.Addr().As4() {
		return false
	}
	d := net.Dialer{Timeout: 250 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp4", p.endpoint.String())
	if err == nil {
		conn.Close()
		return false
	}
	return errors.Is(err, unix.ECONNREFUSED)
}
