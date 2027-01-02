package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/poryatlas/hoopa/internal/platform"
	"github.com/poryatlas/hoopa/internal/store"
	"golang.org/x/sys/unix"
)

type ringLoginCapabilities struct {
	Outbound bool `json:"outbound"`
	Inbound  bool `json:"inbound"`
	Relay    bool `json:"relay"`
}

type ringLoginResult struct {
	State                string                 `json:"state"`
	Phase                string                 `json:"phase,omitempty"`
	Effective            *ringLoginCapabilities `json:"effective,omitempty"`
	OperationID          string                 `json:"operation_id"`
	AuthGeneration       *uint64                `json:"auth_generation"`
	ExpiresAt            time.Time              `json:"expires_at"`
	AuthURL              string                 `json:"auth_url"`
	ConfirmationRequired bool                   `json:"confirmation_required"`
	TailnetID            string                 `json:"tailnet_id"`
	MagicDNSSuffix       string                 `json:"magic_dns_suffix"`
}

const ringLoginConfirmedMessage = "Ring login confirmed. Tailnet identity is bound/refreshed and Ring remains stopped with zero active capabilities.\nRun 'hoopa ring up' to activate the committed config/ring.yaml template, or 'hoopa ring up --mode outbound-only --for 2h' for a bounded override."
const ringLoginActiveMessage = "Ring login confirmed. Tailnet identity is confirmed and Ring authorization is active (phase=ready).\nRun 'hoopa ring status' to inspect active capabilities and deadlines."

func formatRingLoginConfirmedMessage(res ringLoginResult) string {
	if res.Phase == "ready" || (res.Effective != nil && (res.Effective.Outbound || res.Effective.Inbound || res.Effective.Relay)) {
		return ringLoginActiveMessage
	}
	return ringLoginConfirmedMessage
}

func (a App) ringLoginCommand(inv Invocation, args []string) error {
	flags := commandFlags("ring login")
	readKey := flags.Bool("auth-key-stdin", false, "read one key")
	confirm := flags.String("confirm-tailnet", "", "confirm stable ID")
	operation := flags.String("operation-id", "", "operation that returned the candidate")
	cancelID := flags.String("cancel", "", "cancel a pending operation")
	invalid := commandUsage("invalid Ring command or arguments", ringSynopsis("login"))
	if duplicateRingFlags(args) || flags.Parse(args) != nil || flags.NArg() != 0 {
		return invalid
	}

	body := map[string]any{}
	if flagPresent(flags, "confirm-tailnet") {
		if *confirm == "" || len(*confirm) > 128 || strings.HasPrefix(*confirm, "-") {
			return invalid
		}
		body["confirm_tailnet"] = *confirm
	}
	if flagPresent(flags, "operation-id") {
		if *confirm == "" || *readKey || *operation == "" || strings.HasPrefix(*operation, "-") {
			return invalid
		}
		body["operation_id"] = *operation
	}
	if flagPresent(flags, "cancel") {
		if *readKey || *confirm != "" || *cancelID == "" || strings.HasPrefix(*cancelID, "-") {
			return invalid
		}
		body["cancel"], body["operation_id"] = true, *cancelID
	}
	if *readKey {
		if inv.Stdin == nil {
			return invalid
		}
		raw, err := io.ReadAll(io.LimitReader(inv.Stdin, (16<<10)+3))
		defer clear(raw)
		key := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		if err != nil || len(key) == 0 || len(key) > 16<<10 || bytes.ContainsAny(key, "\r\n\x00") || !utf8.Valid(key) {
			return invalid
		}
		body["auth_key"] = string(key)
	}

	client, err := a.openControlClientV2(inv.Paths)
	if err != nil {
		return err
	}
	// Bound initial RPCs separately from the browser login's own deadline.
	ctx := inv.signalContext
	if ctx == nil {
		var stop context.CancelFunc
		ctx, stop = commandContext(0)
		defer stop()
	}
	request, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	if *cancelID == "" {
		generation, err := ringCurrentGeneration(request, client)
		if err != nil {
			return ringLoginRequestError(request, err, body)
		}
		body["expected_auth_generation"] = generation
	}
	data, err := client.callRing(request, "login", body)
	if err != nil {
		return ringLoginRequestError(request, err, body)
	}
	stop()

	in, inputFile := inv.Stdin.(*os.File)
	out, outputFile := inv.Stdout.(*os.File)
	if inv.JSON || len(args) != 0 || !inputFile || !outputFile || !isTerminal(int(in.Fd())) || !isTerminal(int(out.Fd())) {
		if !inv.JSON {
			var res ringLoginResult
			if json.Unmarshal(data, &res) == nil && res.State == "confirmed" {
				_, err := fmt.Fprintln(inv.Stdout, formatRingLoginConfirmedMessage(res))
				return err
			}
		}
		return renderRingResult(inv, data)
	}
	var result ringLoginResult
	if json.Unmarshal(data, &result) != nil {
		return errors.New("invalid Ring login response")
	}
	return finishRingLogin(ctx, client, in, out, inv.Stderr, result)
}

func finishRingLogin(ctx context.Context, client *controlClient, in *os.File, out, stderr io.Writer, initial ringLoginResult) (err error) {
	switch initial.State {
	case "confirmed":
		_, err := fmt.Fprintln(out, formatRingLoginConfirmedMessage(initial))
		return err
	case "pending", "needs_confirmation":
	default:
		return errors.New("invalid Ring login state")
	}
	if initial.AuthGeneration == nil || initial.OperationID == "" || initial.ExpiresAt.IsZero() {
		return errors.New("invalid Ring login operation")
	}

	awaitingConsent := initial.ConfirmationRequired || initial.State == "needs_confirmation"
	defer func() {
		if awaitingConsent && errors.Is(err, context.Canceled) {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer stop()
			if cancelErr := cancelRingLogin(cleanup, client, initial.OperationID); cancelErr != nil && stderr != nil {
				fmt.Fprintln(stderr, "Could not cancel the interrupted Ring login operation.")
			}
		}
	}()
	ctx, cancel := context.WithDeadline(ctx, initial.ExpiresAt)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if initial.State == "pending" {
		if initial.AuthURL != "" {
			loginURL, err := url.Parse(initial.AuthURL)
			if err != nil || loginURL.Hostname() == "" || loginURL.User != nil || (loginURL.Scheme != "https" && loginURL.Scheme != "http") ||
				strings.ContainsFunc(initial.AuthURL, func(r rune) bool { return r <= ' ' || r >= 127 }) {
				return errors.New("invalid Ring login URL")
			}
			if _, err := fmt.Fprintf(out, "Open this URL to sign in to your Tailnet.\n%s\n", initial.AuthURL); err != nil {
				return err
			}
		}
		if initial.AuthURL == "" {
			if _, err := fmt.Fprintf(out, "Login is already pending. To start over, run hoopa ring login --cancel %q.\n", initial.OperationID); err != nil {
				return err
			}
		}
		if !initial.ConfirmationRequired {
			_, err := fmt.Fprintln(out, "Run hoopa ring status to check login progress.")
			return err
		}
		if _, err := fmt.Fprintln(out, "Waiting for browser sign-in. Return here to confirm the Tailnet."); err != nil {
			return err
		}
	}

	generation := *initial.AuthGeneration
	body := map[string]any{"expected_auth_generation": generation}
	candidate := initial
	if initial.State == "pending" {
		if err := awaitRingLoginCandidate(ctx, client, generation, initial.OperationID); err != nil {
			return err
		}
		data, err := client.callRing(ctx, "login", body)
		if err != nil {
			return ringLoginRequestError(ctx, err, body)
		}
		candidate = ringLoginResult{}
		if json.Unmarshal(data, &candidate) != nil {
			return errors.New("invalid Ring login candidate")
		}
	}
	if candidate.State != "needs_confirmation" || candidate.AuthGeneration == nil || *candidate.AuthGeneration != generation ||
		candidate.OperationID != initial.OperationID || candidate.ExpiresAt.IsZero() || candidate.TailnetID == "" || candidate.MagicDNSSuffix == "" || !candidate.ConfirmationRequired || candidate.AuthURL != "" {
		return errors.New("Ring login operation changed before confirmation")
	}

	ctx, stop := context.WithDeadline(ctx, candidate.ExpiresAt)
	defer stop()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Ignore input typed or pasted before the network was known.
	if err := platform.FlushTerminalInput(int(in.Fd())); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Tailnet ID: %q\nMagicDNS suffix: %q\nBind Ring to this Tailnet? [y/N] ", candidate.TailnetID, candidate.MagicDNSSuffix); err != nil {
		return err
	}
	accepted, err := readRingLoginConfirmation(ctx, in)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	awaitingConsent = false
	if !accepted {
		if err := cancelRingLogin(ctx, client, initial.OperationID); err != nil {
			return err
		}
		return &store.ErrorInfo{
			Code: "login_not_confirmed", ExitCode: ExitRouteUnavailable,
			Message: "Ring login was declined and the pending operation was canceled.",
		}
	}
	body["operation_id"], body["confirm_tailnet"] = initial.OperationID, candidate.TailnetID
	data, err := client.callRing(ctx, "login", body)
	if err != nil {
		return ringLoginRequestError(ctx, err, body)
	}
	var confirmed ringLoginResult
	if json.Unmarshal(data, &confirmed) != nil || confirmed.State != "confirmed" || confirmed.OperationID != initial.OperationID {
		return errors.New("invalid Ring login confirmation response")
	}
	_, err = fmt.Fprintln(out, formatRingLoginConfirmedMessage(confirmed))
	return err
}

func cancelRingLogin(ctx context.Context, client *controlClient, operationID string) error {
	body := map[string]any{"cancel": true, "operation_id": operationID}
	data, err := client.callRing(ctx, "login", body)
	if err != nil {
		return ringLoginRequestError(ctx, err, body)
	}
	var cancelled ringLoginResult
	if json.Unmarshal(data, &cancelled) != nil || cancelled.State != "cancelled" || cancelled.OperationID != operationID {
		return errors.New("invalid Ring login cancellation response")
	}
	return nil
}

func awaitRingLoginCandidate(ctx context.Context, client *controlClient, generation uint64, operationID string) error {
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	for {
		data, err := client.callRing(ctx, "status", nil)
		if err != nil {
			return ringLoginRequestError(ctx, err, nil)
		}
		var status struct {
			Phase      string  `json:"phase"`
			Generation *uint64 `json:"auth_generation"`
			Plugin     struct {
				OperationID string `json:"login_operation_id"`
			}
		}
		if json.Unmarshal(data, &status) != nil || status.Generation == nil || *status.Generation != generation || status.Plugin.OperationID != operationID {
			return errors.New("Ring login operation changed before confirmation")
		}
		switch status.Phase {
		case "needs_confirmation":
			return nil
		case "auth_login":
		default:
			return errors.New("Ring login ended before confirmation")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}

func readRingLoginConfirmation(ctx context.Context, in *os.File) (bool, error) {
	fd := int(in.Fd())
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var line [128]byte
	size := 0
	deadline, _ := ctx.Deadline()
	for size < len(line) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		wait := min(time.Until(deadline), 100*time.Millisecond)
		if wait <= 0 {
			return false, context.DeadlineExceeded
		}
		ready, err := unix.Poll(poll, int((wait+time.Millisecond-1)/time.Millisecond))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		if ready == 0 {
			continue
		}
		if poll[0].Revents&unix.POLLIN == 0 {
			return false, nil
		}
		n, err := unix.Read(fd, line[size:])
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil || n == 0 {
			return false, err
		}
		size += n
		if end := bytes.IndexByte(line[:size], '\n'); end >= 0 {
			answer := strings.TrimSpace(string(line[:end]))
			return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
		}
	}
	return false, nil
}

func ringLoginRequestError(ctx context.Context, err error, body map[string]any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	info := describeError(err)
	key, _ := body["auth_key"].(string)
	info.Message = store.RedactPrivateURLs(store.Redact(info.Message, key))
	info.Details = nil
	return &info
}
