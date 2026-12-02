package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ProbeClient uses a fresh, identity-verified HTTP/1.1 connection for each
// probe. The transport can only retry on a previously used connection.
type ProbeClient struct {
	client *Client
}

func NewProbeClient(runtime CoreRuntimeState, secret string, opts ClientOptions) (*ProbeClient, error) {
	opts.DisableKeepAlives = true
	opts.singleAttempt = true
	client, err := NewClient(runtime.ControllerListen, secret, runtime.ProcessIdentity, opts)
	if err != nil {
		return nil, err
	}
	return &ProbeClient{client: client}, nil
}

type ProbeResult struct {
	MutationResult
	DelayMS *int
}

// ErrProbeTargetTimeout marks a target failure reported by the Mihomo delay endpoint.
var ErrProbeTargetTimeout = errors.New("timeout")

// probeTimeoutResponse preserves the error text used by the interactive delay API.
type probeTimeoutResponse string

func (e probeTimeoutResponse) Error() string { return string(e) }
func (e probeTimeoutResponse) Unwrap() error { return ErrProbeTargetTimeout }

func (c *ProbeClient) Delay(ctx context.Context, node, target string, timeoutMS int, beforeFirstWrite func() error) (ProbeResult, error) {
	query := url.Values{"url": {target}, "timeout": {strconv.Itoa(timeoutMS)}}
	path := "/proxies/" + url.PathEscape(node) + "/delay?" + query.Encode()
	resp, outcome, err := c.client.watchedRequest(ctx, http.MethodGet, path, nil, beforeFirstWrite)
	result := ProbeResult{MutationResult: outcome}
	if err != nil {
		return result, errors.New("Mihomo probe transport failed")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusGatewayTimeout, http.StatusRequestTimeout:
		return result, ErrProbeTargetTimeout
	case http.StatusOK:
		var reply struct {
			Delay *int `json:"delay"`
		}
		dec := json.NewDecoder(resp.Body)
		if dec.Decode(&reply) != nil || !errors.Is(dec.Decode(&struct{}{}), io.EOF) {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			return result, errors.New("Mihomo returned an invalid probe result")
		}
		if reply.Delay == nil || *reply.Delay < 0 {
			return result, errors.New("Mihomo returned an invalid probe result")
		}
		result.DelayMS = reply.Delay
		return result, nil
	default:
		message := fmt.Sprintf("Mihomo probe returned HTTP %d", resp.StatusCode)
		if resp.StatusCode == http.StatusServiceUnavailable ||
			(resp.StatusCode >= 400 && resp.StatusCode != http.StatusUnauthorized &&
				resp.StatusCode != http.StatusForbidden && isProbeTimeoutEnvelope(resp.Body)) {
			return result, probeTimeoutResponse(message)
		}
		return result, errors.New(message)
	}
}

func isProbeTimeoutEnvelope(body io.Reader) bool {
	const maxSize = 4 << 10
	raw, err := io.ReadAll(io.LimitReader(body, maxSize+1))
	if err != nil || len(raw) > maxSize || !utf8.Valid(raw) {
		return false
	}
	var reply struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &reply) != nil {
		return false
	}
	message := strings.ToLower(strings.TrimSpace(reply.Message))
	switch message {
	case "timeout", "an error occurred in the delay test", "i/o timeout", "context deadline exceeded":
		return true
	default:
		return strings.HasSuffix(message, ": i/o timeout") || strings.HasSuffix(message, ": context deadline exceeded")
	}
}

// ConnectionPort accepts both controller encodings. A malformed port leaves
// the connection visible but cannot be used for listener attribution.
type ConnectionPort uint16

func (p *ConnectionPort) UnmarshalJSON(data []byte) error {
	value := string(data)
	if len(data) > 0 && data[0] == '"' {
		_ = json.Unmarshal(data, &value)
	}
	port, err := strconv.ParseUint(value, 10, 16)
	*p = 0
	if err == nil {
		*p = ConnectionPort(port)
	}
	return nil
}

type ConnectionMetadata struct {
	Network         string         `json:"network"`
	SourceIP        string         `json:"sourceIP"`
	SourcePort      ConnectionPort `json:"sourcePort"`
	DestinationIP   string         `json:"destinationIP"`
	DestinationPort ConnectionPort `json:"destinationPort"`
	Host            string         `json:"host"`
	InboundName     string         `json:"inboundName"`
	InboundPort     ConnectionPort `json:"inboundPort"`
}

type Connection struct {
	ID       string             `json:"id"`
	Metadata ConnectionMetadata `json:"metadata"`
	Upload   uint64             `json:"upload"`
	Download uint64             `json:"download"`
	Start    string             `json:"start"`
	Chains   []string           `json:"chains"`
	Rule     string             `json:"rule"`
}

type Connections struct {
	DownloadTotal uint64       `json:"downloadTotal"`
	UploadTotal   uint64       `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
}

func (c *Client) Connections(ctx context.Context) (Connections, error) {
	var snapshot Connections
	err := c.get(ctx, "/connections", &snapshot)
	return snapshot, err
}

// ErrInvalidConnectionsSample marks malformed or incomplete metering snapshots.
var ErrInvalidConnectionsSample = errors.New("invalid Mihomo connections sample")

type RawConnectionMetadata struct {
	Network         string         `json:"network"`
	SourceIP        string         `json:"sourceIP"`
	SourcePort      ConnectionPort `json:"sourcePort"`
	DestinationIP   string         `json:"destinationIP"`
	DestinationPort ConnectionPort `json:"destinationPort"`
	Host            string         `json:"host"`
	InboundName     string         `json:"inboundName"`
	InboundIP       string         `json:"inboundIP"`
	InboundPort     ConnectionPort `json:"inboundPort"`
	Process         string         `json:"process"`
	ProcessPath     string         `json:"processPath"`
	UID             int            `json:"uid"`
}

type RawConnection struct {
	ID       string                `json:"id"`
	Metadata RawConnectionMetadata `json:"metadata"`
	Upload   *uint64               `json:"upload"`
	Download *uint64               `json:"download"`
	Start    string                `json:"start"`
	Chains   []string              `json:"chains"`
	Rule     string                `json:"rule"`
}

type RawConnectionsSample struct {
	DownloadTotal *uint64         `json:"downloadTotal"`
	UploadTotal   *uint64         `json:"uploadTotal"`
	Connections   []RawConnection `json:"connections"`
}

type ValidatedConnection struct {
	ID       string
	Metadata RawConnectionMetadata
	Upload   uint64
	Download uint64
	Start    string
	Chains   []string
	Rule     string
}

type ValidatedConnectionsSample struct {
	DownloadTotal uint64
	UploadTotal   uint64
	Connections   []ValidatedConnection
}

func DecodeConnectionsSample(raw []byte) (ValidatedConnectionsSample, error) {
	var wire RawConnectionsSample
	if !utf8.Valid(raw) || json.Unmarshal(raw, &wire) != nil {
		return ValidatedConnectionsSample{}, fmt.Errorf("%w: malformed JSON", ErrInvalidConnectionsSample)
	}
	if wire.UploadTotal == nil || wire.DownloadTotal == nil {
		return ValidatedConnectionsSample{}, fmt.Errorf("%w: missing total counter", ErrInvalidConnectionsSample)
	}

	sample := ValidatedConnectionsSample{
		UploadTotal:   *wire.UploadTotal,
		DownloadTotal: *wire.DownloadTotal,
		Connections:   make([]ValidatedConnection, 0, len(wire.Connections)),
	}
	for i, conn := range wire.Connections {
		if conn.ID == "" || conn.Start == "" || conn.Upload == nil || conn.Download == nil {
			return ValidatedConnectionsSample{}, fmt.Errorf("%w: connection %d has a missing identity or counter", ErrInvalidConnectionsSample, i)
		}
		sample.Connections = append(sample.Connections, ValidatedConnection{
			ID:       conn.ID,
			Metadata: conn.Metadata,
			Upload:   *conn.Upload,
			Download: *conn.Download,
			Start:    conn.Start,
			Chains:   conn.Chains,
			Rule:     conn.Rule,
		})
	}
	return sample, nil
}

const maxConnectionsSampleSize = 16 << 20

// RawConnections polls the same validated metering snapshot over HTTP.
func (c *Client) RawConnections(ctx context.Context) (ValidatedConnectionsSample, error) {
	resp, err := c.request(ctx, http.MethodGet, "/connections", nil, nil)
	if err != nil {
		return ValidatedConnectionsSample{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ValidatedConnectionsSample{}, fmt.Errorf("Mihomo controller returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxConnectionsSampleSize+1))
	if err != nil {
		if ctx.Err() != nil {
			return ValidatedConnectionsSample{}, ctx.Err()
		}
		return ValidatedConnectionsSample{}, fmt.Errorf("read Mihomo connections sample: %w", err)
	}
	if len(raw) > maxConnectionsSampleSize {
		return ValidatedConnectionsSample{}, fmt.Errorf("%w: sample exceeds size limit", ErrInvalidConnectionsSample)
	}
	return DecodeConnectionsSample(raw)
}

func (c *Client) CloseConnection(ctx context.Context, id string) error {
	return c.deleteConnections(ctx, "/connections/"+url.PathEscape(id))
}

func (c *Client) CloseConnections(ctx context.Context) error {
	return c.deleteConnections(ctx, "/connections")
}

func (c *Client) deleteConnections(ctx context.Context, path string) error {
	resp, err := c.request(ctx, http.MethodDelete, path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Mihomo controller returned HTTP %d", resp.StatusCode)
	}
	return nil
}
