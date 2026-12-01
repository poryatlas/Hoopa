package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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
		return result, errors.New("timeout")
	case http.StatusOK:
		var reply struct {
			Delay *int `json:"delay"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&reply); err != nil {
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
		return result, fmt.Errorf("Mihomo probe returned HTTP %d", resp.StatusCode)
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
