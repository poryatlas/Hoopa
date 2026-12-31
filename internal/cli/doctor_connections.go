package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/poryatlas/hoopa/internal/doctor"
)

const (
	doctorConnectionBudget = 32 << 20
	doctorConnectionRows   = 4096
)

// The baseline and every subsequent sample share a single budget. A partial
// sample cannot rule out a competing connection on another listener.
type doctorSampler struct {
	reader    *doctorReader
	remaining int64
}

func (s *doctorSampler) read(ctx context.Context) ([]doctor.Connection, error) {
	if s.remaining <= 0 {
		return nil, doctor.ErrSampleLimit
	}
	data, n, err := s.reader.get(ctx, "/v1/connections", s.remaining)
	s.remaining -= n
	if errors.Is(err, errDoctorReadLimit) {
		return nil, doctor.ErrSampleLimit
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, doctorReadError(err)
	}
	return decodeConnectionRows(ctx, data)
}

// Empty fields are possible in an unfiltered v1 snapshot. Keep them
// distinct from absent, null or mistyped fields in a broken response.
type wireConnection struct {
	ID          *string   `json:"id"`
	Route       *string   `json:"route"`
	Source      *string   `json:"source"`
	Destination *string   `json:"destination"`
	Network     *string   `json:"network"`
	Start       *string   `json:"start"`
	Rule        *string   `json:"rule"`
	Chains      []*string `json:"chains"`
	Upload      *uint64   `json:"upload"`
	Download    *uint64   `json:"download"`
}

func (c wireConnection) valid() bool {
	if c.ID == nil || c.Route == nil || c.Source == nil || c.Destination == nil || c.Network == nil || c.Start == nil || c.Rule == nil || c.Chains == nil || c.Upload == nil || c.Download == nil {
		return false
	}
	for _, hop := range c.Chains {
		if hop == nil {
			return false
		}
	}
	return true
}

// The byte budget can end in the middle of a row. Check every complete
// field but leave unread fields unconstrained. This value is only used for
// validation and can never be projected into a connection sample.
func validRowPrefix(ctx context.Context, fragment []byte) bool {
	fragment = bytes.TrimLeft(fragment, ", \r\n\t")
	if len(fragment) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(fragment))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	end := dec.InputOffset()
	var raw json.RawMessage
	for dec.More() {
		if ctx.Err() != nil {
			return false
		}
		if _, err := dec.Token(); err != nil {
			break
		}
		if err := dec.Decode(&raw); err != nil {
			break
		}
		end = dec.InputOffset()
	}
	// Pre-initialized pointers distinguish omission until the next byte
	// from an explicit null, which the decoder resets to nil.
	var c wireConnection
	c.ID, c.Route, c.Source, c.Destination = new(string), new(string), new(string), new(string)
	c.Network, c.Start, c.Rule = new(string), new(string), new(string)
	c.Upload, c.Download, c.Chains = new(uint64), new(uint64), []*string{}
	closed := append(fragment[:end:end], '}')
	return doctor.DecodeObjectContext(ctx, closed, &c, false) == nil && c.valid()
}

func decodeConnectionRows(ctx context.Context, data []byte) ([]doctor.Connection, error) {
	var sample struct {
		Connections []json.RawMessage `json:"connections"`
	}
	if json.Unmarshal(data, &sample) != nil || sample.Connections == nil {
		return nil, doctorReadError(errDoctorReply)
	}

	rows := make([]doctor.Connection, 0, len(sample.Connections))
	for _, raw := range sample.Connections {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var c wireConnection
		if json.Unmarshal(raw, &c) != nil || !c.valid() {
			return nil, doctorReadError(errDoctorReply)
		}
		row := doctor.Connection{ID: *c.ID, Route: *c.Route, Source: *c.Source, Destination: *c.Destination, Network: *c.Network, Start: *c.Start, Rule: *c.Rule, Upload: *c.Upload, Download: *c.Download}
		for _, hop := range c.Chains {
			row.Chains = append(row.Chains, *hop)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func isTruncatedJSONError(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var syntax *json.SyntaxError
	return errors.As(err, &syntax) && syntax.Error() == "unexpected end of JSON input"
}

// Scan the envelope, data object and connections array as they arrive.
// Keep complete wire bytes for normal envelope validation. At a size or
// row cutoff only validate the completed prefix, never return partial rows.
func readConnectionBody(ctx context.Context, src io.Reader, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	input := &io.LimitedReader{R: src, N: limit}
	dec := json.NewDecoder(io.TeeReader(input, &buf))
	dec.UseNumber()
	open := [...]json.Delim{'{', '{', '['}
	fields := [...]string{"data", "connections"}
	var raw json.RawMessage
	var end int64 // end of the last complete field, row or container delimiter
	depth, rows := 0, 0
	stopped := func(err error) ([]byte, error) {
		if input.N == 0 && isTruncatedJSONError(err) {
			// Look one byte ahead to distinguish exact EOF from truncation.
			var extra [1]byte
			if _, readErr := io.ReadFull(src, extra[:]); readErr == nil {
				if depth == 3 && !validRowPrefix(ctx, buf.Bytes()[end:]) {
					return buf.Bytes(), errDoctorReply
				}
				return buf.Bytes(), checkConnectionPrefix(ctx, buf.Bytes()[:end], depth, rows)
			} else if readErr != io.EOF {
				return buf.Bytes(), readErr
			}
		}
		if err != nil {
			return buf.Bytes(), errDoctorReply
		}
		return buf.Bytes(), nil
	}
	for {
		if ctx.Err() != nil {
			return buf.Bytes(), ctx.Err()
		}
		if depth > 0 && !dec.More() {
			if _, err := dec.Token(); err != nil {
				return stopped(err)
			}
			depth--
			end = dec.InputOffset()
			if depth == 0 {
				if _, err := io.Copy(&buf, input); err != nil {
					return buf.Bytes(), err
				}
				if len(bytes.Trim(buf.Bytes()[end:], " \t\r\n")) != 0 {
					return buf.Bytes(), errDoctorReply
				}
				return stopped(nil)
			}
			continue
		}
		enter := depth == 0
		if depth == 1 || depth == 2 {
			key, err := dec.Token()
			if err != nil {
				return stopped(err)
			}
			name, ok := key.(string)
			if !ok {
				return buf.Bytes(), errDoctorReply
			}
			enter = strings.EqualFold(name, fields[depth-1])
		}
		if enter {
			token, err := dec.Token()
			if err != nil {
				return stopped(err)
			}
			if token != open[depth] {
				return buf.Bytes(), errDoctorReply
			}
			depth++
		} else {
			// Skip additive fields as single values, including nested objects.
			if err := dec.Decode(&raw); err != nil {
				return stopped(err)
			}
			if depth == 3 {
				rows++
				if rows > doctorConnectionRows {
					return buf.Bytes(), checkConnectionPrefix(ctx, buf.Bytes()[:end], depth, rows)
				}
			}
		}
		end = dec.InputOffset()
	}
}

// Close only the containers that were open at the cutoff. A complete
// envelope or data object must already contain all its required fields.
func checkConnectionPrefix(ctx context.Context, prefix []byte, depth, rows int) error {
	if len(prefix) == 0 {
		return errDoctorReadLimit
	}
	prefix = append(prefix[:len(prefix):len(prefix)], "]}}"[3-depth:]...)
	var env struct {
		Schema json.RawMessage `json:"schema_version"`
		OK     json.RawMessage `json:"ok"`
		Data   json.RawMessage `json:"data"`
		Error  json.RawMessage `json:"error"`
	}
	var version string
	if doctor.DecodeObjectContext(ctx, prefix, &env, false) != nil || env.Error != nil ||
		depth == 0 && (env.Schema == nil || env.OK == nil || env.Data == nil) ||
		env.Schema != nil && (json.Unmarshal(env.Schema, &version) != nil || version != "v1") ||
		env.OK != nil && string(env.OK) != "true" {
		return errDoctorReply
	}
	if env.Data != nil && (depth != 2 || rows > 0) {
		if _, err := decodeConnectionRows(ctx, env.Data); err != nil {
			return errDoctorReply
		}
	}
	return errDoctorReadLimit
}
