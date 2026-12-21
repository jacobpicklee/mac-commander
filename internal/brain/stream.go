package brain

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

// maxLine caps one stdout line (brain.md §2.1): a user line can echo a base64 screenshot.
// The whole daemon lives under NFR-01's 40 MB GOMEMLIMIT, and a line is held at least
// twice while it is decoded, so the cap is 4 MiB. A longer line is a protocol error that
// ends the run (proc.startReader, Manager.onProtocolError).
const maxLine = 4 << 20

// msg is the subset of the CLI's stream-json output Commander reads (brain.md §2.4).
// Unknown fields are skipped by the decoder; image data is never kept, because no field
// here holds tool-result content.
type msg struct {
	Type      string `json:"type"`
	Subtype   string `json:"subtype"`
	SessionID string `json:"session_id"`
	UUID      string `json:"uuid"`
	IsReplay  bool   `json:"isReplay"`

	// system/init
	APIKeySource      string      `json:"apiKeySource"`
	APIProvider       string      `json:"apiProvider"`
	Model             string      `json:"model"`
	PermissionMode    string      `json:"permissionMode"`
	Cwd               string      `json:"cwd"`
	Tools             []string    `json:"tools"`
	MCPServers        []mcpStatus `json:"mcp_servers"`
	MCPServerErrors   rawOpt      `json:"mcp_server_errors"`
	Plugins           []rawOpt    `json:"plugins"`
	Capabilities      []string    `json:"capabilities"`
	ClaudeCodeVersion string      `json:"claude_code_version"`

	// system/session_state_changed, system/status
	State  string `json:"state"`
	Status string `json:"status"`

	// stream_event
	Event *streamEvent `json:"event"`

	// assistant / user
	Message *message `json:"message"`
	Error   rawOpt   `json:"error"`
	Aborted bool     `json:"aborted"`

	// result
	IsError             bool                  `json:"is_error"`
	NumTurns            int                   `json:"num_turns"`
	DurationMS          int64                 `json:"duration_ms"`
	Result              string                `json:"result"`
	StopReason          string                `json:"stop_reason"`
	TotalCostUSD        float64               `json:"total_cost_usd"`
	Usage               *usage                `json:"usage"`
	ModelUsage          map[string]modelUsage `json:"modelUsage"`
	PermissionDenials   []rawOpt              `json:"permission_denials"`
	TerminalReason      string                `json:"terminal_reason"`
	APIErrorStatus      rawOpt                `json:"api_error_status"`
	Errors              rawOpt                `json:"errors"`
	StartupFailure      string                `json:"startup_failure_reason"`
	QueuedTurnCount     int                   `json:"queued_turn_count"`
	CredentialExpiresAt string                `json:"credential_expires_at"`

	// rate_limit_event
	RateLimitInfo *rateLimitInfo `json:"rate_limit_info"`

	// control_response (to Commander) and control_request (from the CLI)
	Response  *controlResponse `json:"response"`
	RequestID string           `json:"request_id"`
	Request   *struct {
		Subtype string `json:"subtype"`
	} `json:"request"`
}

// rawOpt keeps a field's raw JSON (it may be a string, an object or null).
type rawOpt = json.RawMessage

type mcpStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

type streamEvent struct {
	Type         string `json:"type"`
	Index        int    `json:"index"`
	ContentBlock *struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"content_block"`
	Delta *struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"delta"`
}

type message struct {
	ID         string  `json:"id"`
	Role       string  `json:"role"`
	Model      string  `json:"model"`
	StopReason string  `json:"stop_reason"`
	Content    []block `json:"-"`
	rawContent json.RawMessage
}

// UnmarshalJSON accepts content as a string (a plain user line) or as a block list.
func (m *message) UnmarshalJSON(b []byte) error {
	var aux struct {
		ID         string          `json:"id"`
		Role       string          `json:"role"`
		Model      string          `json:"model"`
		StopReason string          `json:"stop_reason"`
		Content    json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	m.ID, m.Role, m.Model, m.StopReason = aux.ID, aux.Role, aux.Model, aux.StopReason
	c := bytes.TrimSpace(aux.Content)
	if len(c) > 0 && c[0] == '[' {
		if err := json.Unmarshal(c, &m.Content); err != nil {
			return err
		}
	} else if len(c) > 0 && c[0] == '"' {
		var s string
		_ = json.Unmarshal(c, &s)
		m.Content = []block{{Type: "text", Text: s}}
	}
	return nil
}

// block is one content block. tool_result content (which may hold an image) is not decoded.
type block struct {
	Type      string `json:"type"`
	Text      string `json:"text"`
	Name      string `json:"name"`
	ID        string `json:"id"`
	ToolUseID string `json:"tool_use_id"`
	IsError   bool   `json:"is_error"`
}

type usage struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheReadInputTkns  int64 `json:"cache_read_input_tokens"`
	CacheCreationTokens int64 `json:"cache_creation_input_tokens"`
}

type modelUsage struct {
	InputTokens              int64   `json:"inputTokens"`
	OutputTokens             int64   `json:"outputTokens"`
	CacheReadInputTokens     int64   `json:"cacheReadInputTokens"`
	CacheCreationInputTokens int64   `json:"cacheCreationInputTokens"`
	CostUSD                  float64 `json:"costUSD"`
}

type rateLimitInfo struct {
	Status             string   `json:"status"`
	RateLimitType      string   `json:"rateLimitType"`
	Utilization        *float64 `json:"utilization"`
	ResetsAt           *float64 `json:"resetsAt"` // Unix seconds
	SurpassedThreshold *float64 `json:"surpassedThreshold"`
	IsUsingOverage     bool     `json:"isUsingOverage"`
}

type controlResponse struct {
	Subtype   string          `json:"subtype"`
	RequestID string          `json:"request_id"`
	Error     string          `json:"error"`
	Response  json.RawMessage `json:"response"`
}

// errorText renders an optional error field (string or object) as text.
func errorText(r rawOpt) string {
	r = bytes.TrimSpace(r)
	if len(r) == 0 || string(r) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	var o struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	}
	if json.Unmarshal(r, &o) == nil && (o.Type != "" || o.Message != "") {
		return strings.TrimSpace(o.Type + " " + o.Message)
	}
	return string(r)
}

// apiStatus returns api_error_status as a number, or 0.
func apiStatus(r rawOpt) int {
	n, _ := strconv.Atoi(strings.Trim(string(bytes.TrimSpace(r)), `"`))
	return n
}

// lineReader reads newline-delimited JSON with a cap per line. An oversized line is never
// buffered past the cap: next skips the rest of it and returns errLineTooLong. The buffer is reused and shrunk after a large line.
type lineReader struct {
	r   *bufio.Reader
	buf []byte
}

func newLineReader(r io.Reader) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(r, 64<<10), buf: make([]byte, 0, 64<<10)}
}

var errLineTooLong = errors.New("stream-json line over 4 MiB")

// next returns the next line without its newline. The slice is valid until the next call.
func (l *lineReader) next() ([]byte, error) {
	if cap(l.buf) > 1<<20 {
		l.buf = make([]byte, 0, 64<<10) // let a screenshot-sized buffer go
	}
	l.buf = l.buf[:0]
	tooLong := false
	for {
		frag, err := l.r.ReadSlice('\n')
		if !tooLong {
			if len(l.buf)+len(frag) > maxLine {
				tooLong = true
				l.buf = l.buf[:0]
			} else {
				l.buf = append(l.buf, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(l.buf) > 0 && !tooLong {
				return bytes.TrimRight(l.buf, "\r\n"), nil
			}
			return nil, err
		}
		if tooLong {
			return nil, errLineTooLong
		}
		return bytes.TrimRight(l.buf, "\r\n"), nil
	}
}

// ---- what Commander writes ----------------------------------------------------------

type userLine struct {
	Type            string  `json:"type"`
	UUID            string  `json:"uuid"`
	ClientComposed  bool    `json:"client_composed"`
	Priority        string  `json:"priority"`
	ParentToolUseID *string `json:"parent_tool_use_id"`
	SessionID       string  `json:"session_id"`
	Message         struct {
		Role    string `json:"role"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"message"`
}

func encodeUser(uuid, text string) []byte {
	var u userLine
	u.Type, u.UUID, u.ClientComposed, u.Priority = "user", uuid, true, "next"
	u.Message.Role = "user"
	u.Message.Content = append(u.Message.Content, struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{"text", text})
	b, _ := json.Marshal(u)
	return append(b, '\n')
}

func encodeControl(id string, req map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"type": "control_request", "request_id": id, "request": req})
	return append(b, '\n')
}

func encodeControlError(id, why string) []byte {
	b, _ := json.Marshal(map[string]any{"type": "control_response",
		"response": map[string]any{"subtype": "error", "request_id": id, "error": why}})
	return append(b, '\n')
}

// ownerEnvelope wraps owner text for Claude (brain.md §3.9). Reserved tags inside the
// text are escaped so the envelope stays well formed.
func ownerEnvelope(channel, text string, at time.Time) string {
	return "<owner_message channel=\"" + channel + "\" at=\"" + at.Format(time.RFC3339) + "\">\n" +
		escapeTags(text) + "\n</owner_message>"
}
