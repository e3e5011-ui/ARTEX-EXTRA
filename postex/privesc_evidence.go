package postex

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

const privEscOutputLimit = 64 << 10

// CommandEvidence preserves the actual command, wire input, raw PTY evidence,
// framed output and exit status. An incomplete frame is never positive evidence.
type CommandEvidence struct {
	Command   string `json:"command"`
	Wire      string `json:"wire"`
	Raw       string `json:"raw"`
	Output    string `json:"output"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	Complete  bool   `json:"complete"`
	Truncated bool   `json:"truncated,omitempty"`
}

type privEscFrame struct {
	command, wire, begin, end string
}

func newPrivEscFrame(platform, command, nonce string) privEscFrame {
	f := privEscFrame{command: command, begin: "ARTEX_" + nonce + "_BEGIN", end: "ARTEX_" + nonce + "_END"}
	if platform == "powershell" {
		// A child PowerShell scope prevents preference/temporary variable leakage.
		f.wire = "& { $ErrorActionPreference='Stop'; Write-Output '" + f.begin + "'; try { " + command + "; if ($?) { $artexCode=0 } else { $artexCode=1 } } catch { Write-Output $_; $artexCode=1 }; Write-Output ('" + f.end + ":' + $artexCode) }"
	} else {
		f.wire = "printf '\\n" + f.begin + "\\n'; " + command + "; printf '\\n" + f.end + ":%s\\n' \"$?\""
	}
	return f
}

func (f privEscFrame) parse(raw string) (CommandEvidence, error) {
	e := CommandEvidence{Command: f.command, Wire: f.wire, Raw: raw}
	// Only CRLF normalization; do not strip ANSI/control bytes into fake proof.
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	start, stop, code := -1, -1, -1
	for i, line := range lines {
		if line == f.begin {
			if start != -1 {
				return e, errors.New("duplicate command evidence frame")
			}
			start = i
		}
		if strings.HasPrefix(line, f.end+":") {
			if start == -1 || stop != -1 {
				return e, errors.New("ambiguous command evidence frame")
			}
			n, err := strconv.Atoi(strings.TrimPrefix(line, f.end+":"))
			if err != nil || n < 0 || n > 255 {
				return e, errors.New("invalid command exit status")
			}
			stop, code = i, n
		}
	}
	if start < 0 || stop <= start {
		return e, errors.New("EVIDENCE_GAP: incomplete command evidence frame")
	}
	e.Output, e.ExitCode, e.Complete = strings.Join(lines[start+1:stop], "\n"), &code, true
	return e, nil
}

func (s *Service) privEscCommand(ctx context.Context, sess *shellSession, frame privEscFrame) (CommandEvidence, error) {
	e := CommandEvidence{Command: frame.command, Wire: frame.wire}
	if sess.tools["shell_send"] == nil || sess.tools["shell_read"] == nil {
		return e, errors.New("EVIDENCE_GAP: shell send/read adapter unavailable")
	}
	in, _ := json.Marshal(map[string]any{"session_id": sess.backendID, "text": frame.wire, "submit": true, "wait": true, "timeout_ms": 120000, "prompt_regex": "(?m)^" + regexp.QuoteMeta(frame.end) + ":[0-9]+\\r?$"})
	res, err := sess.tools["shell_send"].Call(ctx, in, sess.tc)
	if err != nil || res.IsError {
		if err == nil {
			err = errors.New("shell backend rejected command")
		}
		return e, err
	}
	var output struct {
		Output  string `json:"output"`
		Cursor  *int64 `json:"cursor"`
		Omitted bool   `json:"omitted"`
	}
	for page := 0; page < 16; page++ {
		if err := ctx.Err(); err != nil {
			return e, err
		}
		output.Output, output.Cursor, output.Omitted = "", nil, false
		if json.Unmarshal([]byte(res.Flatten()), &output) != nil {
			return e, errors.New("EVIDENCE_GAP: unrecognized shell evidence response")
		}
		if len(e.Raw)+len(output.Output) > privEscOutputLimit {
			e.Raw += output.Output[:privEscOutputLimit-len(e.Raw)]
			e.Truncated = true
			return e, errors.New("EVIDENCE_GAP: shell output exceeds 64 KiB")
		}
		e.Raw += output.Output
		if output.Omitted {
			e.Truncated = true
			return e, errors.New("EVIDENCE_GAP: shell output omitted or exceeds 64 KiB")
		}
		if parsed, err := frame.parse(e.Raw); err == nil {
			if *parsed.ExitCode != 0 {
				return parsed, fmt.Errorf("command exited with status %d", *parsed.ExitCode)
			}
			return parsed, nil
		}
		// shell_send caps output to 8 KiB. Fetch already-buffered pages only;
		// never send a second command or infer completion from silence/prompt.
		if output.Cursor == nil || output.Output == "" {
			break
		}
		in, _ = json.Marshal(map[string]any{"session_id": sess.backendID, "since_cursor": *output.Cursor, "max_bytes": 8192, "max_lines": 0})
		res, err = sess.tools["shell_read"].Call(ctx, in, sess.tc)
		if err != nil || res.IsError {
			return e, errors.New("shell evidence read failed")
		}
	}
	return e, errors.New("EVIDENCE_GAP: no complete command frame; result unconfirmed")
}

func identityCommand(platform string) string {
	if platform == "powershell" {
		return "whoami.exe /groups /fo csv /nh"
	}
	return "id -u"
}

func identityElevated(platform string, before, after CommandEvidence) bool {
	if !before.Complete || !after.Complete || before.ExitCode == nil || after.ExitCode == nil || *before.ExitCode != 0 || *after.ExitCode != 0 {
		return false
	}
	if platform == "powershell" {
		b, a := integrityLevel(before.Output), integrityLevel(after.Output)
		return b > 0 && a >= 12288 && a > b
	}
	b, errB := strconv.ParseUint(strings.TrimSpace(before.Output), 10, 32)
	a, errA := strconv.ParseUint(strings.TrimSpace(after.Output), 10, 32)
	return errB == nil && errA == nil && b != 0 && a == 0
}

func integrityLevel(output string) int {
	r := csv.NewReader(strings.NewReader(strings.TrimSpace(output)))
	r.FieldsPerRecord = -1
	level := 0
	for {
		row, err := r.Read()
		if err == io.EOF {
			return level
		}
		if err != nil || len(row) != 4 {
			return 0
		}
		switch row[2] {
		case "S-1-16-4096", "S-1-16-8192", "S-1-16-12288", "S-1-16-16384":
			if level != 0 { // conflicting/multiple integrity labels are ambiguous
				return 0
			}
			level, _ = strconv.Atoi(strings.TrimPrefix(row[2], "S-1-16-"))
		}
	}
}
