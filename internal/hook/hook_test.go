package hook

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rkokhan/codex-paperclip/internal/storage"
)

func TestSessionStart(t *testing.T) {
	var out bytes.Buffer
	if err := SessionStart(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "paperclip_record") || !strings.Contains(out.String(), "SessionStart") {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

func TestPostToolUseFixtures(t *testing.T) {
	tests := []struct {
		name, input string
		captured    bool
	}{
		{"bash success", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"true"},"tool_response":{"exit_code":0,"output":""}}`, false},
		{"bash failure", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"missing-cmd"},"tool_response":{"exit_code":127,"output":"not found"}}`, true},
		{"mcp failure", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"mcp__example__read","tool_input":{},"tool_response":{"isError":true,"content":[{"text":"failed"}]}}`, true},
		{"edit failure", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"apply_patch","tool_input":{"command":"patch"},"tool_response":{"success":false,"error":"context mismatch"}}`, true},
		{"malformed", `{nope`, false},
		{"unsupported", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"WebSearch","tool_response":{"isError":true}}`, false},
		{"paperclip mcp recursion", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"mcp__paperclip__paperclip_record","tool_response":{"isError":true}}`, false},
		{"paperclip bash recursion", `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"paperclip hook post-tool-use"},"tool_response":{"exit_code":1}}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := storage.New(filepath.Join(t.TempDir(), "paperclip.db"))
			var out bytes.Buffer
			if err := PostToolUse(strings.NewReader(tc.input), &out, s); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out.String(), "sig_"); got != tc.captured {
				t.Fatalf("captured=%v want %v output=%q", got, tc.captured, out.String())
			}
		})
	}
}

func TestPostToolUseRedactsSecrets(t *testing.T) {
	db := filepath.Join(t.TempDir(), "paperclip.db")
	s := storage.New(db)
	input := `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"API_KEY=supersecretvalue run"},"tool_response":{"exit_code":1,"output":"Authorization: Bearer abcdefghijklmnop"}}`
	var out bytes.Buffer
	if err := PostToolUse(strings.NewReader(input), &out, s); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"supersecretvalue", "abcdefghijklmnop"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("secret %q retained in database", secret)
		}
	}
}

func TestPostToolUseRedactsJSONToolInput(t *testing.T) {
	db := filepath.Join(t.TempDir(), "paperclip.db")
	s := storage.New(db)
	input := `{"hook_event_name":"PostToolUse","cwd":"/repo","tool_name":"mcp__example__read","tool_input":{"token":"short-secret","nested":{"api_key":"another-secret"}},"tool_response":{"isError":true,"content":[{"text":"failed"}]}}`
	var out bytes.Buffer
	if err := PostToolUse(strings.NewReader(input), &out, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sig_") {
		t.Fatalf("failed MCP call was not captured: %s", out.String())
	}
	data, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"short-secret", "another-secret"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatalf("secret %q retained in database", secret)
		}
	}
	if !bytes.Contains(data, []byte("[REDACTED]")) {
		t.Fatal("expected a redacted diagnostic snippet")
	}
}
