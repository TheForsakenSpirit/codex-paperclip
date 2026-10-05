package hook

import (
	"bytes"
	"encoding/json"
	"github.com/rkokhan/codex-paperclip/internal/storage"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyAllowlistGuidance(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{`x-proxy-error: blocked-by-allowlist`, true},
		{`Network access to "example.com" was blocked: domain is not on the allowlist for the current sandbox mode.`, true},
		{`HTTP 403 Forbidden`, false},
		{`CONNECT tunnel failed, response 403`, false},
		{`x-proxy-error: blocked-by-denylist`, false},
		{`blocked-by-allowlist managed_allowed_domains_only=true`, false},
	} {
		t.Run(tc.text, func(t *testing.T) {
			input := map[string]any{"tool_name": "Bash", "cwd": "/repo", "tool_response": map[string]any{"exit_code": 1, "output": tc.text}}
			data, _ := json.Marshal(input)
			var out bytes.Buffer
			if err := PostToolUse(bytes.NewReader(data), &out, storage.New(filepath.Join(t.TempDir(), "paperclip.db"))); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out.String(), "paperclip_request_domain_access"); got != tc.want {
				t.Fatalf("guidance=%v want=%v: %s", got, tc.want, out.String())
			}
		})
	}
}
