package sanitize

import (
	"strings"
	"testing"
)

func TestTextRedactsAndCaps(t *testing.T) {
	input := "\x1b[31mfailed\x1b[0m password=hunter2 Authorization: Bearer abcdefghijklmnop https://alice:secret@example.com AKIA1234567890ABCDEF " + strings.Repeat("x", MaxSnippet)
	got := Text(input)
	for _, secret := range []string{"hunter2", "abcdefghijklmnop", "alice:secret", "AKIA1234567890ABCDEF", "\x1b"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q remained in %q", secret, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction marker in %q", got)
	}
	if len(got) > MaxSnippet+len("…") {
		t.Fatalf("snippet not capped: %d", len(got))
	}
}
