package access

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoesNotOverrideSavedDenials(t *testing.T) {
	for _, rule := range []string{
		`network_rule(host="example.com", protocol="https", decision="deny")`,
		`network_rule(host=" example.com:443 ", protocol="https", decision="forbidden")`,
		`network_rule(host="example.com:443", protocol="https", decision="deny")`,
		`network_rule(host="  EXAMPLE.COM  ", protocol="https", decision="deny")`,
		`network_rule(host="example.com...", protocol="https", decision="deny")`,
		`network_rule(host=" EXAMPLE.COM...:000443 ", protocol="http", decision="deny")`,
		`network_rule(host="example.com :443", protocol="https", decision="deny")`,
		"network_rule(\n host=\"example.com\",\n protocol=\"http\",\n decision=\"deny\", justification=\"blocked\"\n)",
		`network_rule(host=host_variable, protocol="https", decision=decision_variable)`,
	} {
		t.Run(rule, func(t *testing.T) {
			s := testService(t)
			dir := filepath.Join(s.Home, "rules")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "default.rules")
			if err := os.WriteFile(file, []byte(rule), 0o600); err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(s.Home, "repo")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			g, _ := s.Target("example.com", "https", "repository", filepath.Join(s.Home, "repo"))
			if _, err := s.Change(context.Background(), g, false); err == nil || (!strings.Contains(err.Error(), "denies this host") && !strings.Contains(err.Error(), "computed network rules")) {
				t.Fatalf("did not reject denial or computed rule: %v", err)
			}
			if _, err := os.Stat(g.File); !os.IsNotExist(err) {
				t.Fatalf("grant file was created: %v", err)
			}
			data, _ := os.ReadFile(file)
			if string(data) != rule {
				t.Fatal("modified existing rule")
			}
		})
	}
}

func TestSystemRulesProtectBothScopes(t *testing.T) {
	for _, tc := range []struct{ scope, decision string }{
		{"global", "deny"}, {"repository", "deny"},
		{"global", "forbidden"}, {"repository", "forbidden"},
	} {
		t.Run(tc.scope+"/"+tc.decision, func(t *testing.T) {
			scope := tc.scope
			s := testService(t)
			dir := s.systemRulesDir()
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, "system.rules")
			rule := `network_rule(host=" EXAMPLE.COM.:443 ", protocol="http", decision="` + tc.decision + `")`
			if err := os.WriteFile(file, []byte(rule), 0o600); err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(s.Home, "repo")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			g, err := s.Target("example.com", "https", scope, root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Change(context.Background(), g, false); err == nil || !strings.Contains(err.Error(), "denies this host") {
				t.Fatalf("did not reject system denial: %v", err)
			}
			if _, err := os.Stat(g.File); !os.IsNotExist(err) {
				t.Fatalf("grant file was created: %v", err)
			}
			data, err := os.ReadFile(file)
			if err != nil || string(data) != rule {
				t.Fatalf("modified system policy: %v", err)
			}
			// An unrelated host remains grantable in the same scope.
			other, _ := s.Target("other.example", "https", scope, root)
			if changed, err := s.Change(context.Background(), other, false); err != nil || !changed {
				t.Fatalf("unrelated grant failed: %v", err)
			}
			if changed, err := s.Change(context.Background(), other, true); err != nil || !changed {
				t.Fatalf("revocation failed: %v", err)
			}
		})
	}
}

func TestSystemRulesInspectionFailure(t *testing.T) {
	s := testService(t)
	// A file in place of the system rules directory cannot be inspected.
	dir := s.systemRulesDir()
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("unreadable layer"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, _ := s.Target("example.com", "https", "global", "")
	if _, err := s.Change(context.Background(), g, false); err == nil {
		t.Fatal("saved without inspecting system layer")
	}
	if _, err := os.Stat(g.File); !os.IsNotExist(err) {
		t.Fatalf("grant file was created: %v", err)
	}
}

func TestExistingRuleHostNormalization(t *testing.T) {
	for _, pair := range [][2]string{
		{" EXAMPLE.COM...:443 ", "example.com"},
		{"\tEXAMPLE.COM \t", "example.com"},
		{"[2001:DB8::1]:443", "2001:db8::1"},
		{"[2001:DB8::1]", "2001:db8::1"},
		{"example.com:service", "example.com:service"},
		{"example.com:４４３", "example.com:４４３"},
		{"Ä.EXAMPLE", "Ä.example"},
	} {
		got, err := normalizeExistingRuleHost(pair[0])
		if err != nil || got != pair[1] {
			t.Fatalf("%q: got %q, %v", pair[0], got, err)
		}
	}
	for _, host := range []string{"", "...", "*.example.com", "example .com", "https://example.com", "example.com/path", "[::1", "[::1]:service"} {
		if _, err := normalizeExistingRuleHost(host); err == nil {
			t.Fatalf("accepted unsafe host %q", host)
		}
	}
}

func TestSystemRulesDirectoryAlias(t *testing.T) {
	s := testService(t)
	dir := s.systemRulesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "system.rules"), []byte(`network_rule(host="example.com", protocol="https", decision="deny")`), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(s.Home, "system-alias")
	if err := os.Symlink(filepath.Dir(dir), alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	s.systemRulesDir = func() string { return filepath.Join(alias, "rules") }
	g, _ := s.Target("example.com", "https", "global", "")
	if _, err := s.Change(context.Background(), g, false); err == nil || !strings.Contains(err.Error(), "denies this host") {
		t.Fatalf("did not inspect system directory alias: %v", err)
	}
}
