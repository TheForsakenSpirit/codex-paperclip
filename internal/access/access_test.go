package access

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func testService(t *testing.T) *Service {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Home: home, systemRulesDir: func() string { return filepath.Join(home, "system", "rules") }, Check: func(context.Context, []byte) error { return nil }}
}
func TestNormalize(t *testing.T) {
	host, protocol, err := Normalize(" API.Example.com. ", "https")
	if err != nil || host != "api.example.com" || protocol != "https" {
		t.Fatalf("%s %s %v", host, protocol, err)
	}
	for _, host := range []string{"", "*.example.com", "https://example.com", "example.com:443", "user@example.com", "example.com/path", "127.0.0.1", "-bad.example", "example..com", "example.com\nallow", strings.Repeat("a", 64) + ".com", "café.example"} {
		if _, _, err := Normalize(host, "https"); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	if _, _, err := Normalize("example.com", "ftp"); err == nil {
		t.Fatal("accepted invalid protocol")
	}
}
func TestGrantLifecycleAndScopeIsolation(t *testing.T) {
	ctx := context.Background()
	s := testService(t)
	root := filepath.Join(s.Home, "repo")
	sibling := filepath.Join(s.Home, "other-worktree")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	global, _ := s.Target("global.example", "https", "global", "")
	repo, _ := s.Target("repo.example", "http", "repository", root)
	for _, g := range []Grant{global, repo} {
		if changed, err := s.Change(ctx, g, false); err != nil || !changed {
			t.Fatalf("save %v %v", changed, err)
		}
	}
	if changed, err := s.Change(ctx, repo, false); err != nil || changed {
		t.Fatalf("duplicate %v %v", changed, err)
	}
	items, err := s.List(root)
	if err != nil || len(items) != 2 {
		t.Fatalf("list %v %v", items, err)
	}
	items, err = s.List(sibling)
	if err != nil || len(items) != 1 || items[0].Scope != "global" {
		t.Fatalf("sibling %v %v", items, err)
	}
	otherProtocol, _ := s.Target(repo.Host, "https", "repository", root)
	if changed, err := s.Change(ctx, otherProtocol, true); err != nil || changed {
		t.Fatalf("wrong transport %v %v", changed, err)
	}
	if changed, err := s.Change(ctx, repo, true); err != nil || !changed {
		t.Fatalf("remove %v %v", changed, err)
	}
	items, err = s.List(root)
	if err != nil || len(items) != 1 {
		t.Fatalf("after removal %v %v", items, err)
	}
	data, _ := os.ReadFile(global.File)
	if !strings.Contains(string(data), `protocol="https"`) {
		t.Fatal("missing native transport rule")
	}
}
func TestRefusesUnsafeOrModifiedFiles(t *testing.T) {
	for _, kind := range []string{"file symlink", "directory symlink", "modified file", "unsupported Codex", "checker missing", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s := testService(t)
			g, _ := s.Target("example.com", "https", "global", "")
			ctx := context.Background()
			if kind == "unsupported Codex" {
				s.Check = func(context.Context, []byte) error { return errors.New("unsupported") }
			}
			if kind == "checker missing" {
				s.Check = nil
			}
			if kind == "cancelled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			outside := filepath.Join(s.Home, "outside")
			if err := os.WriteFile(outside, []byte("preserve"), 0o600); err != nil {
				t.Fatal(err)
			}
			if kind == "directory symlink" {
				if err := os.Symlink(s.Home, filepath.Dir(g.File)); err != nil {
					t.Skip(err)
				}
			} else if kind == "file symlink" || kind == "modified file" {
				if err := os.MkdirAll(filepath.Dir(g.File), 0o700); err != nil {
					t.Fatal(err)
				}
				if kind == "file symlink" {
					if err := os.Symlink(outside, g.File); err != nil {
						t.Skip(err)
					}
				} else {
					if err := os.WriteFile(g.File, []byte("user rules"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := s.Change(ctx, g, false); err == nil {
				t.Fatal("unsafe write succeeded")
			}
			data, _ := os.ReadFile(outside)
			if string(data) != "preserve" {
				t.Fatal("changed symlink target")
			}
			if kind == "modified file" {
				data, _ := os.ReadFile(g.File)
				if string(data) != "user rules" {
					t.Fatal("changed user rules")
				}
			}
		})
	}
}
func TestConcurrentWritersPreserveGrants(t *testing.T) {
	s := testService(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g, _ := s.Target(fmt.Sprintf("host%d.example", i), "https", "global", "")
			if _, err := s.Change(ctx, g, false); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	items, err := s.List("")
	if err != nil || len(items) != 12 {
		t.Fatalf("%d grants: %v", len(items), err)
	}
}
func TestRepositoryRoot(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	sub := filepath.Join(root, "nested")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(root)
	got, err := Repository(context.Background(), sub)
	if err != nil || got != want {
		t.Fatalf("root %q %v", got, err)
	}
	if _, err := Repository(context.Background(), t.TempDir()); err == nil {
		t.Fatal("accepted non-repository")
	}
}
func TestInstalledCodexParser(t *testing.T) {
	if _, err := exec.LookPath("codex"); err != nil {
		t.Skip("Codex not installed")
	}
	for _, protocol := range []string{"http", "https", "socks5_tcp", "socks5_udp"} {
		if err := CheckRules(context.Background(), encode([]Grant{{Host: "example.com", Protocol: protocol}})); err != nil {
			t.Fatal(err)
		}
	}
}
