package mcpserver_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBuiltExecutableOverStdio(t *testing.T) {
	if testing.Short() {
		t.Skip("build integration test")
	}
	root := filepath.Clean(filepath.Join("..", ".."))
	binary := filepath.Join(t.TempDir(), "paperclip")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	build := exec.Command("go", "build", "-o", binary, "./cmd/paperclip")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.Command(binary, "mcp")
	command.Env = append(os.Environ(), "PAPERCLIP_DATA_DIR="+t.TempDir())
	client := mcp.NewClient(&mcp.Implementation{Name: "paperclip-integration-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.InitializeResult() == nil || session.InitializeResult().ServerInfo.Name != "paperclip" {
		t.Fatalf("bad initialization: %#v", session.InitializeResult())
	}
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	want := []string{"paperclip_list_current", "paperclip_list_domain_grants", "paperclip_list_today", "paperclip_record", "paperclip_request_domain_access", "paperclip_resolve", "paperclip_revoke_domain_access"}
	if stringJSON(names) != stringJSON(want) {
		t.Fatalf("tools=%v want=%v", names, want)
	}
	record, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "paperclip_record", Arguments: map[string]any{"workspace": "/repo", "category": "tool", "problem_key": "missing-rg", "summary": "rg missing", "expected": "rg works", "actual": "not found"}})
	if err != nil || record.IsError {
		t.Fatalf("record: %#v %v", record, err)
	}
	data, _ := json.Marshal(record.StructuredContent)
	var recorded struct {
		Incident struct {
			ID string `json:"id"`
		} `json:"incident"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil || recorded.Incident.ID == "" {
		t.Fatalf("record output: %s %v", data, err)
	}
	current, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "paperclip_list_current", Arguments: map[string]any{"workspace": "/repo"}})
	if err != nil || current.IsError {
		t.Fatalf("current: %#v %v", current, err)
	}
	resolved, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "paperclip_resolve", Arguments: map[string]any{"id": recorded.Incident.ID, "note": "fixed"}})
	if err != nil || resolved.IsError {
		t.Fatalf("resolve: %#v %v", resolved, err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestPluginCacheShellCommandOverStdio(t *testing.T) {
	if testing.Short() {
		t.Skip("build integration test")
	}
	root := filepath.Clean(filepath.Join("..", ".."))
	codexHome := t.TempDir()
	binDir := filepath.Join(codexHome, "plugins", "cache", "codex-paperclip", "paperclip", "test-version", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(binDir, "paperclip")
	build := exec.Command("go", "build", "-o", binary, "./cmd/paperclip")
	build.Dir = root
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.Command("/bin/sh", "-c", `exec "${CODEX_HOME:-$HOME/.codex}/plugins/cache/codex-paperclip/paperclip/test-version/bin/paperclip" mcp`)
	command.Env = append(os.Environ(), "CODEX_HOME="+codexHome, "PAPERCLIP_DATA_DIR="+t.TempDir())
	client := mcp.NewClient(&mcp.Implementation{Name: "paperclip-plugin-command-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Tools) != 7 {
		t.Fatalf("got %d tools, want 7", len(listed.Tools))
	}
}

func stringJSON(value any) string { data, _ := json.Marshal(value); return string(data) }
