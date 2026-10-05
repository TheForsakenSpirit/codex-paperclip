package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rkokhan/codex-paperclip/internal/access"
	"github.com/rkokhan/codex-paperclip/internal/storage"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func accessClient(t *testing.T, options *mcp.ClientOptions) (*mcp.ClientSession, *access.Service, *storage.Store, string) {
	return accessClientVersion(t, options, "")
}

func accessClientVersion(t *testing.T, options *mcp.ClientOptions, protocol string) (*mcp.ClientSession, *access.Service, *storage.Store, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "repo")
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init %v %s", err, out)
	}
	service := &access.Service{Home: filepath.Join(base, "codex"), Check: func(context.Context, []byte) error { return nil }}
	store := storage.New(filepath.Join(base, "paperclip.db"))
	ct, st := mcp.NewInMemoryTransports()
	server := newWithAccess(store, "test", service, nil)
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "access-test", Version: "1"}, options)
	cs, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, service, store, root
}
func callAccess(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) accessOutput {
	t.Helper()
	result, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil || result.IsError {
		data, _ := json.Marshal(result)
		t.Fatalf("%s: %v %s", name, err, data)
	}
	data, _ := json.Marshal(result.StructuredContent)
	var out accessOutput
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func TestDomainRequestConsent(t *testing.T) {
	for _, tc := range []struct {
		name, action, scope, status string
		support, invalid            bool
	}{
		{"repo approval", "accept", "repository", "saved", true, false},
		{"global approval", "accept", "global", "saved", true, false},
		{"decline", "decline", "", "declined", true, false},
		{"cancel", "cancel", "", "cancelled", true, false},
		{"no elicitation", "", "", "approval_unavailable", false, false},
		{"invalid accepted scope", "accept", "unexpected", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var options *mcp.ClientOptions
			if tc.support {
				options = &mcp.ClientOptions{ElicitationHandler: func(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					if !strings.Contains(req.Params.Message, "example.com") || !strings.Contains(req.Params.Message, "https") || !strings.Contains(req.Params.Message, "native Codex") {
						t.Error("missing approval context")
					}
					if strings.Contains(req.Params.Message, "secret-value") {
						t.Error("credential leaked into form")
					}
					return &mcp.ElicitResult{Action: tc.action, Content: map[string]any{"scope": tc.scope, "allow_host_wide_access": true}}, nil
				}}
			}
			cs, s, _, root := accessClient(t, options)
			args := map[string]any{"host": "Example.com.", "protocol": "https", "workspace": root, "reason": "TOKEN=secret-value fetch docs"}
			if tc.invalid {
				res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "paperclip_request_domain_access", Arguments: args})
				if err == nil && !res.IsError {
					t.Fatal("invalid approval accepted")
				}
			} else {
				out := callAccess(t, cs, "paperclip_request_domain_access", args)
				if out.Status != tc.status || out.CurrentSessionChanged {
					t.Fatalf("unexpected result %#v", out)
				}
			}
			items, err := s.List(root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.status == "saved" {
				if len(items) != 1 || items[0].Scope != tc.scope {
					t.Fatalf("saved %#v", items)
				}
			} else {
				if len(items) != 0 {
					t.Fatalf("wrote without approval %#v", items)
				}
				if _, err := os.Stat(filepath.Join(s.Home, "rules")); !os.IsNotExist(err) {
					t.Fatal("created directory without consent")
				}
			}
		})
	}
}
func TestDomainListAndRevoke(t *testing.T) {
	for _, action := range []string{"accept", "decline", "cancel"} {
		t.Run(action, func(t *testing.T) {
			cs, s, _, root := accessClient(t, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
				return &mcp.ElicitResult{Action: action, Content: map[string]any{"confirmation": "remove"}}, nil
			}})
			g, _ := s.Target("example.com", "https", "repository", root)
			if _, err := s.Change(context.Background(), g, false); err != nil {
				t.Fatal(err)
			}
			result, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "paperclip_list_domain_grants", Arguments: map[string]any{"workspace": root}})
			if err != nil || result.IsError {
				t.Fatalf("list %v %#v", err, result)
			}
			data, _ := json.Marshal(result.StructuredContent)
			var listed grantsOutput
			if err := json.Unmarshal(data, &listed); err != nil || len(listed.Grants) != 1 {
				t.Fatalf("list %s %v", data, err)
			}
			out := callAccess(t, cs, "paperclip_revoke_domain_access", map[string]any{"host": "example.com", "protocol": "https", "scope": "repository", "workspace": root})
			items, err := s.List(root)
			if err != nil {
				t.Fatal(err)
			}
			if action == "accept" {
				if out.Status != "removed" || len(items) != 0 {
					t.Fatalf("removal %#v %v", out, items)
				}
			} else if len(items) != 1 {
				t.Fatal("removed without consent")
			}
			if out.CurrentSessionChanged || !strings.Contains(out.Message, "Existing session approvals") {
				t.Fatal("incorrect revocation guarantee")
			}
		})
	}
}
func TestDomainSignalRemainsUnresolved(t *testing.T) {
	cs, s, store, root := accessClient(t, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"scope": "repository", "allow_host_wide_access": true}}, nil
	}})
	signal, err := store.RecordSignal(root, "Bash", "proxy blocked", "blocked-by-allowlist")
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs", "raw_signal_id": signal.ID}
	first := callAccess(t, cs, "paperclip_request_domain_access", args)
	second := callAccess(t, cs, "paperclip_request_domain_access", args)
	if first.IncidentID == "" || first.IncidentID != second.IncidentID || second.Status != "unchanged" {
		t.Fatalf("dedup %#v %#v", first, second)
	}
	current, err := store.Current("")
	if err != nil || len(current) != 1 || current[0].Resolved || len(current[0].RawSignalIDs) != 1 {
		t.Fatalf("incident %#v %v", current, err)
	}
	items, err := s.List(root)
	if err != nil || len(items) != 1 {
		t.Fatalf("grants %#v %v", items, err)
	}
}
func TestApprovalFailureDoesNotWrite(t *testing.T) {
	cs, s, _, root := accessClient(t, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return nil, errors.New("UI unavailable")
	}})
	result, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "paperclip_request_domain_access", Arguments: map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs"}})
	if err == nil && !result.IsError {
		t.Fatal("lost approval error")
	}
	items, listErr := s.List(root)
	if listErr != nil || len(items) != 0 {
		t.Fatal("wrote after approval error")
	}
}
