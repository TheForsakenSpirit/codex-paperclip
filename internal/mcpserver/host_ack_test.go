package mcpserver

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rkokhan/codex-paperclip/internal/model"
)

func TestHostWideAccessRequiresExplicitAcknowledgement(t *testing.T) {
	for _, present := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing", true: "unchecked"}[present], func(t *testing.T) {
			cs, s, _, root := accessClient(t, &mcp.ClientOptions{ElicitationHandler: func(ctx context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
				content := map[string]any{"scope": "global"}
				if present {
					content["allow_host_wide_access"] = false
				}
				return &mcp.ElicitResult{Action: "accept", Content: content}, nil
			}})
			result, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "paperclip_request_domain_access", Arguments: map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs"}})
			if present && (err != nil || result.IsError) {
				t.Fatalf("unchecked consent %#v %v", result, err)
			}
			items, listErr := s.List(root)
			if listErr != nil || len(items) != 0 {
				t.Fatal("saved host access without acknowledgement")
			}
		})
	}
}

func TestAccessReusesAlreadyPromotedSignal(t *testing.T) {
	cs, _, store, root := accessClient(t, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"scope": "repository", "allow_host_wide_access": true}}, nil
	}})
	signal, err := store.RecordSignal(root, "Bash", "proxy blocked", "blocked-by-allowlist")
	if err != nil {
		t.Fatal(err)
	}
	incident, _, err := store.Record(model.RecordInput{Workspace: root, Category: "permission", ProblemKey: "proxy-example", Summary: "proxy blocked", Expected: "network access", Actual: "blocked", RawSignal: signal.ID})
	if err != nil {
		t.Fatal(err)
	}
	out := callAccess(t, cs, "paperclip_request_domain_access", map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs", "raw_signal_id": signal.ID})
	if out.IncidentID != incident.ID || out.Status != "saved" {
		t.Fatalf("existing promotion %#v", out)
	}
	items, err := store.Current("")
	if err != nil || len(items) != 1 || items[0].ProblemKey != "proxy-example" || items[0].Occurrences != 1 {
		t.Fatalf("changed existing incident %#v %v", items, err)
	}
}
