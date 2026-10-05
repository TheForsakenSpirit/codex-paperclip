package mcpserver

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestLegacyDomainApproval(t *testing.T) {
	cs, s, _, root := accessClientVersion(t, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"scope": "global", "allow_host_wide_access": true}}, nil
	}}, "2025-11-25")
	out := callAccess(t, cs, "paperclip_request_domain_access", map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs"})
	if out.Status != "saved" {
		t.Fatalf("legacy approval %#v", out)
	}
	items, err := s.List(root)
	if err != nil || len(items) != 1 || items[0].Scope != "global" {
		t.Fatalf("legacy grant %#v %v", items, err)
	}
}

func TestApprovalCannotBeRetargetedOrReplayed(t *testing.T) {
	for _, retarget := range []bool{false, true} {
		t.Run(map[bool]string{false: "replay", true: "retarget"}[retarget], func(t *testing.T) {
			cs, s, _, root := accessClient(t, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{Form: &mcp.FormElicitationCapabilities{}}}, MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true}})
			args := map[string]any{"host": "example.com", "protocol": "https", "workspace": root, "reason": "fetch docs"}
			first, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "paperclip_request_domain_access", Arguments: args})
			if err != nil || first.IsError || !first.NeedsInput() {
				t.Fatalf("initial %#v %v", first, err)
			}
			if retarget {
				args["host"] = "different.example"
			}
			retry := &mcp.CallToolParams{Name: "paperclip_request_domain_access", Arguments: args, RequestState: first.RequestState, InputResponses: mcp.InputResponseMap{"domain_access": &mcp.ElicitResult{Action: "accept", Content: map[string]any{"scope": "global", "allow_host_wide_access": true}}}}
			result, err := cs.CallTool(context.Background(), retry)
			if err != nil {
				t.Fatal(err)
			}
			if retarget {
				if !result.IsError {
					t.Fatal("retargeted consent accepted")
				}
			} else {
				if result.IsError {
					t.Fatal("valid approval rejected")
				}
				result, err = cs.CallTool(context.Background(), retry)
				if err == nil && !result.IsError {
					t.Fatal("replayed consent accepted")
				}
			}
			items, err := s.List(root)
			if err != nil {
				t.Fatal(err)
			}
			if retarget && len(items) != 0 {
				t.Fatal("saved retargeted grant")
			}
			if !retarget && len(items) != 1 {
				t.Fatal("valid grant missing")
			}
		})
	}
}
