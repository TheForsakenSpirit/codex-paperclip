package mcpserver

import (
	"context"
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rkokhan/codex-paperclip/internal/access"
	"github.com/rkokhan/codex-paperclip/internal/model"
	"github.com/rkokhan/codex-paperclip/internal/sanitize"
	"github.com/rkokhan/codex-paperclip/internal/storage"
)

const activation = "Saved rules apply when Codex next loads them. Current-conversation access requires native Codex network approval. Codex may enforce saved rules as host-wide access across transports; the stored protocol is not a transport restriction. Proxy denies and managed-only allowlists remain enforced."
const removal = "Removal applies when Codex next loads its rules. Existing session approvals and grants from other sources remain effective."

type accessRequest struct {
	Host        string `json:"host" jsonschema:"exact DNS hostname without scheme, port, path, or wildcard"`
	Protocol    string `json:"protocol" jsonschema:"blocked transport: http, https, socks5_tcp, or socks5_udp"`
	Workspace   string `json:"workspace" jsonschema:"absolute path inside the current Git worktree"`
	Reason      string `json:"reason" jsonschema:"brief sanitized reason access is needed"`
	RawSignalID string `json:"raw_signal_id,omitempty" jsonschema:"optional failed-tool signal to promote; saving does not resolve the incident"`
}
type revokeRequest struct {
	Host      string `json:"host"`
	Protocol  string `json:"protocol"`
	Scope     string `json:"scope" jsonschema:"global or repository"`
	Workspace string `json:"workspace,omitempty" jsonschema:"absolute worktree path, required for repository scope"`
}
type accessOutput struct {
	Status                string        `json:"status"`
	Grant                 *access.Grant `json:"grant,omitempty"`
	IncidentID            string        `json:"incident_id,omitempty"`
	CurrentSessionChanged bool          `json:"current_session_changed"`
	Message               string        `json:"message"`
}
type grantsOutput struct {
	Grants  []access.Grant `json:"grants"`
	Message string         `json:"message"`
}

func addAccessTools(server *mcp.Server, store *storage.Store, service *access.Service, serviceErr error) {
	approvals := newApprovalBroker()
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_request_domain_access", Description: "Ask the user to persist an exact host and blocked transport globally or for this repository. Requires a user approval form; does not grant active-session access, override denies, or retry commands."}, func(ctx context.Context, req *mcp.CallToolRequest, input accessRequest) (*mcp.CallToolResult, accessOutput, error) {
		if serviceErr != nil {
			return nil, accessOutput{}, serviceErr
		}
		host, protocol, err := access.Normalize(input.Host, input.Protocol)
		if err != nil {
			return nil, accessOutput{}, err
		}
		root, err := access.Repository(ctx, input.Workspace)
		if err != nil {
			return nil, accessOutput{}, err
		}
		reason := sanitize.Field(input.Reason, 300)
		if reason == "" {
			return nil, accessOutput{}, errors.New("reason is required")
		}
		global, err := service.Target(host, protocol, "global", root)
		if err != nil {
			return nil, accessOutput{}, err
		}
		repository, err := service.Target(host, protocol, "repository", root)
		if err != nil {
			return nil, accessOutput{}, err
		}
		message := fmt.Sprintf("Save access to host %s?\nBlocked transport: %s\nRepository: %s\nReason: %s\nThis repository: %s\nGlobally: %s\n%s Repository rules load only for trusted projects; other worktrees need separate grants. This approval authorizes host-wide access, including other transports.", host, protocol, root, reason, repository.File, global.File, activation)
		choice, status, pending, err := approvals.choose(req, message, "scope", []string{"repository", "global"}, "repository", true)
		out := accessOutput{Status: status, Message: activation}
		if pending != nil {
			return pending, accessOutput{}, nil
		}
		if err != nil {
			return nil, out, err
		}
		if status != "accepted" {
			if status == "approval_unavailable" {
				out.Message = "User approval form is unavailable; no rule was saved. Use native Codex approval or a client with form elicitation."
			}
			return nil, out, nil
		}
		g := repository
		if choice == "global" {
			g = global
		}
		if input.RawSignalID != "" {
			incident, err := store.IncidentForSignal(input.RawSignalID)
			if err != nil {
				return nil, out, err
			}
			if incident == nil {
				created, _, err := store.Record(model.RecordInput{Workspace: root, Category: "permission", ProblemKey: "proxy-access:" + host + ":" + protocol, Summary: "Codex proxy access blocked for " + host, Expected: "Requested command can reach " + host, Actual: "Command proxy blocked the requested transport", RawSignal: input.RawSignalID})
				if err != nil {
					return nil, out, err
				}
				incident = &created
			}
			out.IncidentID = incident.ID
		}
		changed, err := service.Change(ctx, g, false)
		if err != nil {
			return nil, out, err
		}
		out.Status = "saved"
		if !changed {
			out.Status = "unchanged"
		}
		out.Grant = &g
		return nil, out, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_list_domain_grants", Description: "List only Paperclip-owned global grants and, optionally, grants for the selected Git worktree. This is not the effective Codex network policy.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, func(ctx context.Context, req *mcp.CallToolRequest, input listInput) (*mcp.CallToolResult, grantsOutput, error) {
		if serviceErr != nil {
			return nil, grantsOutput{}, serviceErr
		}
		root := ""
		if input.Workspace != "" {
			var err error
			root, err = access.Repository(ctx, input.Workspace)
			if err != nil {
				return nil, grantsOutput{}, err
			}
		}
		items, err := service.List(root)
		return nil, grantsOutput{Grants: items, Message: "Only Paperclip-owned saved grants are shown; active-session approvals and other policy sources are not included."}, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_revoke_domain_access", Description: "Ask the user to remove one Paperclip-owned saved host/transport grant. Does not revoke active-session approval or grants from other sources."}, func(ctx context.Context, req *mcp.CallToolRequest, input revokeRequest) (*mcp.CallToolResult, accessOutput, error) {
		if serviceErr != nil {
			return nil, accessOutput{}, serviceErr
		}
		root := ""
		if input.Scope == "repository" {
			var err error
			root, err = access.Repository(ctx, input.Workspace)
			if err != nil {
				return nil, accessOutput{}, err
			}
		}
		g, err := service.Target(input.Host, input.Protocol, input.Scope, root)
		if err != nil {
			return nil, accessOutput{}, err
		}
		_, status, pending, err := approvals.choose(req, fmt.Sprintf("Remove the saved %s rule for %s from %s?\nFile: %s\n%s", g.Protocol, g.Host, g.Scope, g.File, removal), "confirmation", []string{"remove"}, "", false)
		out := accessOutput{Status: status, Message: removal}
		if pending != nil {
			return pending, accessOutput{}, nil
		}
		if err != nil {
			return nil, out, err
		}
		if status != "accepted" {
			return nil, out, nil
		}
		changed, err := service.Change(ctx, g, true)
		if err != nil {
			return nil, out, err
		}
		out.Status = "removed"
		if !changed {
			out.Status = "unchanged"
		}
		out.Grant = &g
		return nil, out, nil
	})
}
