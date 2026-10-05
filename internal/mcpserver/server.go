package mcpserver

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rkokhan/codex-paperclip/internal/access"
	"github.com/rkokhan/codex-paperclip/internal/model"
	"github.com/rkokhan/codex-paperclip/internal/storage"
)

type recordOutput struct {
	Incident model.Incident `json:"incident"`
	Created  bool           `json:"created"`
}

type listInput struct {
	Workspace string `json:"workspace,omitempty" jsonschema:"optional exact repository or workspace path filter"`
}

type currentOutput struct {
	Incidents []model.Incident `json:"incidents"`
}

type resolveInput struct {
	ID   string `json:"id" jsonschema:"Paperclip incident ID"`
	Note string `json:"note,omitempty" jsonschema:"optional resolution note"`
}

type resolveOutput struct {
	Incident model.Incident `json:"incident"`
}

func New(store *storage.Store, version string) *mcp.Server {
	service, serviceErr := access.Default()
	return newWithAccess(store, version, service, serviceErr)
}

func newWithAccess(store *storage.Store, version string, service *access.Service, serviceErr error) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "paperclip", Version: version}, nil)
	addAccessTools(server, store, service, serviceErr)
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_record", Description: "Record or deduplicate a semantic environment, tooling, permission, configuration, or broken-behavior incident. Use a stable problem_key and sanitized snippets only."}, func(ctx context.Context, req *mcp.CallToolRequest, input model.RecordInput) (*mcp.CallToolResult, recordOutput, error) {
		incident, created, err := store.Record(input)
		return nil, recordOutput{Incident: incident, Created: created}, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_list_current", Description: "List unresolved Paperclip incidents globally or for one exact repository/workspace."}, func(ctx context.Context, req *mcp.CallToolRequest, input listInput) (*mcp.CallToolResult, currentOutput, error) {
		items, err := store.Current(input.Workspace)
		return nil, currentOutput{Incidents: items}, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_list_today", Description: "List local-day semantic incident observations and grouped untriaged failed-tool signals."}, func(ctx context.Context, req *mcp.CallToolRequest, input listInput) (*mcp.CallToolResult, model.TodayResult, error) {
		result, err := store.Today(input.Workspace, time.Now(), time.Local)
		return nil, result, err
	})
	mcp.AddTool(server, &mcp.Tool{Name: "paperclip_resolve", Description: "Mark a Paperclip incident resolved. A later recurrence of the same normalized problem automatically reopens it."}, func(ctx context.Context, req *mcp.CallToolRequest, input resolveInput) (*mcp.CallToolResult, resolveOutput, error) {
		incident, err := store.Resolve(input.ID, input.Note)
		return nil, resolveOutput{Incident: incident}, err
	})
	return server
}
