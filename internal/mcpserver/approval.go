package mcpserver

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type pendingApproval struct {
	session *mcp.ServerSession
	binding [32]byte
	expires time.Time
}
type approvalBroker struct {
	mu      sync.Mutex
	pending map[string]pendingApproval
}

func newApprovalBroker() *approvalBroker {
	return &approvalBroker{pending: make(map[string]pendingApproval)}
}

// Client input authorizes only the original tool, arguments, scope prompt, and
// session. Single-use random state prevents replay or switching the destination
// between MRTR rounds. SDK middleware also supports legacy elicitation clients.
func (b *approvalBroker) choose(req *mcp.CallToolRequest, message, field string, choices []string, suggested string, acknowledgeHost bool) (string, string, *mcp.CallToolResult, error) {
	params := req.Session.InitializeParams()
	if params == nil || params.Capabilities == nil || params.Capabilities.Elicitation == nil {
		return "", "approval_unavailable", nil, nil
	}
	caps := params.Capabilities.Elicitation
	if caps.Form == nil && caps.URL != nil {
		return "", "approval_unavailable", nil, nil
	}
	var args any
	if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
		return "", "cancelled", nil, err
	}
	canonical, _ := json.Marshal(args)
	binding := sha256.Sum256([]byte(req.Params.Name + "\x00" + string(canonical) + "\x00" + message))
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for token, p := range b.pending {
		if !p.expires.After(now) {
			delete(b.pending, token)
		}
	}
	if req.Params.RequestState == "" {
		if len(req.Params.InputResponses) != 0 {
			return "", "cancelled", nil, errors.New("approval response has no pending request")
		}
		if len(b.pending) >= 512 {
			return "", "approval_unavailable", nil, errors.New("too many pending access approvals")
		}
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", "cancelled", nil, err
		}
		token := hex.EncodeToString(nonce[:])
		b.pending[token] = pendingApproval{session: req.Session, binding: binding, expires: now.Add(10 * time.Minute)}
		property := map[string]any{"type": "string", "enum": choices}
		if suggested != "" {
			property["default"] = suggested
		}
		properties := map[string]any{field: property}
		required := []string{field}
		if acknowledgeHost {
			properties["allow_host_wide_access"] = map[string]any{"type": "boolean", "title": "I allow access to this host across transports", "default": false}
			required = append(required, "allow_host_wide_access")
		}
		schema := map[string]any{"type": "object", "properties": properties, "required": required}
		return "", "pending", &mcp.CallToolResult{InputRequests: mcp.InputRequestMap{"domain_access": &mcp.ElicitParams{Mode: "form", Message: message, RequestedSchema: schema}}, RequestState: token}, nil
	}
	p, ok := b.pending[req.Params.RequestState]
	delete(b.pending, req.Params.RequestState)
	if !ok || p.session != req.Session || p.binding != binding {
		return "", "cancelled", nil, errors.New("access approval expired, was replayed, or does not match this request")
	}
	result, ok := req.Params.InputResponses["domain_access"].(*mcp.ElicitResult)
	if !ok || result == nil || len(req.Params.InputResponses) != 1 {
		return "", "cancelled", nil, errors.New("missing approval response")
	}
	switch result.Action {
	case "decline":
		return "", "declined", nil, nil
	case "cancel":
		return "", "cancelled", nil, nil
	case "accept":
		if acknowledgeHost {
			acknowledged, _ := result.Content["allow_host_wide_access"].(bool)
			if !acknowledged {
				return "", "declined", nil, nil
			}
		}
		choice, _ := result.Content[field].(string)
		for _, allowed := range choices {
			if choice == allowed {
				return choice, "accepted", nil, nil
			}
		}
		return "", "cancelled", nil, errors.New("approval response did not contain a valid explicit choice")
	default:
		return "", "cancelled", nil, errors.New("invalid approval action")
	}
}
