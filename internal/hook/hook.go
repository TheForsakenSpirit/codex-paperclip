package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/rkokhan/codex-paperclip/internal/sanitize"
	"github.com/rkokhan/codex-paperclip/internal/storage"
)

const Guidance = "Paperclip tracks recurring environment and tooling friction. When an expected tool, package, script, configuration, permission, or behavior is missing or unexpectedly broken, use paperclip_record with a stable semantic problem_key. If a failed-tool hook returns a raw signal ID, pass it as raw_signal_id. For an explicit Codex proxy allowlist block, use paperclip_request_domain_access with the exact host, blocked transport, workspace, brief reason, and optional raw_signal_id. The user chooses global or repository scope and explicitly acknowledges host-wide access in an approval form; the stored protocol is not a transport restriction. Saving applies to future sessions; use native Codex approval for the current conversation. Never infer a proxy block from HTTP 403 alone, override denies, or automatically replay commands. When verified fixed, use paperclip_resolve. Do not record user prompts, secrets, or complete tool output."

type Input struct {
	HookEventName string          `json:"hook_event_name"`
	CWD           string          `json:"cwd"`
	ToolName      string          `json:"tool_name"`
	ToolUseID     string          `json:"tool_use_id"`
	ToolInput     json.RawMessage `json:"tool_input"`
	ToolResponse  json.RawMessage `json:"tool_response"`
}

type output struct {
	SystemMessage      string             `json:"systemMessage,omitempty"`
	HookSpecificOutput hookSpecificOutput `json:"hookSpecificOutput"`
}

type hookSpecificOutput struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

func SessionStart(w io.Writer) error {
	return json.NewEncoder(w).Encode(output{HookSpecificOutput: hookSpecificOutput{HookEventName: "SessionStart", AdditionalContext: Guidance}})
}

func PostToolUse(r io.Reader, w io.Writer, store *storage.Store) error {
	decoder := json.NewDecoder(io.LimitReader(r, 1<<20))
	var input Input
	if err := decoder.Decode(&input); err != nil {
		return nil
	}
	if recursive(input) || !supported(input.ToolName) || !failed(input.ToolName, input.ToolResponse) {
		return nil
	}
	summary := failureSummary(input)
	snippet := string(input.ToolResponse)
	if len(input.ToolInput) > 0 {
		snippet = string(input.ToolInput) + "\n" + snippet
	}
	signal, err := store.RecordSignal(input.CWD, input.ToolName, summary, snippet)
	if err != nil {
		return err
	}
	message := fmt.Sprintf("Paperclip retained this failed-tool signal as %s. If it represents missing expected tooling, configuration, permission, or behavior, promote it with paperclip_record(raw_signal_id=%q).", signal.ID, signal.ID)
	if proxyAllowlistBlock(input.ToolResponse) {
		message += fmt.Sprintf(" An explicit proxy allowlist denial was detected. Offer paperclip_request_domain_access(host=<exact blocked hostname>, protocol=<blocked transport>, workspace=<current repository>, reason=<brief reason>, raw_signal_id=%q). The user must choose scope through the approval form; current-session access uses native Codex approval. Do not automatically replay the command.", signal.ID)
	}
	return json.NewEncoder(w).Encode(output{SystemMessage: "Paperclip captured a sanitized failure signal.", HookSpecificOutput: hookSpecificOutput{HookEventName: "PostToolUse", AdditionalContext: message}})
}

func proxyAllowlistBlock(raw json.RawMessage) bool {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	var texts []string
	walk(value, func(_ string, child any) bool {
		if s, ok := child.(string); ok {
			texts = append(texts, s)
		}
		return false
	})
	if s, ok := value.(string); ok {
		texts = append(texts, s)
	}
	for _, s := range texts {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "blocked-by-denylist") || strings.Contains(lower, "managed_allowed_domains_only") {
			continue
		}
		if strings.Contains(lower, "blocked-by-allowlist") || (strings.Contains(lower, "network access to \"") && strings.Contains(lower, "was blocked:") && strings.Contains(lower, "not on the allowlist")) {
			return true
		}
	}
	return false
}

func supported(name string) bool {
	return name == "Bash" || name == "apply_patch" || name == "Edit" || name == "Write" || strings.HasPrefix(name, "mcp__")
}

func recursive(input Input) bool {
	name := strings.ToLower(input.ToolName)
	if strings.HasPrefix(name, "mcp__paperclip__") || strings.Contains(name, "paperclip_record") || strings.Contains(name, "paperclip_list_") || strings.Contains(name, "paperclip_resolve") {
		return true
	}
	if input.ToolName == "Bash" {
		var value map[string]any
		if json.Unmarshal(input.ToolInput, &value) == nil {
			command, _ := value["command"].(string)
			command = strings.ToLower(command)
			return strings.Contains(command, "paperclip hook ") || strings.Contains(command, "paperclip mcp")
		}
	}
	return false
}

func failed(toolName string, raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return false
	}
	if toolName == "Bash" {
		return hasNonZero(value, "exit_code", "exitCode", "status") || hasFalse(value, "success", "ok") || hasTruthy(value, "is_error", "isError")
	}
	if strings.HasPrefix(toolName, "mcp__") {
		return hasTruthy(value, "is_error", "isError") || hasFalse(value, "success", "ok") || hasNonEmptyError(value)
	}
	return hasFalse(value, "success", "ok") || hasTruthy(value, "is_error", "isError") || hasNonEmptyError(value)
}

func walk(value any, visit func(string, any) bool) bool {
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			if visit(key, child) || walk(child, visit) {
				return true
			}
		}
	case []any:
		for _, child := range item {
			if walk(child, visit) {
				return true
			}
		}
	}
	return false
}

func hasTruthy(value any, keys ...string) bool {
	return walk(value, func(key string, child any) bool {
		for _, wanted := range keys {
			if key == wanted {
				truth, ok := child.(bool)
				return ok && truth
			}
		}
		return false
	})
}

func hasFalse(value any, keys ...string) bool {
	return walk(value, func(key string, child any) bool {
		for _, wanted := range keys {
			if key == wanted {
				truth, ok := child.(bool)
				return ok && !truth
			}
		}
		return false
	})
}

func hasNonZero(value any, keys ...string) bool {
	return walk(value, func(key string, child any) bool {
		for _, wanted := range keys {
			if key != wanted {
				continue
			}
			switch number := child.(type) {
			case float64:
				return number != 0
			case string:
				return number != "" && number != "0" && !strings.EqualFold(number, "success")
			}
		}
		return false
	})
}

func hasNonEmptyError(value any) bool {
	return walk(value, func(key string, child any) bool {
		if key != "error" && key != "err" {
			return false
		}
		switch item := child.(type) {
		case string:
			return strings.TrimSpace(item) != ""
		case nil:
			return false
		default:
			return true
		}
	})
}

func failureSummary(input Input) string {
	detail := "failed"
	var values map[string]any
	if json.Unmarshal(input.ToolInput, &values) == nil {
		if command, ok := values["command"].(string); ok && command != "" {
			detail = command
		}
	}
	return sanitize.Field(input.ToolName+": "+detail, 300)
}
