package egress

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// HandleOpenCodeHook processes OpenCode v2.6+ plugin checks cleanly without echoing raw secrets.
func (e *Engine) HandleOpenCodeHook(req PiHookRequest) PiHookResponse {
	return e.handlePluginHook("OpenCode", req)
}

func (e *Engine) scanTextBlocks(text, cwd, location string) ([]Finding, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	findings, err := e.ScanBytes([]byte(text), cwd, location, "", ScanOptions{
		Profile:     ProfileCloudSession,
		RepoRoot:    cwd,
		TreatAsText: true,
	})
	if err != nil {
		return nil, err
	}
	var blocked []Finding
	for _, f := range findings {
		if f.Action == ActionBlock && !f.Advisory {
			blocked = append(blocked, f)
		}
	}
	return blocked, nil
}

func stringifyAny(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	default:
		if b, err := json.Marshal(x); err == nil {
			return string(b)
		}
		return ""
	}
}

func anyToArgMap(v any, fallbackKey string) map[string]any {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		if strings.HasPrefix(s, "{") {
			var parsed map[string]any
			if json.Unmarshal([]byte(s), &parsed) == nil {
				return parsed
			}
		}
		return map[string]any{fallbackKey: s}
	default:
		return map[string]any{fallbackKey: stringifyAny(x)}
	}
}

// HandleGeminiHook processes Gemini CLI hook stdin JSON (BeforeAgent, BeforeTool, AfterTool).
// Strictly emits JSON on stdout (no plain text) per Gemini CLI's hook protocol.
func (e *Engine) HandleGeminiHook(raw []byte) ([]byte, error) {
	allowJSON := []byte(`{"decision":"allow"}`)
	if e.isHookBypassed() {
		return allowJSON, nil
	}

	var payload struct {
		HookEventName  string         `json:"hook_event_name"`
		SessionID      string         `json:"session_id"`
		TranscriptPath string         `json:"transcript_path"`
		CWD            string         `json:"cwd"`
		Prompt         string         `json:"prompt"`
		ToolName       string         `json:"tool_name"`
		ToolInput      map[string]any `json:"tool_input"`
		ToolResponse   any            `json:"tool_response"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return allowJSON, nil
	}

	switch payload.HookEventName {
	case "BeforeAgent":
		start := time.Now()
		blocked, err := e.scanTextBlocks(payload.Prompt, payload.CWD, "gemini:prompt")
		if err != nil || len(blocked) == 0 {
			return allowJSON, nil
		}
		e.RecordAuditEvent("Gemini CLI", "BeforeAgent", "block", payload.CWD, "", blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"decision": "deny",
			"reason":   summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data).",
		})

	case "BeforeTool":
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Gemini CLI", "BeforeTool", payload.SessionID, payload.CWD, payload.ToolName, payload.ToolInput, false)
		if decision != "deny" && decision != "incomplete" {
			return allowJSON, nil
		}
		return json.Marshal(map[string]any{
			"decision": "deny",
			"reason":   reason,
		})

	case "AfterTool":
		start := time.Now()
		respText := stringifyAny(payload.ToolResponse)
		blocked, err := e.scanTextBlocks(respText, payload.CWD, "gemini:tool-response:"+payload.ToolName)
		if err != nil || len(blocked) == 0 {
			return allowJSON, nil
		}
		reason := summarizeFindings(blocked) + " — sensitive tool output detected; turn halted."
		e.RecordAndNotifyDetailed("Gemini CLI", "AfterTool", "block", payload.CWD, payload.ToolName, blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"decision":   "deny",
			"reason":     reason,
			"continue":   false,
			"stopReason": reason,
		})

	default:
		return allowJSON, nil
	}
}

// HandleCursorHook processes Cursor hooks.json (version 1) stdin JSON across
// beforeSubmitPrompt, beforeShellExecution, beforeReadFile, beforeMCPExecution,
// preToolUse, and postToolUse.
func (e *Engine) HandleCursorHook(raw []byte) ([]byte, error) {
	if e.isHookBypassed() {
		return []byte(`{"continue":true,"permission":"allow"}`), nil
	}

	var payload struct {
		HookEventName  string   `json:"hook_event_name"`
		ConversationID string   `json:"conversation_id"`
		GenerationID   string   `json:"generation_id"`
		CWD            string   `json:"cwd"`
		WorkspaceRoots []string `json:"workspace_roots"`
		Prompt         string   `json:"prompt"`
		Text           string   `json:"text"`
		Command        string   `json:"command"`
		FilePath       string   `json:"file_path"`
		Content        string   `json:"content"`
		ToolName       string   `json:"tool_name"`
		ToolInput      any      `json:"tool_input"`
		ToolOutput     any      `json:"tool_output"`
		ToolResponse   any      `json:"tool_response"`
		URL            string   `json:"url"`
		Attachments    []struct {
			Type     string `json:"type"`
			FilePath string `json:"filePath"`
			Path     string `json:"path"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return []byte(`{"continue":true,"permission":"allow"}`), nil
	}

	cwd := strings.TrimSpace(payload.CWD)
	if cwd == "" && len(payload.WorkspaceRoots) > 0 {
		cwd = strings.TrimSpace(payload.WorkspaceRoots[0])
	}

	extractAttachmentPaths := func() []any {
		var out []any
		for _, a := range payload.Attachments {
			p := strings.TrimSpace(a.FilePath)
			if p == "" {
				p = strings.TrimSpace(a.Path)
			}
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	switch payload.HookEventName {
	case "beforeSubmitPrompt":
		if paths := extractAttachmentPaths(); len(paths) > 0 {
			decision, reason, findings, meta := e.inspectToolInvocationDetailed(cwd, "read_file", map[string]any{"files": paths}, false)
			meta.SessionID = payload.ConversationID
			if decision == "deny" || decision == "incomplete" {
				fb := ReasonPolicyBlock
				if decision == "incomplete" {
					fb = "media.incomplete"
				}
				e.RecordAuditEvent("Cursor", "beforeSubmitPrompt", "block", cwd, "read_file", findings, fb, meta)
				return json.Marshal(map[string]any{
					"continue":     false,
					"user_message": reason,
					"userMessage":  reason,
				})
			}
		}
		promptText := payload.Prompt
		if strings.TrimSpace(promptText) == "" {
			promptText = payload.Text
		}
		start := time.Now()
		blocked, err := e.scanTextBlocks(promptText, cwd, "cursor:prompt")
		if err != nil || len(blocked) == 0 {
			return json.Marshal(map[string]any{"continue": true})
		}
		e.RecordAuditEvent("Cursor", "beforeSubmitPrompt", "block", cwd, "", blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.ConversationID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		reason := summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data)."
		return json.Marshal(map[string]any{
			"continue":     false,
			"user_message": reason,
			"userMessage":  reason,
		})

	case "beforeShellExecution":
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Cursor", "beforeShellExecution", payload.ConversationID, cwd, "bash", map[string]any{"command": payload.Command}, false)
		if decision == "allow" {
			return json.Marshal(map[string]any{"permission": "allow"})
		}
		perm := "deny"
		if decision == "force_ask" {
			perm = "ask"
		}
		return json.Marshal(map[string]any{
			"permission":   perm,
			"userMessage":  reason,
			"agentMessage": reason,
		})

	case "beforeReadFile":
		args := map[string]any{}
		if strings.TrimSpace(payload.FilePath) != "" {
			args["file_path"] = payload.FilePath
		}
		if paths := extractAttachmentPaths(); len(paths) > 0 {
			args["files"] = paths
		}
		if len(args) > 0 {
			decision, reason, _ := e.inspectAndEnforceHarnessTool("Cursor", "beforeReadFile", payload.ConversationID, cwd, "read_file", args, false)
			if decision != "allow" {
				perm := "deny"
				if decision == "force_ask" {
					perm = "ask"
				}
				return json.Marshal(map[string]any{
					"permission":   perm,
					"userMessage":  reason,
					"agentMessage": reason,
				})
			}
		}
		if strings.TrimSpace(payload.Content) != "" {
			blocked, err := e.scanTextBlocks(payload.Content, cwd, "cursor:file:"+payload.FilePath)
			if err == nil && len(blocked) > 0 {
				reason := summarizeFindings(blocked)
				e.RecordAndNotify("Cursor", "beforeReadFile", "deny", cwd, "read_file", blocked, "policy.block")
				return json.Marshal(map[string]any{
					"permission":   "deny",
					"userMessage":  reason,
					"agentMessage": reason,
				})
			}
		}
		return json.Marshal(map[string]any{"permission": "allow"})

	case "beforeMCPExecution", "preToolUse":
		args := anyToArgMap(payload.ToolInput, "input")
		if args == nil {
			args = map[string]any{}
		}
		if strings.TrimSpace(payload.Command) != "" {
			args["command"] = payload.Command
		}
		if strings.TrimSpace(payload.URL) != "" {
			args["url"] = payload.URL
		}
		remoteMCP := payload.HookEventName == "beforeMCPExecution" && strings.TrimSpace(payload.URL) != "" && !isLoopbackURLString(payload.URL)
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Cursor", payload.HookEventName, payload.ConversationID, cwd, payload.ToolName, args, remoteMCP)
		if decision == "allow" {
			return json.Marshal(map[string]any{"permission": "allow"})
		}
		perm := "deny"
		if decision == "force_ask" {
			perm = "ask"
		}
		return json.Marshal(map[string]any{
			"permission":   perm,
			"userMessage":  reason,
			"agentMessage": reason,
		})

	case "postToolUse":
		start := time.Now()
		respText := stringifyAny(payload.ToolOutput)
		if strings.TrimSpace(respText) == "" {
			respText = stringifyAny(payload.ToolResponse)
		}
		blocked, err := e.scanTextBlocks(respText, cwd, "cursor:tool-output:"+payload.ToolName)
		if err != nil || len(blocked) == 0 {
			return json.Marshal(map[string]any{"continue": true})
		}
		reason := summarizeFindings(blocked) + " — sensitive tool output detected."
		e.RecordAndNotifyDetailed("Cursor", "postToolUse", "block", cwd, payload.ToolName, blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.ConversationID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"continue":     false,
			"permission":   "deny",
			"userMessage":  reason,
			"agentMessage": reason,
		})

	default:
		return json.Marshal(map[string]any{"continue": true, "permission": "allow"})
	}
}

// HandleWindsurfHook processes Windsurf Cascade hook stdin JSON and returns
// (exitCode, stderrMessage). Per Cascade's hook contract, exit code 0 allows
// execution and exit code 2 blocks with the stderr message shown in chat.
func (e *Engine) HandleWindsurfHook(raw []byte) (int, string) {
	if e.isHookBypassed() {
		return 0, ""
	}

	var payload struct {
		AgentActionName string         `json:"agent_action_name"`
		TrajectoryID    string         `json:"trajectory_id"`
		ExecutionID     string         `json:"execution_id"`
		CWD             string         `json:"cwd"`
		Prompt          string         `json:"prompt"`
		ToolInfo        map[string]any `json:"tool_info"`
		ToolInput       map[string]any `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0, ""
	}

	info := payload.ToolInfo
	if len(info) == 0 {
		info = payload.ToolInput
	}
	if info == nil {
		info = map[string]any{}
	}

	strField := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := info[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}

	cwd := strings.TrimSpace(payload.CWD)
	if cwd == "" {
		cwd = strings.TrimSpace(strField("cwd", "workspace_path", "working_directory"))
	}

	switch payload.AgentActionName {
	case "pre_user_prompt":
		start := time.Now()
		promptText := strField("user_prompt", "prompt", "text")
		if strings.TrimSpace(promptText) == "" {
			promptText = payload.Prompt
		}
		blocked, err := e.scanTextBlocks(promptText, cwd, "windsurf:prompt")
		if err != nil || len(blocked) == 0 {
			return 0, ""
		}
		e.RecordAuditEvent("Windsurf", "pre_user_prompt", "block", cwd, "", blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.TrajectoryID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return 2, summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data)."

	case "pre_read_code":
		fp := strField("file_path", "path", "target_file")
		if fp == "" {
			return 0, ""
		}
		decision, reason, findings, meta := e.inspectToolInvocationDetailed(cwd, "read_file", map[string]any{"file_path": fp}, false)
		meta.SessionID = payload.TrajectoryID
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := ReasonPolicyBlock
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		e.RecordAndNotifyDetailed("Windsurf", "pre_read_code", "deny", cwd, "read_file", findings, fb, meta)
		return 2, reason

	case "pre_write_code":
		// Use edit_file semantics so old_string removals don't deadlock remediation of leaked secrets.
		args := map[string]any{}
		if fp := strField("file_path", "path", "target_file"); fp != "" {
			args["file_path"] = fp
		}
		if edits, ok := info["edits"]; ok {
			args["edits"] = edits
		}
		if content := strField("content", "new_string", "code_content"); content != "" {
			args["new_string"] = content
		}
		decision, reason, findings, meta := e.inspectToolInvocationDetailed(cwd, "edit_file", args, false)
		meta.SessionID = payload.TrajectoryID
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := ReasonPolicyBlock
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		e.RecordAndNotifyDetailed("Windsurf", "pre_write_code", "deny", cwd, "write_code", findings, fb, meta)
		return 2, reason

	case "pre_run_command":
		cmdLine := strField("command_line", "command", "cmd")
		if cmdLine == "" {
			return 0, ""
		}
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Windsurf", "pre_run_command", payload.TrajectoryID, cwd, "run_command", map[string]any{"command": cmdLine}, false)
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		return 2, reason

	case "pre_mcp_tool_use":
		toolName := strField("mcp_tool_name", "tool_name", "name")
		args := anyToArgMap(info["mcp_tool_arguments"], "input")
		if args == nil {
			args = anyToArgMap(info["tool_input"], "input")
		}
		if args == nil {
			args = info
		}
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Windsurf", "pre_mcp_tool_use", payload.TrajectoryID, cwd, toolName, args, false)
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		return 2, reason

	case "post_read_code", "post_run_command", "post_mcp_tool_use":
		// Windsurf post-hooks are observational (cannot block), so audit & alert if secrets surfaced.
		start := time.Now()
		text := stringifyAny(info)
		blocked, err := e.scanTextBlocks(text, cwd, "windsurf:"+payload.AgentActionName)
		if err == nil && len(blocked) > 0 {
			toolName := strField("mcp_tool_name", "tool_name")
			if toolName == "" {
				toolName = payload.AgentActionName
			}
			e.RecordAndNotifyDetailed("Windsurf", payload.AgentActionName, "alert", cwd, toolName, blocked, ReasonPolicyBlock, EventMeta{
				SessionID:  payload.TrajectoryID,
				ReasonCode: ReasonPolicyBlock,
				ElapsedMS:  time.Since(start).Milliseconds(),
				HasElapsed: true,
			})
			return 0, fmt.Sprintf("[egress-guard] %s", summarizeFindings(blocked))
		}
		return 0, ""

	default:
		return 0, ""
	}
}
