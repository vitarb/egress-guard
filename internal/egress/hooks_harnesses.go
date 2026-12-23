package egress

import (
	"encoding/json"
	"fmt"
	"strings"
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
	if isHookDisabled() {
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
		blocked, err := e.scanTextBlocks(payload.Prompt, payload.CWD, "gemini:prompt")
		if err != nil || len(blocked) == 0 {
			return allowJSON, nil
		}
		return json.Marshal(map[string]any{
			"decision": "deny",
			"reason":   summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data).",
		})

	case "BeforeTool":
		outbound := isToolInvocationOutboundNetwork(payload.ToolName, payload.ToolInput)
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded("gemini", payload.SessionID); ok {
				e.RecordAndNotify("Gemini CLI", "BeforeTool", "grounded", payload.CWD, payload.ToolName, nil, "session.egress-grounded")
				return json.Marshal(map[string]any{
					"decision": "deny",
					"reason":   formatGroundedBlockReason(rec),
				})
			}
		}
		decision, reason, findings := e.inspectToolInvocationOpts(payload.CWD, payload.ToolName, payload.ToolInput, outbound)
		if decision != "deny" && decision != "incomplete" {
			return allowJSON, nil
		}
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		if outbound && decision == "deny" && e.Cfg.GroundOnTripwireEnabled() {
			e.GroundSessionEgress("gemini", payload.SessionID, "tripwire", summarizeRuleList(findings), payload.CWD)
		}
		e.RecordAndNotify("Gemini CLI", "BeforeTool", "deny", payload.CWD, payload.ToolName, findings, fb)
		return json.Marshal(map[string]any{
			"decision": "deny",
			"reason":   reason,
		})

	case "AfterTool":
		respText := stringifyAny(payload.ToolResponse)
		blocked, err := e.scanTextBlocks(respText, payload.CWD, "gemini:tool-response:"+payload.ToolName)
		if err != nil || len(blocked) == 0 {
			return allowJSON, nil
		}
		reason := summarizeFindings(blocked) + " — sensitive tool output detected; turn halted."
		e.RecordAndNotify("Gemini CLI", "AfterTool", "block", payload.CWD, payload.ToolName, blocked, "policy.block")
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
	if isHookDisabled() {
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
			decision, reason, _ := e.inspectToolInvocation(cwd, "read_file", map[string]any{"files": paths})
			if decision == "deny" || decision == "incomplete" {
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
		blocked, err := e.scanTextBlocks(promptText, cwd, "cursor:prompt")
		if err != nil || len(blocked) == 0 {
			return json.Marshal(map[string]any{"continue": true})
		}
		reason := summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data)."
		return json.Marshal(map[string]any{
			"continue":     false,
			"user_message": reason,
			"userMessage":  reason,
		})

	case "beforeShellExecution":
		outbound := shellCommandHasOutboundNetwork(payload.Command)
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded("cursor", payload.ConversationID); ok {
				reason := formatGroundedBlockReason(rec)
				e.RecordAndNotify("Cursor", "beforeShellExecution", "grounded", cwd, "bash", nil, "session.egress-grounded")
				return json.Marshal(map[string]any{
					"permission":   "deny",
					"userMessage":  reason,
					"agentMessage": reason,
				})
			}
		}
		decision, reason, findings := e.inspectToolInvocationOpts(cwd, "bash", map[string]any{"command": payload.Command}, outbound)
		if decision == "allow" {
			return json.Marshal(map[string]any{"permission": "allow"})
		}
		perm := "deny"
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		} else if decision == "force_ask" {
			perm = "ask"
			fb = "policy.sensitive-dir"
		}
		if outbound && perm == "deny" && e.Cfg.GroundOnTripwireEnabled() {
			e.GroundSessionEgress("cursor", payload.ConversationID, "tripwire", summarizeRuleList(findings), cwd)
		}
		e.RecordAndNotify("Cursor", "beforeShellExecution", perm, cwd, "bash", findings, fb)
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
			decision, reason, findings := e.inspectToolInvocation(cwd, "read_file", args)
			if decision != "allow" {
				perm := "deny"
				fb := "policy.block"
				if decision == "incomplete" {
					fb = "media.incomplete"
				} else if decision == "force_ask" {
					perm = "ask"
					fb = "policy.sensitive-dir"
				}
				e.RecordAndNotify("Cursor", "beforeReadFile", perm, cwd, "read_file", findings, fb)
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
		outbound := isToolInvocationOutboundNetwork(payload.ToolName, args) ||
			(payload.HookEventName == "beforeMCPExecution" && strings.TrimSpace(payload.URL) != "" && !isLoopbackURLString(payload.URL))
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded("cursor", payload.ConversationID); ok {
				reason := formatGroundedBlockReason(rec)
				e.RecordAndNotify("Cursor", payload.HookEventName, "grounded", cwd, payload.ToolName, nil, "session.egress-grounded")
				return json.Marshal(map[string]any{
					"permission":   "deny",
					"userMessage":  reason,
					"agentMessage": reason,
				})
			}
		}
		decision, reason, findings := e.inspectToolInvocationOpts(cwd, payload.ToolName, args, outbound)
		if decision == "allow" {
			return json.Marshal(map[string]any{"permission": "allow"})
		}
		perm := "deny"
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		} else if decision == "force_ask" {
			perm = "ask"
			fb = "policy.sensitive-dir"
		}
		if outbound && perm == "deny" && e.Cfg.GroundOnTripwireEnabled() {
			e.GroundSessionEgress("cursor", payload.ConversationID, "tripwire", summarizeRuleList(findings), cwd)
		}
		e.RecordAndNotify("Cursor", payload.HookEventName, perm, cwd, payload.ToolName, findings, fb)
		return json.Marshal(map[string]any{
			"permission":   perm,
			"userMessage":  reason,
			"agentMessage": reason,
		})

	case "postToolUse":
		respText := stringifyAny(payload.ToolOutput)
		if strings.TrimSpace(respText) == "" {
			respText = stringifyAny(payload.ToolResponse)
		}
		blocked, err := e.scanTextBlocks(respText, cwd, "cursor:tool-output:"+payload.ToolName)
		if err != nil || len(blocked) == 0 {
			return json.Marshal(map[string]any{"continue": true})
		}
		reason := summarizeFindings(blocked) + " — sensitive tool output detected."
		e.RecordAndNotify("Cursor", "postToolUse", "block", cwd, payload.ToolName, blocked, "policy.block")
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
	if isHookDisabled() {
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
		promptText := strField("user_prompt", "prompt", "text")
		if strings.TrimSpace(promptText) == "" {
			promptText = payload.Prompt
		}
		blocked, err := e.scanTextBlocks(promptText, cwd, "windsurf:prompt")
		if err != nil || len(blocked) == 0 {
			return 0, ""
		}
		return 2, summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data)."

	case "pre_read_code":
		fp := strField("file_path", "path", "target_file")
		if fp == "" {
			return 0, ""
		}
		decision, reason, findings := e.inspectToolInvocation(cwd, "read_file", map[string]any{"file_path": fp})
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		e.RecordAndNotify("Windsurf", "pre_read_code", "deny", cwd, "read_file", findings, fb)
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
		decision, reason, findings := e.inspectToolInvocation(cwd, "edit_file", args)
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		e.RecordAndNotify("Windsurf", "pre_write_code", "deny", cwd, "write_code", findings, fb)
		return 2, reason

	case "pre_run_command":
		cmdLine := strField("command_line", "command", "cmd")
		if cmdLine == "" {
			return 0, ""
		}
		outbound := shellCommandHasOutboundNetwork(cmdLine)
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded("windsurf", payload.TrajectoryID); ok {
				e.RecordAndNotify("Windsurf", "pre_run_command", "grounded", cwd, "run_command", nil, "session.egress-grounded")
				return 2, formatGroundedBlockReason(rec)
			}
		}
		decision, reason, findings := e.inspectToolInvocationOpts(cwd, "bash", map[string]any{"command": cmdLine}, outbound)
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		if outbound && decision == "deny" && e.Cfg.GroundOnTripwireEnabled() {
			e.GroundSessionEgress("windsurf", payload.TrajectoryID, "tripwire", summarizeRuleList(findings), cwd)
		}
		e.RecordAndNotify("Windsurf", "pre_run_command", "deny", cwd, "run_command", findings, fb)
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
		outbound := isToolInvocationOutboundNetwork(toolName, args)
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded("windsurf", payload.TrajectoryID); ok {
				e.RecordAndNotify("Windsurf", "pre_mcp_tool_use", "grounded", cwd, toolName, nil, "session.egress-grounded")
				return 2, formatGroundedBlockReason(rec)
			}
		}
		decision, reason, findings := e.inspectToolInvocationOpts(cwd, toolName, args, outbound)
		if decision != "deny" && decision != "incomplete" {
			return 0, ""
		}
		fb := "policy.block"
		if decision == "incomplete" {
			fb = "media.incomplete"
		}
		if outbound && decision == "deny" && e.Cfg.GroundOnTripwireEnabled() {
			e.GroundSessionEgress("windsurf", payload.TrajectoryID, "tripwire", summarizeRuleList(findings), cwd)
		}
		e.RecordAndNotify("Windsurf", "pre_mcp_tool_use", "deny", cwd, toolName, findings, fb)
		return 2, reason

	case "post_read_code", "post_run_command", "post_mcp_tool_use":
		// Windsurf post-hooks are observational (cannot block), so audit & alert if secrets surfaced.
		text := stringifyAny(info)
		blocked, err := e.scanTextBlocks(text, cwd, "windsurf:"+payload.AgentActionName)
		if err == nil && len(blocked) > 0 {
			toolName := strField("mcp_tool_name", "tool_name")
			if toolName == "" {
				toolName = payload.AgentActionName
			}
			e.RecordAndNotify("Windsurf", payload.AgentActionName, "alert", cwd, toolName, blocked, "policy.block")
			return 0, fmt.Sprintf("[egress-guard] %s", summarizeFindings(blocked))
		}
		return 0, ""

	default:
		return 0, ""
	}
}
