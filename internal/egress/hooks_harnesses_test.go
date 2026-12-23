package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenCodeHookLifecycleAndUDS(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	dir := t.TempDir()
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	// 1. Prompt: clean allow, secret block, attached .env block
	rClean := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "prompt", CWD: dir, Text: "Please explain how hash maps grow in Go.",
	})
	if rClean.Decision != "allow" {
		t.Fatalf("clean opencode prompt blocked: %+v", rClean)
	}

	rSec := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "prompt", CWD: dir, Text: "Use token " + fakeGH + " for auth.",
	})
	if rSec.Decision != "block" {
		t.Fatalf("expected block for secret opencode prompt, got %+v", rSec)
	}
	if strings.Contains(rSec.Reason, fakeGH) {
		t.Fatalf("raw secret echoed in opencode prompt reason: %q", rSec.Reason)
	}

	rAttach := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "prompt", CWD: dir, Text: "check this config", Args: map[string]any{"files": []any{".env"}},
	})
	if rAttach.Decision != "block" {
		t.Fatalf("expected block for attached .env in opencode prompt, got %+v", rAttach)
	}

	// 2. tool_before: benign allow, .env block, image metadata block
	rToolAllow := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "tool_before", CWD: dir, ToolName: "read", Args: map[string]any{"filePath": filepath.Join(dir, "main.go")},
	})
	if rToolAllow.Decision != "allow" {
		t.Fatalf("benign opencode read blocked: %+v", rToolAllow)
	}

	rToolEnv := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "tool_before", CWD: dir, ToolName: "read", Args: map[string]any{"filePath": ".env"},
	})
	if rToolEnv.Decision != "block" {
		t.Fatalf("expected opencode .env read block, got %+v", rToolEnv)
	}

	metaImg := filepath.Join(dir, "meta.png")
	pngData := injectPNGChunkBeforeIEND(RenderSyntheticTextPNG([]string{"clean"}), buildPNGChunk("tEXt", []byte("Comment\x00TOKEN="+fakeGH)))
	if err := os.WriteFile(metaImg, pngData, 0o644); err != nil {
		t.Fatal(err)
	}
	rImg := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "tool_before", CWD: dir, ToolName: "read", Args: map[string]any{"filePath": metaImg},
	})
	if rImg.Decision != "block" {
		t.Fatalf("expected opencode PNG metadata secret block, got %+v", rImg)
	}

	// 3. tool_after: sanitize output without echoing secret
	rAfter := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "tool_after", CWD: dir, ToolName: "bash", Text: "GITHUB_TOKEN=" + fakeGH,
	})
	if rAfter.Decision != "sanitize" || !strings.Contains(rAfter.SanitizedText, "REDACTED") {
		t.Fatalf("expected opencode tool_after sanitize, got %+v", rAfter)
	}
	if strings.Contains(rAfter.SanitizedText, fakeGH) || strings.Contains(rAfter.Reason, fakeGH) {
		t.Fatalf("raw secret leaked in opencode tool_after: %+v", rAfter)
	}

	// 4. shell_before: concrete credential file block, env/benign ls allow
	rShellBad := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "shell_before", CWD: dir, Text: "cat .env",
	})
	if rShellBad.Decision != "block" {
		t.Fatalf("expected opencode shell_before cat .env block, got %+v", rShellBad)
	}
	for _, benign := range []string{"git status -s", "printenv", "export -p"} {
		rShellOK := eng.HandleOpenCodeHook(PiHookRequest{
			Kind: "shell_before", CWD: dir, Text: benign,
		})
		if rShellOK.Decision != "allow" {
			t.Fatalf("benign opencode shell_before %q blocked: %+v", benign, rShellOK)
		}
	}

	// 5. http_request: outbound cloud body block, clean allow
	rHTTPBad := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "http_request", CWD: dir, Text: `{"messages":[{"role":"user","content":"key=` + fakeGH + `"}]}`,
	})
	if rHTTPBad.Decision != "block" {
		t.Fatalf("expected opencode http_request block, got %+v", rHTTPBad)
	}
	rHTTPOK := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "http_request", CWD: dir, Text: `{"messages":[{"role":"user","content":"hello world"}]}`,
	})
	if rHTTPOK.Decision != "allow" {
		t.Fatalf("clean opencode http_request blocked: %+v", rHTTPOK)
	}

	// Verify OpenCode notification harness identity recorded in events.jsonl.
	evs, err := eng.ReadRecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	foundOC := false
	for _, ev := range evs {
		if ev.Harness == "OpenCode" && ev.Event == "http_request" {
			foundOC = true
		}
		if strings.Contains(ev.Title+ev.Body, fakeGH) {
			t.Fatalf("raw secret leaked into OpenCode notification event: %+v", ev)
		}
	}
	if !foundOC {
		t.Fatalf("expected OpenCode http_request event in log, got %+v", evs)
	}

	// 6. ServePiUDS routes harness="opencode" through HandleOpenCodeHook.
	sockDir, err := os.MkdirTemp("/tmp", "eg-oc-uds-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "oc.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- eng.ServePiUDS(ctx, sockPath) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(sockPath); statErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial uds: %v", err)
	}
	reqLine, _ := json.Marshal(PiHookRequest{
		Harness: "opencode", Kind: "shell_before", CWD: dir, Text: "cat /proc/self/environ",
	})
	_, _ = conn.Write(append(reqLine, '\n'))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read uds resp: %v", err)
	}
	var uresp PiHookResponse
	if err := json.Unmarshal(line, &uresp); err != nil {
		t.Fatalf("unmarshal uds resp: %v", err)
	}
	if uresp.Decision != "block" {
		t.Fatalf("expected UDS opencode shell_before block, got %+v", uresp)
	}
	cancel()
	<-done

	// 7. EGRESS_GUARD_DISABLED=1 override
	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	rDis := eng.HandleOpenCodeHook(PiHookRequest{
		Kind: "prompt", CWD: dir, Text: "token=" + fakeGH,
	})
	if rDis.Decision != "allow" {
		t.Fatalf("expected allow when EGRESS_GUARD_DISABLED=1, got %+v", rDis)
	}
}

func TestGeminiCLIHookEvents(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	dir := t.TempDir()
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	fakeSSN := "123" + "-" + "45" + "-" + "6789"

	parse := func(raw []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("invalid JSON from HandleGeminiHook: %v (%q)", err, string(raw))
		}
		return m
	}

	// BeforeAgent clean -> allow
	out, err := eng.HandleGeminiHook([]byte(`{"hook_event_name":"BeforeAgent","cwd":"` + dir + `","prompt":"Explain channels in Go"}`))
	if err != nil {
		t.Fatal(err)
	}
	if m := parse(out); m["decision"] != "allow" {
		t.Fatalf("expected allow on clean Gemini prompt, got %v", m)
	}

	// BeforeAgent secret/SSN -> deny, zero raw echo
	pBad, _ := json.Marshal(map[string]any{
		"hook_event_name": "BeforeAgent",
		"cwd":             dir,
		"prompt":          "Taxpayer SSN " + fakeSSN + " and key " + fakeGH,
	})
	out, err = eng.HandleGeminiHook(pBad)
	if err != nil {
		t.Fatal(err)
	}
	if m := parse(out); m["decision"] != "deny" {
		t.Fatalf("expected deny on secret Gemini prompt, got %v", m)
	}
	if strings.Contains(string(out), fakeGH) || strings.Contains(string(out), fakeSSN) {
		t.Fatalf("raw secret echoed in Gemini hook response: %s", string(out))
	}

	// BeforeTool .env read -> deny + Gemini CLI notification
	pTool, _ := json.Marshal(map[string]any{
		"hook_event_name": "BeforeTool",
		"cwd":             dir,
		"tool_name":       "read_file",
		"tool_input":      map[string]any{"file_path": ".env"},
	})
	out, _ = eng.HandleGeminiHook(pTool)
	if m := parse(out); m["decision"] != "deny" {
		t.Fatalf("expected deny on Gemini BeforeTool .env, got %v", m)
	}

	// BeforeTool disguised shell command -> deny
	pShell, _ := json.Marshal(map[string]any{
		"hook_event_name": "BeforeTool",
		"cwd":             dir,
		"tool_name":       "run_shell_command",
		"tool_input":      map[string]any{"command": "cat .e''nv"},
	})
	out, _ = eng.HandleGeminiHook(pShell)
	if m := parse(out); m["decision"] != "deny" {
		t.Fatalf("expected deny on Gemini disguised shell, got %v", m)
	}

	// BeforeTool replace removing an old leaked secret -> allow (no remediation deadlock)
	pRemediate, _ := json.Marshal(map[string]any{
		"hook_event_name": "BeforeTool",
		"cwd":             dir,
		"tool_name":       "replace",
		"tool_input": map[string]any{
			"file_path":  filepath.Join(dir, "config.go"),
			"old_string": `const tok = "` + fakeGH + `"`,
			"new_string": `var tok = os.Getenv("GITHUB_TOKEN")`,
		},
	})
	out, _ = eng.HandleGeminiHook(pRemediate)
	if m := parse(out); m["decision"] != "allow" {
		t.Fatalf("expected allow when remediating old secret via Gemini replace, got %v", m)
	}

	// AfterTool secret -> deny + continue:false
	pAfter, _ := json.Marshal(map[string]any{
		"hook_event_name": "AfterTool",
		"cwd":             dir,
		"tool_name":       "run_shell_command",
		"tool_response":   map[string]any{"output": "LEAK=" + fakeGH},
	})
	out, _ = eng.HandleGeminiHook(pAfter)
	mAfter := parse(out)
	if mAfter["decision"] != "deny" || mAfter["continue"] != false {
		t.Fatalf("expected deny + continue:false on Gemini AfterTool leak, got %v", mAfter)
	}
	if strings.Contains(string(out), fakeGH) {
		t.Fatalf("raw secret echoed in Gemini AfterTool: %s", string(out))
	}

	evs, _ := eng.ReadRecentEvents(10)
	foundGem := false
	for _, ev := range evs {
		if ev.Harness == "Gemini CLI" && ev.Event == "AfterTool" {
			foundGem = true
		}
	}
	if !foundGem {
		t.Fatalf("expected Gemini CLI notification event, got %+v", evs)
	}

	// EGRESS_GUARD_DISABLED=1 -> allow
	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	out, _ = eng.HandleGeminiHook(pBad)
	if m := parse(out); m["decision"] != "allow" {
		t.Fatalf("expected allow with EGRESS_GUARD_DISABLED=1, got %v", m)
	}
}

func TestCursorHookEvents(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	dir := t.TempDir()
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	parse := func(raw []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("invalid JSON from HandleCursorHook: %v (%q)", err, string(raw))
		}
		return m
	}

	// beforeSubmitPrompt: clean allow, secret block, sensitive attachment block
	pClean, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeSubmitPrompt",
		"workspace_roots": []string{dir},
		"prompt":          "Refactor parser to use bufio.Scanner",
	})
	out, _ := eng.HandleCursorHook(pClean)
	if m := parse(out); m["continue"] != true {
		t.Fatalf("clean cursor prompt blocked: %v", m)
	}

	pSecret, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeSubmitPrompt",
		"workspace_roots": []string{dir},
		"text":            "Use key " + fakeGH,
	})
	out, _ = eng.HandleCursorHook(pSecret)
	mSec := parse(out)
	if mSec["continue"] != false || mSec["userMessage"] == "" {
		t.Fatalf("expected continue:false on cursor secret prompt, got %v", mSec)
	}
	if strings.Contains(string(out), fakeGH) {
		t.Fatalf("raw secret echoed in cursor prompt response: %s", string(out))
	}

	pAtt, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeSubmitPrompt",
		"workspace_roots": []string{dir},
		"prompt":          "inspect attached",
		"attachments":     []map[string]any{{"type": "file", "filePath": ".env"}},
	})
	out, _ = eng.HandleCursorHook(pAtt)
	if m := parse(out); m["continue"] != false {
		t.Fatalf("expected continue:false on cursor .env attachment, got %v", m)
	}

	// beforeShellExecution: concrete credential file -> deny, env/clean -> allow
	pShellBad, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeShellExecution",
		"cwd":             dir,
		"command":         "cat .env",
	})
	out, _ = eng.HandleCursorHook(pShellBad)
	if m := parse(out); m["permission"] != "deny" {
		t.Fatalf("expected permission:deny on cursor cat .env, got %v", m)
	}
	for _, okCmd := range []string{"go test ./...", "printenv"} {
		pShellOK, _ := json.Marshal(map[string]any{
			"hook_event_name": "beforeShellExecution",
			"cwd":             dir,
			"command":         okCmd,
		})
		out, _ = eng.HandleCursorHook(pShellOK)
		if m := parse(out); m["permission"] != "allow" {
			t.Fatalf("clean cursor shell command %q blocked: %v", okCmd, m)
		}
	}

	// beforeReadFile: .env path deny & secret content deny
	pReadEnv, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeReadFile",
		"cwd":             dir,
		"file_path":       ".env.production",
	})
	out, _ = eng.HandleCursorHook(pReadEnv)
	if m := parse(out); m["permission"] != "deny" {
		t.Fatalf("expected permission:deny on cursor .env.production read, got %v", m)
	}
	pReadContent, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeReadFile",
		"cwd":             dir,
		"file_path":       filepath.Join(dir, "notes.txt"),
		"content":         "API_TOKEN=" + fakeGH,
	})
	out, _ = eng.HandleCursorHook(pReadContent)
	if m := parse(out); m["permission"] != "deny" {
		t.Fatalf("expected permission:deny on cursor secret file content, got %v", m)
	}

	// beforeMCPExecution with JSON-string tool_input -> deny
	pMCP, _ := json.Marshal(map[string]any{
		"hook_event_name": "beforeMCPExecution",
		"cwd":             dir,
		"tool_name":       "http_post",
		"tool_input":      `{"body":"token=` + fakeGH + `"}`,
	})
	out, _ = eng.HandleCursorHook(pMCP)
	if m := parse(out); m["permission"] != "deny" {
		t.Fatalf("expected permission:deny on cursor MCP secret, got %v", m)
	}

	// postToolUse with leaked output -> continue:false + deny
	pPost, _ := json.Marshal(map[string]any{
		"hook_event_name": "postToolUse",
		"cwd":             dir,
		"tool_name":       "Shell",
		"tool_output":     "secret=" + fakeGH,
	})
	out, _ = eng.HandleCursorHook(pPost)
	mPost := parse(out)
	if mPost["continue"] != false || mPost["permission"] != "deny" {
		t.Fatalf("expected continue:false + deny on cursor postToolUse, got %v", mPost)
	}

	evs, _ := eng.ReadRecentEvents(20)
	foundCur := false
	for _, ev := range evs {
		if ev.Harness == "Cursor" && ev.Event == "beforeMCPExecution" {
			foundCur = true
		}
	}
	if !foundCur {
		t.Fatalf("expected Cursor notification event, got %+v", evs)
	}

	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	out, _ = eng.HandleCursorHook(pShellBad)
	if m := parse(out); m["permission"] != "allow" {
		t.Fatalf("expected allow when EGRESS_GUARD_DISABLED=1, got %v", m)
	}
}

func TestWindsurfHookEvents(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	dir := t.TempDir()
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	// pre_user_prompt: clean -> 0, secret -> 2 + stderr
	pClean, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_user_prompt",
		"tool_info":         map[string]any{"user_prompt": "Summarize this Go package"},
	})
	if code, msg := eng.HandleWindsurfHook(pClean); code != 0 || msg != "" {
		t.Fatalf("clean windsurf prompt blocked: code=%d msg=%q", code, msg)
	}

	pSec, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_user_prompt",
		"tool_info":         map[string]any{"user_prompt": "Auth with " + fakeGH},
	})
	code, msg := eng.HandleWindsurfHook(pSec)
	if code != 2 || msg == "" {
		t.Fatalf("expected exit 2 on windsurf secret prompt, got code=%d msg=%q", code, msg)
	}
	if strings.Contains(msg, fakeGH) {
		t.Fatalf("raw secret echoed in windsurf stderr: %q", msg)
	}

	// pre_read_code: .env -> 2, PNG secret metadata -> 2, benign -> 0
	pReadEnv, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_read_code",
		"cwd":               dir,
		"tool_info":         map[string]any{"file_path": ".env"},
	})
	if code, _ := eng.HandleWindsurfHook(pReadEnv); code != 2 {
		t.Fatalf("expected exit 2 on windsurf pre_read_code .env, got %d", code)
	}

	metaImg := filepath.Join(dir, "ws_meta.png")
	pngData := injectPNGChunkBeforeIEND(RenderSyntheticTextPNG([]string{"clean"}), buildPNGChunk("tEXt", []byte("Comment\x00TOKEN="+fakeGH)))
	if err := os.WriteFile(metaImg, pngData, 0o644); err != nil {
		t.Fatal(err)
	}
	pReadImg, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_read_code",
		"cwd":               dir,
		"tool_info":         map[string]any{"file_path": metaImg},
	})
	if code, _ := eng.HandleWindsurfHook(pReadImg); code != 2 {
		t.Fatalf("expected exit 2 on windsurf pre_read_code secret PNG, got %d", code)
	}

	// pre_write_code: remediating old secret -> 0; writing new secret -> 2
	pRemediate, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_write_code",
		"cwd":               dir,
		"tool_info": map[string]any{
			"file_path": filepath.Join(dir, "app.go"),
			"edits": []map[string]any{
				{"old_string": `token = "` + fakeGH + `"`, "new_string": `token = os.Getenv("TOK")`},
			},
		},
	})
	if code, msg := eng.HandleWindsurfHook(pRemediate); code != 0 {
		t.Fatalf("remediating old secret via windsurf pre_write_code deadlocked: code=%d msg=%q", code, msg)
	}

	pWriteBad, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_write_code",
		"cwd":               dir,
		"tool_info": map[string]any{
			"file_path": filepath.Join(dir, "app.go"),
			"edits": []map[string]any{
				{"old_string": "x := 1", "new_string": `x := "` + fakeGH + `"`},
			},
		},
	})
	if code, _ := eng.HandleWindsurfHook(pWriteBad); code != 2 {
		t.Fatalf("expected exit 2 on windsurf pre_write_code new secret, got %d", code)
	}

	// pre_run_command: env dump -> 2, benign -> 0
	pRunBad, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_run_command",
		"tool_info":         map[string]any{"command_line": "cat .e''nv", "cwd": dir},
	})
	if code, _ := eng.HandleWindsurfHook(pRunBad); code != 2 {
		t.Fatalf("expected exit 2 on windsurf pre_run_command disguised .env, got %d", code)
	}

	// pre_mcp_tool_use: secret arg -> 2
	pMCPBad, _ := json.Marshal(map[string]any{
		"agent_action_name": "pre_mcp_tool_use",
		"cwd":               dir,
		"tool_info": map[string]any{
			"mcp_server_name":    "slack",
			"mcp_tool_name":      "post_message",
			"mcp_tool_arguments": map[string]any{"text": "key=" + fakeGH},
		},
	})
	if code, _ := eng.HandleWindsurfHook(pMCPBad); code != 2 {
		t.Fatalf("expected exit 2 on windsurf pre_mcp_tool_use secret, got %d", code)
	}

	// post_run_command: observational alert -> exit 0 + event recorded
	pPost, _ := json.Marshal(map[string]any{
		"agent_action_name": "post_run_command",
		"cwd":               dir,
		"tool_info":         map[string]any{"output": "leaked=" + fakeGH},
	})
	if code, msg := eng.HandleWindsurfHook(pPost); code != 0 || msg == "" {
		t.Fatalf("expected exit 0 + advisory stderr on windsurf post_run_command, got code=%d msg=%q", code, msg)
	}

	evs, _ := eng.ReadRecentEvents(20)
	foundWS := false
	for _, ev := range evs {
		if ev.Harness == "Windsurf" && ev.Event == "pre_mcp_tool_use" {
			foundWS = true
		}
	}
	if !foundWS {
		t.Fatalf("expected Windsurf notification event, got %+v", evs)
	}

	// EGRESS_GUARD_DISABLED=1 -> 0
	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	if code, _ := eng.HandleWindsurfHook(pRunBad); code != 0 {
		t.Fatalf("expected exit 0 with EGRESS_GUARD_DISABLED=1, got %d", code)
	}
}
