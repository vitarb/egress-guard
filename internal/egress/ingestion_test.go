package egress

import "testing"

func TestLocalTaintPathRequiresCompletedNonemptyRead(t *testing.T) {
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	envPath := map[string]any{"path": ".env"}
	attachment := map[string]any{"files": []any{".env"}}
	for _, tc := range []struct {
		name, harness, toolName, toolStatus string
		args                                map[string]any
		text                                string
		wantGround                          bool
	}{
		{"completed_read_sensitive_path_nonempty", "opencode", "read", "completed", envPath, "APP_MODE=local", true},
		{"completed_read_file_sensitive_path_case_insensitive", "opencode", "read_file", "Completed", map[string]any{"filePath": ".env.local"}, "DEBUG=1", true},
		{"completed_read_empty_content", "opencode", "read", "completed", envPath, "", false},
		{"completed_read_whitespace_content", "opencode", "read", "completed", envPath, "   \n\t ", false},
		{"failed_read_benign_error", "opencode", "read", "error", envPath, "ENOENT: no such file", false},
		{"failed_read_error_with_confirmed_secret", "opencode", "read", "error", map[string]any{"path": "README.md"}, "read failed for token " + fakeGH, true},
		{"unknown_status_empty_read_with_content", "opencode", "read", "", envPath, "APP_MODE=local", false},
		{"unknown_status_literal_read_with_content", "opencode", "read", "unknown", envPath, "APP_MODE=local", false},
		{"unknown_status_missing_tool_and_status_with_path_arg", "opencode", "", "", envPath, "APP_MODE=local", false},
		{"unknown_status_missing_tool_with_files_arg", "opencode", "", "unknown", attachment, "ok", false},
		{"completed_write_sensitive_path_benign_output", "opencode", "write", "completed", map[string]any{"path": ".env", "content": "APP_MODE=local"}, "wrote 14 bytes", false},
		{"completed_edit_sensitive_path_benign_output", "opencode", "edit", "completed", map[string]any{"filePath": ".env"}, "updated 1 line", false},
		{"completed_stat_metadata_sensitive_path", "opencode", "stat", "completed", envPath, "size=42 mode=0600", false},
		{"completed_ls_metadata_sensitive_path", "opencode", "ls", "completed", envPath, ".env", false},
		{"completed_glob_metadata_sensitive_path", "opencode", "glob", "completed", envPath, ".env", false},
		{"completed_bash_with_confirmed_secret", "opencode", "bash", "completed", map[string]any{"command": "echo ok"}, "TOKEN=" + fakeGH, true},
		{"completed_read_benign_path_with_confirmed_secret", "opencode", "read", "completed", map[string]any{"path": "notes.txt"}, "TOKEN=" + fakeGH, true},
		{"prompt_attachment_sensitive_file_protected", "opencode", "", "", attachment, "summarize this file", true},
		{"prompt_attachment_sensitive_file_empty_text", "opencode", "", "", attachment, "", true},
		{"prompt_attachment_benign_file", "opencode", "", "", map[string]any{"files": []any{"README.md"}}, "summarize this file", false},
		{"prompt_text_with_confirmed_secret", "opencode", "", "", nil, "debug " + fakeGH, true},
		{"pi_text_only_benign", "pi", "read", "", nil, "plain documentation", false},
		{"pi_text_only_confirmed_secret", "pi", "read", "", nil, "TOKEN=" + fakeGH, true},
		{"pi_prompt_text_only_confirmed_secret", "pi", "", "", nil, "key=" + fakeGH, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := NewEngine(testConfig(t))
			cwd := t.TempDir()
			sid := "ses-" + tc.name
			hook := eng.HandleOpenCodeHook
			if tc.harness == "pi" {
				hook = eng.HandlePiHook
			}
			resp := hook(PiHookRequest{
				SessionID: sid, Kind: "taint_check", CWD: cwd,
				ToolName: tc.toolName, ToolStatus: tc.toolStatus, Args: tc.args, Text: tc.text,
			})
			if resp.Decision != "allow" || resp.Grounded != tc.wantGround {
				t.Fatalf("taint_check should allow, grounded=%v, got %+v", tc.wantGround, resp)
			}
			rec, persisted := eng.IsSessionEgressGrounded(tc.harness, sid)
			if persisted != tc.wantGround || (persisted && rec.Reason != "taint_ingest") {
				t.Fatalf("expected persisted taint=%v, got %v (%+v)", tc.wantGround, persisted, rec)
			}
			follow := hook(PiHookRequest{
				SessionID: sid, Kind: "tool_egress", CWD: cwd,
				ToolName: "websearch", Args: map[string]any{"query": "go testing best practices"},
			})
			want := "allow"
			if tc.wantGround {
				want = "block"
			}
			if follow.Decision != want || follow.Grounded != tc.wantGround {
				t.Fatalf("expected follow-up %s, grounded=%v, got %+v", want, tc.wantGround, follow)
			}
		})
	}
}
