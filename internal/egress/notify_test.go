package egress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConfirmationsAreNotBlocks(t *testing.T) {
	cfg := testConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	dlDir := filepath.Join(home, "Downloads")
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	imgPath := filepath.Join(dlDir, "receipt.png")
	if err := os.WriteFile(imgPath, RenderSyntheticTextPNG([]string{"receipt"}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.SensitiveMediaDirs = []string{dlDir}
	eng := NewEngine(cfg)

	cwd := t.TempDir()
	// Antigravity returns force_ask confirmation for unconfigured sensitive-dir media reads
	// and MUST NOT log phantom blocks or inflate escalation counts.
	for range 3 {
		raw, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse", "cwd": cwd,
			"toolCall": map[string]any{"name": "view_image", "args": map[string]string{"Path": imgPath}},
		})
		if out, err := eng.HandleAgyHook(raw); err != nil || !strings.Contains(string(out), `"decision":"force_ask"`) {
			t.Fatalf("expected Agy confirmation, got %s, %v", out, err)
		}
	}
	if events, err := eng.ReadRecentEvents(20); err != nil || len(events) != 0 {
		t.Fatalf("confirmations must not record block events, got %+v err=%v", events, err)
	}

	// Codex denies unconfigured sensitive-dir media reads and records a single typed block.
	rawCodex, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "cwd": cwd, "tool_name": "Bash",
		"tool_input": map[string]string{"command": "cat ~/.config/gh/hosts.yml"},
	})
	out, err := eng.HandleCodexHook(rawCodex)
	if err != nil || !strings.Contains(string(out), `"permissionDecision":"deny"`) {
		t.Fatalf("credential access must still be denied: %s err=%v", out, err)
	}
	events, err := eng.ReadRecentEvents(20)
	if err != nil || len(events) != 1 || events[0].Decision != "deny" || events[0].RepeatCount != 1 || events[0].Urgency != "normal" {
		t.Fatalf("expected just the first true denial, got %+v, %v", events, err)
	}
}

func waitForLineCount(t *testing.T, path string, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil {
			var lines []string
			for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if strings.TrimSpace(ln) != "" {
					lines = append(lines, ln)
				}
			}
			if len(lines) >= want {
				return lines
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	b, _ := os.ReadFile(path)
	var lines []string
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, ln)
		}
	}
	return lines
}

func TestNotificationsZeroPIICooldownAndCriticalEscalation(t *testing.T) {
	cfg := testConfig(t)
	// Re-enable notifications explicitly for this test with a local capture script.
	t.Setenv("EGRESS_GUARD_NO_NOTIFY", "")
	t.Setenv("WINDOWID", "83886091")

	td := t.TempDir()
	captureFile := filepath.Join(td, "notified.jsonl")
	script := filepath.Join(td, "mock-notify.sh")
	scriptBody := "#!/bin/sh\ncat >> " + captureFile + "\n"
	if err := os.WriteFile(script, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}

	cfg.Policy.Notify = "on"
	cfg.Policy.NotifyCommand = []string{script}
	cfg.Policy.NotifyCooldownSeconds = 30
	cfg.Policy.NotifyEscalateThreshold = 3
	eng := NewEngine(cfg)

	fakePat := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	fakeSSN := "123" + "-" + "45" + "-" + "6789"
	secretCWD := "/home/" + "secretuser/private-taxes/my-repo"

	callAgyPreTool := func(cmd string) {
		raw, _ := json.Marshal(map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-notify-1",
			"cwd":            secretCWD,
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": cmd},
			},
		})
		out, err := eng.HandleAgyHook(raw)
		if err != nil {
			t.Fatalf("HandleAgyHook error: %v", err)
		}
		var resp map[string]any
		_ = json.Unmarshal(out, &resp)
		if resp["decision"] != "deny" {
			t.Fatalf("expected deny, got %+v", resp)
		}
	}

	// Block 1: fires initial normal notification with exact agent identity & window_id.
	callAgyPreTool("echo " + fakePat + " && cat /home/" + "secretuser/.env")
	lines1 := waitForLineCount(t, captureFile, 1, 2*time.Second)
	if len(lines1) != 1 {
		t.Fatalf("expected 1 notification after first block, got %d", len(lines1))
	}

	var ev1 NotifyEvent
	if err := json.Unmarshal([]byte(lines1[0]), &ev1); err != nil {
		t.Fatalf("unmarshal event 1: %v", err)
	}
	if ev1.Harness != "Antigravity" || ev1.Event != "PreToolUse" || ev1.Tool != "run_command" {
		t.Fatalf("unexpected agent/tool identity: %+v", ev1)
	}
	if ev1.Workspace != "my-repo" {
		t.Fatalf("workspace must be basename only, got %q", ev1.Workspace)
	}
	if ev1.WindowID != "83886091" {
		t.Fatalf("expected numeric WINDOWID 83886091, got %q", ev1.WindowID)
	}
	if ev1.Urgency != "normal" || ev1.RepeatCount != 1 {
		t.Fatalf("expected normal urgency repeat=1, got %+v", ev1)
	}

	// Strict zero-PII / zero-secret assertion across BOTH notification payload and events.jsonl!
	eventsRaw, err := os.ReadFile(eng.eventsLogPath())
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	for label, blob := range map[string]string{
		"notification": lines1[0],
		"events.jsonl": string(eventsRaw),
	} {
		for _, forbidden := range []string{fakePat, fakeSSN, "secretuser", "private-taxes", "/.env", "cat "} {
			if strings.Contains(blob, forbidden) {
				t.Fatalf("%s leaked forbidden substring %q: %s", label, forbidden, blob)
			}
		}
	}

	// Block 2 (same rule within 30s cooldown): MUST be suppressed (anti-spam), still logged in events.jsonl.
	callAgyPreTool("echo " + fakePat)
	time.Sleep(120 * time.Millisecond)
	lines2 := waitForLineCount(t, captureFile, 2, 150*time.Millisecond)
	if len(lines2) != 1 {
		t.Fatalf("expected cooldown to suppress duplicate notification (want 1, got %d)", len(lines2))
	}

	// Block 3 (hits threshold=3 within 5m): MUST immediately escalate to critical urgency!
	callAgyPreTool("echo " + fakePat + " " + fakeSSN)
	lines3 := waitForLineCount(t, captureFile, 2, 2*time.Second)
	if len(lines3) != 2 {
		t.Fatalf("expected critical escalation toast on 3rd block (want 2 total, got %d)", len(lines3))
	}
	var evCrit NotifyEvent
	if err := json.Unmarshal([]byte(lines3[1]), &evCrit); err != nil {
		t.Fatalf("unmarshal critical event: %v", err)
	}
	if evCrit.Urgency != "critical" || evCrit.RepeatCount != 3 || !strings.Contains(evCrit.Title, "REPEATED BLOCKS") {
		t.Fatalf("expected critical repeat=3 title, got %+v", evCrit)
	}

	// Blocks 4 and 5 (sustained retry loop within 60s critical cooldown): MUST NOT spam extra toasts!
	callAgyPreTool("echo " + fakePat)
	callAgyPreTool("echo " + fakePat)
	time.Sleep(150 * time.Millisecond)
	lines5 := waitForLineCount(t, captureFile, 3, 150*time.Millisecond)
	if len(lines5) != 2 {
		t.Fatalf("expected sustained retry loop to remain rate-limited at 2 toasts, got %d", len(lines5))
	}

	// Audit log MUST have all 5 events recorded accurately.
	recorded, err := eng.ReadRecentEvents(20)
	if err != nil || len(recorded) != 5 {
		t.Fatalf("expected 5 audit events in events.jsonl, got %d err=%v", len(recorded), err)
	}

	// Direct user prompt block (PreInvocation) MUST NOT spam desktop notifications.
	rawPreInv, _ := json.Marshal(map[string]any{
		"hookEventName":  "PreInvocation",
		"conversationId": "conv-direct-prompt",
		"cwd":            secretCWD,
		"invocationNum":  0,
		"lastUserInput":  "check SSN " + fakeSSN,
	})
	_, _ = eng.HandleAgyHook(rawPreInv)
	time.Sleep(120 * time.Millisecond)
	linesAfterPrompt := waitForLineCount(t, captureFile, 3, 100*time.Millisecond)
	if len(linesAfterPrompt) != 2 {
		t.Fatalf("direct PreInvocation prompt block must NOT emit desktop toast, got %d", len(linesAfterPrompt))
	}

	// Non-numeric / injected WINDOWID must be stripped cleanly.
	t.Setenv("WINDOWID", "123;rm -rf /")
	if got := sanitizeWindowID(os.Getenv("WINDOWID")); got != "" {
		t.Fatalf("expected injected WINDOWID to sanitize to empty, got %q", got)
	}

	// Different harness (Codex PreToolUse) identifies Codex distinctly in its own scope.
	codexRaw, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"cwd":             secretCWD,
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "cat .env"},
	})
	_, _ = eng.HandleCodexHook(codexRaw)
	linesCodex := waitForLineCount(t, captureFile, 3, 2*time.Second)
	if len(linesCodex) != 3 {
		t.Fatalf("expected Codex PreToolUse notification (want 3 total, got %d)", len(linesCodex))
	}
	var evCodex NotifyEvent
	if err := json.Unmarshal([]byte(linesCodex[2]), &evCodex); err != nil {
		t.Fatalf("unmarshal codex event: %v", err)
	}
	if evCodex.Harness != "Codex" || evCodex.Tool != "Bash" || evCodex.WindowID != "" {
		t.Fatalf("unexpected Codex event: %+v", evCodex)
	}
}

func TestStructuredEventTelemetryAndRotation(t *testing.T) {
	cfg := testConfig(t)
	t.Setenv("EGRESS_GUARD_NO_NOTIFY", "")
	td := t.TempDir()
	captureFile := filepath.Join(td, "notified.jsonl")
	script := filepath.Join(td, "mock-notify.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat >> "+captureFile+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.Policy.Notify = "on"
	cfg.Policy.NotifyCommand = []string{script}
	cfg.Policy.NotifyEscalateThreshold = 3
	eng := NewEngine(cfg)

	// 1. Concurrent same-second appends produce unique 128-bit IDs with zero corruption.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			eng.RecordAuditEvent("Codex", "UserPromptSubmit", "deny", "/home/"+"secretuser/private-proj", "", nil, "pii.ssn-contextual", EventMeta{
				SessionID:   "ses-prompt-1",
				ReasonCode:  ReasonPolicyBlock,
				CmdBase:     "cat",
				TargetExt:   ".pdf",
				TargetBytes: int64(1024 * (idx + 1)),
				HasBytes:    true,
				ElapsedMS:   int64(42 + idx),
				HasElapsed:  true,
			})
		}(i)
	}
	wg.Wait()

	// Silent AuditOnly events must NEVER emit desktop toasts or pollute escalation counters.
	time.Sleep(120 * time.Millisecond)
	if _, err := os.Stat(captureFile); err == nil {
		t.Fatalf("silent AuditOnly events must not invoke notify_command")
	}
	evs, err := eng.ReadRecentEvents(50)
	if err != nil || len(evs) != 12 {
		t.Fatalf("expected 12 audit events, got %d err=%v", len(evs), err)
	}
	seenIDs := map[string]bool{}
	for _, ev := range evs {
		if len(ev.ID) != 32 || seenIDs[ev.ID] {
			t.Fatalf("expected unique 32-hex ID, got %q", ev.ID)
		}
		seenIDs[ev.ID] = true
		if !ev.AuditOnly || ev.SessionID != "ses-prompt-1" || ev.TargetExt != ".pdf" || ev.ElapsedMS == nil {
			t.Fatalf("unexpected structured audit fields: %+v", ev)
		}
		// ShareableDiagnostic omits session_id, workspace paths, and saved prose.
		diag := ev.ToShareableDiagnostic()
		rawDiag, _ := json.Marshal(diag)
		if strings.Contains(string(rawDiag), "secretuser") || strings.Contains(string(rawDiag), "ses-prompt-1") {
			t.Fatalf("ShareableDiagnostic leaked local identity: %s", string(rawDiag))
		}
	}

	// 2. Reading & ID lookup span rotated events.jsonl.1 + events.jsonl; ClearEvents removes both.
	oldEv := NotifyEvent{
		ID:         "11112222333344445555666677778888",
		Timestamp:  time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339Nano),
		Harness:    "Antigravity",
		Event:      "PreToolUse",
		Tool:       "run_command",
		Workspace:  "repo-a",
		Decision:   "incomplete",
		Rules:      []string{"media.incomplete"},
		ReasonCode: ReasonPDFExtractTimeout,
	}
	oldLine, _ := json.Marshal(oldEv)
	if err := os.WriteFile(eng.eventsLogPath()+".1", append(oldLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	allEvs, err := eng.ReadRecentEvents(50)
	if err != nil || len(allEvs) != 13 || allEvs[0].ID != oldEv.ID {
		t.Fatalf("expected rotated .1 event to appear first (total 13), got %d err=%v", len(allEvs), err)
	}
	found, ambig, _, err := eng.FindEventByID("11112222")
	if err != nil || ambig != 0 || found == nil || found.ReasonCode != ReasonPDFExtractTimeout {
		t.Fatalf("expected prefix lookup across .1 rotation to succeed, got found=%+v ambig=%d err=%v", found, ambig, err)
	}
	if err := eng.ClearRecentEvents(); err != nil {
		t.Fatalf("ClearRecentEvents failed: %v", err)
	}
	if _, err := os.Stat(eng.eventsLogPath() + ".1"); !os.IsNotExist(err) {
		t.Fatalf("expected ClearEvents to remove rotated .1 file")
	}

	// 3. New sanitized reason codes (policy.ambiguous, shell.glob_unresolved) preserve in diagnostics & explanations.
	for _, tc := range []struct {
		code string
		want string
	}{
		{ReasonPolicyAmbiguous, "ambiguous"},
		{ReasonShellGlobUnresolved, "wildcard"},
	} {
		ev := NotifyEvent{
			ID:         "abcdef0123456789abcdef0123456789",
			Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
			Harness:    "Codex",
			Event:      "PreToolUse",
			Decision:   "deny",
			Rules:      []string{tc.code},
			ReasonCode: tc.code,
		}
		diag := ev.ToShareableDiagnostic()
		if diag.ReasonCode != tc.code {
			t.Errorf("ToShareableDiagnostic dropped reason code %q -> %q", tc.code, diag.ReasonCode)
		}
		if !strings.Contains(strings.ToLower(diag.Explanation), tc.want) {
			t.Errorf("ExplainEvent(%q) = %q, want substring %q", tc.code, diag.Explanation, tc.want)
		}
	}
}
