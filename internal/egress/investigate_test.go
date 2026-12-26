package egress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeFakeCLI(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInvestigatePlanResolutionAndSanitization(t *testing.T) {
	cfg := testConfig(t)
	home := t.TempDir()
	binDir := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", binDir)

	agyBin := makeFakeCLI(t, binDir, "agy")
	codexBin := makeFakeCLI(t, binDir, "codex")

	// 1. Changing investigate_* settings MUST NOT invalidate PolicyHash (Git cache).
	hBefore := computePolicyHash(cfg)
	cfg.Policy.InvestigateHarness = "codex"
	cfg.Policy.InvestigateModel = "gpt-test"
	cfg.Policy.InvestigateWorkdir = home
	cfg.Policy.InvestigateCommand = []string{"/bin/echo", "{prompt}"}
	hAfter := computePolicyHash(cfg)
	if hBefore != hAfter {
		t.Fatalf("investigate_* config must not alter PolicyHash (%s vs %s)", hBefore, hAfter)
	}
	cfg.Policy.InvestigateHarness = ""
	cfg.Policy.InvestigateModel = ""
	cfg.Policy.InvestigateWorkdir = ""
	cfg.Policy.InvestigateCommand = nil

	// 2. LoadPolicyOnly ignores broken/unreadable pii-private.toml.
	cfgDir := filepath.Join(home, ".config", "egress-guard")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "pii-private.toml"), []byte("not valid toml === ["), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EGRESS_GUARD_CONFIG_DIR", cfgDir)
	if _, err := LoadPolicyOnly(); err != nil {
		t.Fatalf("LoadPolicyOnly must ignore pii-private.toml, got err=%v", err)
	}

	eng := NewEngine(cfg)

	// Record a Codex event with hostile/control chars in fields to verify sanitization.
	eng.RecordAuditEvent("Codex", "PreToolUse", "incomplete", "/home/"+"secretuser/private-tax-dir", "Bash\x1b[31m", nil, "media.incomplete", EventMeta{
		SessionID:   "ses-inv-1",
		ReasonCode:  ReasonArchiveExpansionCap,
		CmdBase:     "unzip",
		TargetExt:   ".zip",
		TargetBytes: 20 * 1024 * 1024,
		HasBytes:    true,
		ElapsedMS:   187,
		HasElapsed:  true,
	})
	evs, err := eng.ReadRecentEvents(10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d err=%v", len(evs), err)
	}
	evID := evs[0].ID

	// 3. ProbeInvestigators finds agy + codex in PATH.
	probe := eng.ProbeInvestigators()
	if probe.DefaultHarness != "agy" || len(probe.Available) != 2 {
		t.Fatalf("unexpected probe: %+v", probe)
	}

	// 4. Auto mode prefers the originating Codex CLI over global default agy,
	//    runs in neutral $HOME (not incident workspace), and sanitizes diagnostic & prompt.
	plan, err := eng.ResolveInvestigatePlan(InvestigateTarget{EventID: evID[:10]}, "", "", true)
	if err != nil {
		t.Fatalf("ResolveInvestigatePlan failed: %v", err)
	}
	if plan.Harness != "codex" || plan.Workdir != home || len(plan.Argv) == 0 || plan.Argv[0] != codexBin {
		t.Fatalf("unexpected resolved Codex plan: %+v", plan)
	}
	for _, forbidden := range []string{"secretuser", "private-tax-dir", "ses-inv-1", "\x1b"} {
		if strings.Contains(plan.Prompt, forbidden) {
			t.Fatalf("investigation prompt leaked %q: %s", forbidden, plan.Prompt)
		}
	}
	for _, required := range []string{
		"operational/limit fail-closed block",
		"causal mechanism",
		"Only clean, general root-cause fixes are accepted",
		"overfitting to a single alert",
		"do NOT edit files",
	} {
		if !strings.Contains(plan.Prompt, required) {
			t.Fatalf("investigation prompt missing expected guidance %q: %s", required, plan.Prompt)
		}
	}
	if plan.Diagnostic.ReasonCode != ReasonArchiveExpansionCap || plan.Diagnostic.CmdBase != "unzip" {
		t.Fatalf("expected typed reason/cmd in ShareableDiagnostic, got %+v", plan.Diagnostic)
	}

	// 5. Explicit harness override selects agy; missing explicit harness fails cleanly.
	planAgy, err := eng.ResolveInvestigatePlan(InvestigateTarget{Latest: true}, "agy", "neon-test", true)
	if err != nil || planAgy.Harness != "agy" || planAgy.Argv[0] != agyBin {
		t.Fatalf("explicit agy override failed: plan=%+v err=%v", planAgy, err)
	}
	if _, err := eng.ResolveInvestigatePlan(InvestigateTarget{Latest: true}, "claude", "", true); err == nil {
		t.Fatalf("expected missing explicit harness 'claude' to error")
	}

	// 6. Custom investigate_command supports {prompt} and {workdir} placeholders.
	customBin := makeFakeCLI(t, binDir, "my-helper")
	cfg.Policy.InvestigateCommand = []string{customBin, "--dir", "{workdir}", "--msg", "{prompt}"}
	planCustom, err := eng.ResolveInvestigatePlan(InvestigateTarget{EventID: evID}, "", "", true)
	if err != nil || planCustom.Harness != "custom" || len(planCustom.Argv) != 5 || planCustom.Argv[2] != home || planCustom.Argv[4] != planCustom.Prompt {
		t.Fatalf("unexpected custom command plan: %+v err=%v", planCustom, err)
	}
	cfg.Policy.InvestigateCommand = nil

	// 7. Missing event and corrupt lines return clear errors; read-only session lookup never unlocks.
	if _, err := eng.ResolveInvestigatePlan(InvestigateTarget{EventID: "deadbeef0000"}, "", "", false); err == nil {
		t.Fatalf("expected missing event ID to error")
	}
	eng.GroundSessionEgress("codex", "ses-lock-1", "tripwire", "file.dotenv", "/tmp/work")
	planSess, err := eng.ResolveInvestigatePlan(InvestigateTarget{SessionID: "ses-lock-1"}, "", "", true)
	if err != nil || planSess.Diagnostic.ReasonCode != ReasonSessionGrounded {
		t.Fatalf("expected session lookup to resolve grounded diagnostic, got %+v err=%v", planSess, err)
	}
	if _, grounded := eng.IsSessionEgressGrounded("codex", "ses-lock-1"); !grounded {
		t.Fatalf("investigate MUST remain read-only and never unlock the session")
	}

	// Ambiguous session across two harnesses requires --source-harness.
	eng.GroundSessionEgress("pi", "ses-lock-1", "tripwire", "file.dotenv", "/tmp/work")
	if _, err := eng.ResolveInvestigatePlan(InvestigateTarget{SessionID: "ses-lock-1"}, "", "", false); err == nil {
		t.Fatalf("expected ambiguous session across harnesses to require --source-harness")
	}
	if _, err := eng.ResolveInvestigatePlan(InvestigateTarget{SessionID: "ses-lock-1", SourceHarness: "pi"}, "", "", false); err != nil {
		t.Fatalf("expected --source-harness to disambiguate session, got err=%v", err)
	}

	// Invalid investigate_workdir errors cleanly.
	cfg.Policy.InvestigateWorkdir = filepath.Join(home, "does-not-exist")
	if _, err := eng.ResolveInvestigatePlan(InvestigateTarget{Latest: true}, "", "", true); err == nil {
		t.Fatalf("expected missing investigate_workdir to error")
	}

	// Legacy event without ID or summary still produces a coherent explanation via --latest.
	cfg.Policy.InvestigateWorkdir = ""
	legacy, _ := json.Marshal(NotifyEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Harness:   "Codex",
		Event:     "PreToolUse",
		Tool:      "Bash",
		Decision:  "deny",
		Rules:     []string{"file.dotenv"},
	})
	if err := os.WriteFile(eng.eventsLogPath(), append(legacy, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	planLegacy, err := eng.ResolveInvestigatePlan(InvestigateTarget{Latest: true}, "", "", false)
	if err != nil || planLegacy.Diagnostic.Explanation == "" {
		t.Fatalf("expected legacy event to resolve with synthesized explanation, got %+v err=%v", planLegacy, err)
	}
}
