package egress

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// GroundedSessionRecord marks a coding-agent session whose outbound network egress tools
// (websearch, webfetch, cloud subagents, remote MCPs, outbound curl/scp/gh) are grounded
// because the session either ingested sensitive secrets/PII (taint_ingest) or tripped an
// outbound egress rule (tripwire). Local tools remain usable; never stores raw secrets.
type GroundedSessionRecord struct {
	Harness    string `json:"harness"`
	SessionID  string `json:"session_id"`
	Reason     string `json:"reason"` // "taint_ingest" | "tripwire"
	Rules      string `json:"rules"`
	Workspace  string `json:"workspace,omitempty"`
	GroundedAt string `json:"grounded_at"`
}

var (
	groundedHarnesses = []string{"opencode", "pi", "agy", "claude", "codex", "gemini", "cursor", "windsurf"}
	reOutboundTool    = regexp.MustCompile(`(?i)(?:^|[._:/-])(?:web_?search|web_?fetch|search_?web|read_?url(?:_content)?|fetch_?url|exa|tavily|brave_?search|perplexity|google_?web_?search|google_?search|kagi|bing_?search|http_?(?:get|post|put|patch|delete|request)|curl|send_?email|slack|discord|telegram|webhook)(?:$|[._:/-])`)
)

func normalizeHarnessKey(harness string) string {
	s := strings.ToLower(strings.TrimSpace(harness))
	switch s {
	case "antigravity", "agy":
		return "agy"
	case "claude code", "claude":
		return "claude"
	case "gemini cli", "gemini":
		return "gemini"
	case "opencode":
		return "opencode"
	case "codex":
		return "codex"
	case "cursor":
		return "cursor"
	case "windsurf":
		return "windsurf"
	case "pi":
		return "pi"
	default:
		if s == "" {
			return "session"
		}
		return strings.ReplaceAll(s, " ", "-")
	}
}

func (e *Engine) groundedRootDir() string {
	return filepath.Join(e.Cfg.CacheDir, "egress-grounded")
}

func (e *Engine) groundedSessionPath(harness, sessionID string) string {
	name := safeConversationFilename(sessionID)
	if name == "" {
		return ""
	}
	return filepath.Join(e.groundedRootDir(), normalizeHarnessKey(harness), name)
}

// IsSessionEgressGrounded returns the persisted grounding record when outbound egress
// tools are grounded for the given harness session.
func (e *Engine) IsSessionEgressGrounded(harness, sessionID string) (*GroundedSessionRecord, bool) {
	if e == nil || e.Cfg == nil || strings.TrimSpace(sessionID) == "" {
		return nil, false
	}
	p := e.groundedSessionPath(harness, sessionID)
	if p == "" {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var rec GroundedSessionRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return &GroundedSessionRecord{
			Harness:   normalizeHarnessKey(harness),
			SessionID: sessionID,
			Reason:    "tripwire",
			Rules:     "earlier policy event",
		}, true
	}
	if rec.Harness == "" {
		rec.Harness = normalizeHarnessKey(harness)
	}
	if rec.SessionID == "" {
		rec.SessionID = sessionID
	}
	return &rec, true
}

// GroundSessionEgress persists an atomic 0600 grounding marker for the given session.
// If the session is already grounded via taint_ingest and later hits a tripwire, upgrades
// the reason to "tripwire" so operator audits reflect the active attempt.
func (e *Engine) GroundSessionEgress(harness, sessionID, reason, rules, cwd string) {
	if e == nil || e.Cfg == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	p := e.groundedSessionPath(harness, sessionID)
	if p == "" {
		return
	}
	if existing, ok := e.IsSessionEgressGrounded(harness, sessionID); ok {
		if existing.Reason == "tripwire" && reason == "taint_ingest" {
			return
		}
		if existing.Reason == reason && existing.Rules != "" {
			return
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	rec := GroundedSessionRecord{
		Harness:    normalizeHarnessKey(harness),
		SessionID:  strings.TrimSpace(sessionID),
		Reason:     reason,
		Rules:      cleanQuarantineRules(rules),
		Workspace:  sanitizeWorkspaceLabel(cwd),
		GroundedAt: time.Now().UTC().Format(time.RFC3339),
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// ListGroundedSessions returns all sessions with grounded outbound egress.
func (e *Engine) ListGroundedSessions() ([]GroundedSessionRecord, error) {
	var out []GroundedSessionRecord
	root := e.groundedRootDir()
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	for _, hdir := range entries {
		if !hdir.IsDir() {
			continue
		}
		sub := filepath.Join(root, hdir.Name())
		files, rerr := os.ReadDir(sub)
		if rerr != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			data, ferr := os.ReadFile(filepath.Join(sub, f.Name()))
			if ferr != nil {
				continue
			}
			var rec GroundedSessionRecord
			if json.Unmarshal(data, &rec) == nil {
				if rec.Harness == "" {
					rec.Harness = hdir.Name()
				}
				out = append(out, rec)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].GroundedAt < out[j].GroundedAt
	})
	return out, nil
}

// UngroundSession removes one or all egress-grounded session markers.
func (e *Engine) UngroundSession(sessionID string, all bool) (int, error) {
	removed := 0
	root := e.groundedRootDir()
	if all {
		entries, err := os.ReadDir(root)
		if err != nil {
			if os.IsNotExist(err) {
				return 0, nil
			}
			return 0, err
		}
		for _, hdir := range entries {
			if !hdir.IsDir() {
				continue
			}
			sub := filepath.Join(root, hdir.Name())
			files, rerr := os.ReadDir(sub)
			if rerr != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
					continue
				}
				if os.Remove(filepath.Join(sub, f.Name())) == nil {
					removed++
				}
			}
		}
		return removed, nil
	}
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return 0, fmt.Errorf("empty session ID")
	}
	// Check both known harness directories and any custom subdirectories.
	seen := map[string]bool{}
	var dirs []string
	for _, h := range groundedHarnesses {
		seen[h] = true
		dirs = append(dirs, h)
	}
	if entries, err := os.ReadDir(root); err == nil {
		for _, ent := range entries {
			if ent.IsDir() && !seen[ent.Name()] {
				dirs = append(dirs, ent.Name())
			}
		}
	}
	for _, h := range dirs {
		p := e.groundedSessionPath(h, sid)
		if p == "" {
			continue
		}
		if err := os.Remove(p); err == nil {
			removed++
		} else if !os.IsNotExist(err) {
			return removed, err
		}
	}
	return removed, nil
}

// LockedSession provides a unified operator view across both full-conversation
// quarantines (Antigravity/Claude) and outbound-egress groundings (all harnesses).
type LockedSession struct {
	Mode      string `json:"mode"` // "quarantined" | "grounded"
	Harness   string `json:"harness"`
	SessionID string `json:"session_id"`
	Reason    string `json:"reason"`
	Workspace string `json:"workspace,omitempty"`
	LockedAt  string `json:"locked_at"`
	Rules     string `json:"rules"`
}

// ListLockedSessions returns all quarantined and egress-grounded sessions sorted by timestamp.
func (e *Engine) ListLockedSessions() ([]LockedSession, error) {
	qRecs, err := e.ListQuarantinedSessions()
	if err != nil {
		return nil, err
	}
	gRecs, err := e.ListGroundedSessions()
	if err != nil {
		return nil, err
	}
	out := make([]LockedSession, 0, len(qRecs)+len(gRecs))
	for _, r := range qRecs {
		out = append(out, LockedSession{
			Mode:      "quarantined",
			Harness:   r.Harness,
			SessionID: r.SessionID,
			Reason:    "unsent_history",
			LockedAt:  r.BlockedAt,
			Rules:     r.Rules,
		})
	}
	for _, r := range gRecs {
		out = append(out, LockedSession{
			Mode:      "grounded",
			Harness:   r.Harness,
			SessionID: r.SessionID,
			Reason:    r.Reason,
			Workspace: r.Workspace,
			LockedAt:  r.GroundedAt,
			Rules:     r.Rules,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LockedAt < out[j].LockedAt
	})
	return out, nil
}

// UnlockSession clears quarantine and/or egress-grounding markers for one or all sessions.
func (e *Engine) UnlockSession(sessionID string, all bool) (quarantined int, grounded int, err error) {
	q, qerr := e.UnquarantineSession(sessionID, all)
	if qerr != nil {
		return 0, 0, qerr
	}
	g, gerr := e.UngroundSession(sessionID, all)
	if gerr != nil {
		return q, 0, gerr
	}
	return q, g, nil
}

func isGuardStatePath(arg string) bool {
	low := strings.ToLower(filepath.ToSlash(arg))
	return strings.Contains(low, "/egress-grounded") || strings.HasSuffix(low, "egress-grounded") ||
		strings.Contains(low, "/agy-tainted") || strings.HasSuffix(low, "agy-tainted") ||
		strings.Contains(low, "/claude-tainted") || strings.HasSuffix(low, "claude-tainted")
}

func isGuardTamperSubcmd(cmdBase string, args []string) bool {
	if cmdBase != "egress-guard" || len(args) == 0 {
		return false
	}
	switch args[0] {
	case "unlock", "allow", "unquarantine", "unground":
		return true
	}
	return false
}

// inspectAndEnforceHarnessTool centralizes outbound-grounding checks, tool inspection,
// tripwire grounding, and sanitized desktop notifications across CLI harnesses.
// Returns (decision: "allow"|"deny"|"incomplete"|"force_ask", reason, findings).
func (e *Engine) inspectAndEnforceHarnessTool(harnessLabel, event, sessionID, cwd, toolName string, args map[string]any, forceOutbound bool) (string, string, []Finding) {
	outbound := forceOutbound || isToolInvocationOutboundNetwork(toolName, args)
	if outbound {
		if rec, ok := e.IsSessionEgressGrounded(harnessLabel, sessionID); ok {
			e.RecordAndNotify(harnessLabel, event, "grounded", cwd, toolName, nil, "session.egress-grounded")
			return "deny", formatGroundedBlockReason(rec), nil
		}
	}
	decision, reason, findings := e.inspectToolInvocationOpts(cwd, toolName, args, outbound)
	if decision == "allow" {
		return "allow", "", nil
	}
	fb := "policy.block"
	notifyDecision := decision
	if decision == "incomplete" {
		fb = "media.incomplete"
		notifyDecision = "deny"
	} else if decision == "force_ask" {
		fb = "policy.sensitive-dir"
	}
	if outbound && decision == "deny" && e.Cfg.GroundOnTripwireEnabled() {
		e.GroundSessionEgress(harnessLabel, sessionID, "tripwire", summarizeRuleList(findings), cwd)
	}
	e.RecordAndNotify(harnessLabel, event, notifyDecision, cwd, toolName, findings, fb)
	return decision, reason, findings
}

func formatGroundedBlockReason(rec *GroundedSessionRecord) string {
	origin := "earlier outbound egress block"
	if rec.Reason == "taint_ingest" {
		origin = "session ingested sensitive secrets/PII"
	}
	return fmt.Sprintf(
		"Blocked by egress-guard: outbound egress for this session is grounded (%s: %s). Local tools remain available; start a new session or run `egress-guard unlock %s` to re-enable external egress.",
		origin, cleanQuarantineRules(rec.Rules), rec.SessionID,
	)
}

func isOutboundNetworkToolName(toolName string) bool {
	return reOutboundTool.MatchString(strings.TrimSpace(toolName))
}

// isToolInvocationOutboundNetwork reports whether a generic harness tool invocation targets
// external network egress (websearch, webfetch, external MCPs, or non-loopback shell network commands).
func isToolInvocationOutboundNetwork(toolName string, args map[string]any) bool {
	if isOutboundNetworkToolName(toolName) {
		// Exempt explicit loopback webfetch/fetch URLs.
		for _, k := range []string{"url", "uri", "Url", "Uri"} {
			if s, ok := args[k].(string); ok && isLoopbackURLString(s) {
				return false
			}
		}
		return true
	}
	lt := strings.ToLower(strings.TrimSpace(toolName))
	switch lt {
	case "bash", "shell", "sh", "terminal", "run_command", "run_shell_command":
		for _, k := range []string{"command", "CommandLine", "command_line", "cmd", "script"} {
			if cmd, ok := args[k].(string); ok && strings.TrimSpace(cmd) != "" {
				return shellCommandHasOutboundNetwork(cmd)
			}
		}
	}
	return false
}
