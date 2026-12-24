package egress

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// GroundedSessionRecord marks a coding-agent session whose outbound network egress tools
// (websearch, webfetch, cloud subagents, remote MCPs, outbound curl/scp/gh) are grounded
// because the session either ingested sensitive secrets/PII (taint_ingest) or tripped an
// outbound egress rule (tripwire). Local tools remain usable; never stores raw secrets.
type GroundedSessionRecord struct {
	Harness    string   `json:"harness"`
	SessionID  string   `json:"session_id"`
	Reason     string   `json:"reason"` // "taint_ingest" | "tripwire"
	Tool       string   `json:"tool,omitempty"`
	RuleIDs    []string `json:"rule_ids,omitempty"`
	Rules      string   `json:"rules"`
	Workspace  string   `json:"workspace,omitempty"`
	CWD        string   `json:"cwd,omitempty"`
	WindowID   string   `json:"window_id,omitempty"`
	WindowKind string   `json:"window_kind,omitempty"` // "x11"
	GroundedAt string   `json:"grounded_at"`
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

func harnessDisplayName(harness string) string {
	switch normalizeHarnessKey(harness) {
	case "agy":
		return "Antigravity"
	case "claude":
		return "Claude Code"
	case "codex":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "pi":
		return "Pi"
	case "gemini":
		return "Gemini CLI"
	case "cursor":
		return "Cursor"
	case "windsurf":
		return "Windsurf"
	default:
		if s := strings.TrimSpace(harness); s != "" {
			return s
		}
		return "Agent"
	}
}

func currentWindowTarget() (string, string) {
	if wid := sanitizeWindowID(os.Getenv("WINDOWID")); wid != "" {
		return wid, "x11"
	}
	return "", ""
}

// sanitizeLocalCWD validates an absolute local directory path stored privately in
// 0600 cache files (used only as working directory when reopening a closed session
// in a local terminal; never displayed in tray labels or notifications).
func sanitizeLocalCWD(cwd string) string {
	s := strings.TrimSpace(cwd)
	if s == "" || len(s) > 1024 || strings.ContainsAny(s, "\x00\r\n") {
		return ""
	}
	clean := filepath.Clean(s)
	if !filepath.IsAbs(clean) {
		return ""
	}
	return clean
}

func extractSafeRuleIDs(raw string) []string {
	cleaned := cleanQuarantineRules(raw)
	if cleaned == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(cleaned, ",") {
		tok := strings.TrimSpace(part)
		if idx := strings.IndexByte(tok, ' '); idx > 0 {
			tok = tok[:idx]
		}
		tok = strings.TrimSpace(tok)
		if strings.Contains(tok, ".") && reSafeRuleID.MatchString(tok) && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
			if len(out) >= 4 {
				break
			}
		}
	}
	return out
}

func ruleCategoryLabel(ruleID string) string {
	r := strings.ToLower(strings.TrimSpace(ruleID))
	switch {
	case r == "pii.payment-card":
		return "payment card"
	case r == "pii.ssn-contextual":
		return "SSN"
	case r == "pii.iban":
		return "IBAN"
	case r == "pii.passport-mrz":
		return "passport"
	case r == "pii.aamva-barcode":
		return "driver license"
	case r == "pii.exif-gps":
		return "EXIF GPS"
	case strings.HasPrefix(r, "pii.private."):
		return "private PII"
	case strings.HasPrefix(r, "pii."):
		return "PII"
	case r == "secret.otpauth-uri":
		return "2FA secret"
	case r == "secret.wifi-qr":
		return "Wi-Fi password"
	case r == "secret.db-uri-password":
		return "DB password"
	case r == "secret.private-key-armored":
		return "private key"
	case strings.HasPrefix(r, "secret."):
		return "secret"
	case strings.HasPrefix(r, "file."):
		return "credential file"
	case strings.HasPrefix(r, "crypto."):
		return "wallet/key"
	case r == "shell.guard-tamper":
		return "guard tamper"
	case r == "shell.env-dump" || r == "shell.inline-env-read":
		return "env dump"
	case r == ReasonShellGlobUnresolved:
		return "unresolved shell glob"
	case r == ReasonPolicyAmbiguous:
		return "ambiguous match"
	case strings.HasPrefix(r, "shell."):
		return "restricted shell"
	case r == "media.incomplete":
		return "unscanned media"
	default:
		return "sensitive content"
	}
}

func friendlyToolLabel(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	switch {
	case t == "":
		return "outbound tool"
	case strings.Contains(t, "search") || strings.Contains(t, "exa") || strings.Contains(t, "tavily"):
		return "web search"
	case strings.Contains(t, "fetch") || strings.Contains(t, "url"):
		return "web fetch"
	case t == "subagent" || t == "task":
		return "cloud subagent"
	case t == "shell" || t == "bash" || t == "run_command" || t == "run_shell_command":
		return "network shell"
	default:
		return "outbound tool"
	}
}

func buildLockedSummary(mode, reason, tool string, ruleIDs []string) string {
	cat := "sensitive content"
	if len(ruleIDs) > 0 {
		cat = ruleCategoryLabel(ruleIDs[0])
	}
	switch mode {
	case "quarantined":
		switch reason {
		case "prompt_block":
			return "Blocked " + cat + " in prompt"
		case "tool_output":
			return "Blocked " + cat + " in tool output"
		default:
			return "Blocked " + cat + " in history"
		}
	default:
		switch reason {
		case "taint_ingest":
			if len(ruleIDs) > 0 && strings.HasPrefix(ruleIDs[0], "file.") {
				return "Read credential file"
			}
			return "Saw " + cat
		case "tripwire":
			return "Blocked " + friendlyToolLabel(tool) + " · " + cat
		default:
			return "Outbound egress grounded · " + cat
		}
	}
}

func writeJSONAtomic(path string, v any) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// backfillGroundedNav fills missing window/workspace navigation metadata on an existing
// grounded record without resetting GroundedAt or overwriting its original cause.
func (e *Engine) backfillGroundedNav(harness, sessionID, cwd string) {
	rec, ok := e.IsSessionEgressGrounded(harness, sessionID)
	if !ok {
		return
	}
	changed := false
	if rec.WindowID == "" {
		if wid, wkind := currentWindowTarget(); wid != "" {
			rec.WindowID = wid
			rec.WindowKind = wkind
			changed = true
		}
	}
	if rec.Workspace == "" && strings.TrimSpace(cwd) != "" {
		ws := sanitizeWorkspaceLabel(cwd)
		if ws != "session" {
			rec.Workspace = ws
			changed = true
		}
	}
	if rec.CWD == "" {
		if cleanCWD := sanitizeLocalCWD(cwd); cleanCWD != "" {
			rec.CWD = cleanCWD
			changed = true
		}
	}
	if changed {
		if p := e.groundedSessionPath(harness, sessionID); p != "" {
			writeJSONAtomic(p, rec)
		}
	}
}

// GroundSessionEgress persists an atomic 0600 grounding marker for the given session.
// Preserves the original cause and timestamp if already grounded (only backfills missing window metadata).
func (e *Engine) GroundSessionEgress(harness, sessionID, reason, rules, cwd string) {
	e.GroundSessionEgressDetailed(harness, sessionID, reason, "", rules, cwd)
}

// GroundSessionEgressDetailed persists structured origin, tool, validated rule IDs, and window target.
func (e *Engine) GroundSessionEgressDetailed(harness, sessionID, reason, tool, rules, cwd string) {
	if e == nil || e.Cfg == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	p := e.groundedSessionPath(harness, sessionID)
	if p == "" {
		return
	}
	if existing, ok := e.IsSessionEgressGrounded(harness, sessionID); ok {
		// Preserve original cause and timestamp; only backfill missing navigation metadata.
		changed := false
		if existing.WindowID == "" {
			if wid, wkind := currentWindowTarget(); wid != "" {
				existing.WindowID = wid
				existing.WindowKind = wkind
				changed = true
			}
		}
		if existing.Workspace == "" && strings.TrimSpace(cwd) != "" {
			ws := sanitizeWorkspaceLabel(cwd)
			if ws != "session" {
				existing.Workspace = ws
				changed = true
			}
		}
		if existing.CWD == "" {
			if cleanCWD := sanitizeLocalCWD(cwd); cleanCWD != "" {
				existing.CWD = cleanCWD
				changed = true
			}
		}
		if changed {
			writeJSONAtomic(p, existing)
		}
		return
	}
	wid, wkind := currentWindowTarget()
	ws := ""
	if strings.TrimSpace(cwd) != "" {
		if cand := sanitizeWorkspaceLabel(cwd); cand != "session" {
			ws = cand
		}
	}
	ruleIDs := extractSafeRuleIDs(rules)
	rec := GroundedSessionRecord{
		Harness:    normalizeHarnessKey(harness),
		SessionID:  strings.TrimSpace(sessionID),
		Reason:     reason,
		Tool:       sanitizeToolLabel(tool),
		RuleIDs:    ruleIDs,
		Rules:      cleanQuarantineRules(rules),
		Workspace:  ws,
		CWD:        sanitizeLocalCWD(cwd),
		WindowID:   wid,
		WindowKind: wkind,
		GroundedAt: time.Now().UTC().Format(time.RFC3339),
	}
	writeJSONAtomic(p, rec)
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
		return out[i].GroundedAt > out[j].GroundedAt
	})
	return out, nil
}

// UngroundSession removes one or all egress-grounded session markers.
func (e *Engine) UngroundSession(sessionID string, all bool) (int, error) {
	return e.UngroundSessionForHarness(sessionID, "", all)
}

// UngroundSessionForHarness removes grounded session markers optionally scoped to one harness.
func (e *Engine) UngroundSessionForHarness(sessionID, harness string, all bool) (int, error) {
	removed := 0
	root := e.groundedRootDir()
	filterHarness := ""
	if strings.TrimSpace(harness) != "" {
		filterHarness = normalizeHarnessKey(harness)
	}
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
			if filterHarness != "" && hdir.Name() != filterHarness {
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
	var dirs []string
	if filterHarness != "" {
		dirs = []string{filterHarness}
	} else {
		seen := map[string]bool{}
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

// LockedSession provides a unified, strictly sanitized operator view across both
// full-conversation quarantines (Antigravity/Claude) and outbound-egress groundings.
type LockedSession struct {
	Mode           string   `json:"mode"` // "quarantined" | "grounded"
	Harness        string   `json:"harness"`
	HarnessDisplay string   `json:"harness_display"`
	SessionID      string   `json:"session_id"`
	Reason         string   `json:"reason"`
	Summary        string   `json:"summary"`
	RuleIDs        []string `json:"rule_ids,omitempty"`
	Tool           string   `json:"tool,omitempty"`
	Workspace      string   `json:"workspace,omitempty"`
	CWD            string   `json:"cwd,omitempty"`
	WindowID       string   `json:"window_id,omitempty"`
	WindowKind     string   `json:"window_kind,omitempty"`
	LockedAt       string   `json:"locked_at"`
	Rules          string   `json:"rules"`
}

// ListLockedSessions returns all quarantined and egress-grounded sessions sorted newest-first.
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
		reason := r.Reason
		if reason == "" {
			reason = "transcript_history"
		}
		ruleIDs := r.RuleIDs
		if len(ruleIDs) == 0 {
			ruleIDs = extractSafeRuleIDs(r.Rules)
		}
		hKey := normalizeHarnessKey(r.Harness)
		out = append(out, LockedSession{
			Mode:           "quarantined",
			Harness:        hKey,
			HarnessDisplay: harnessDisplayName(hKey),
			SessionID:      r.SessionID,
			Reason:         reason,
			Summary:        buildLockedSummary("quarantined", reason, r.Tool, ruleIDs),
			RuleIDs:        ruleIDs,
			Tool:           sanitizeToolLabel(r.Tool),
			Workspace:      r.Workspace,
			CWD:            sanitizeLocalCWD(r.CWD),
			WindowID:       sanitizeWindowID(r.WindowID),
			WindowKind:     r.WindowKind,
			LockedAt:       r.BlockedAt,
			Rules:          cleanQuarantineRules(r.Rules),
		})
	}
	for _, r := range gRecs {
		ruleIDs := r.RuleIDs
		if len(ruleIDs) == 0 {
			ruleIDs = extractSafeRuleIDs(r.Rules)
		}
		hKey := normalizeHarnessKey(r.Harness)
		out = append(out, LockedSession{
			Mode:           "grounded",
			Harness:        hKey,
			HarnessDisplay: harnessDisplayName(hKey),
			SessionID:      r.SessionID,
			Reason:         r.Reason,
			Summary:        buildLockedSummary("grounded", r.Reason, r.Tool, ruleIDs),
			RuleIDs:        ruleIDs,
			Tool:           sanitizeToolLabel(r.Tool),
			Workspace:      r.Workspace,
			CWD:            sanitizeLocalCWD(r.CWD),
			WindowID:       sanitizeWindowID(r.WindowID),
			WindowKind:     r.WindowKind,
			LockedAt:       r.GroundedAt,
			Rules:          cleanQuarantineRules(r.Rules),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LockedAt > out[j].LockedAt
	})
	return out, nil
}

// UnlockSession clears quarantine and/or egress-grounding markers for one or all sessions.
func (e *Engine) UnlockSession(sessionID string, all bool) (quarantined int, grounded int, err error) {
	return e.UnlockSessionScoped(sessionID, "", "", all)
}

// UnlockSessionScoped clears locks optionally narrowed by harness ("opencode", "agy", ...)
// and/or mode ("quarantined" | "grounded"). Empty harness/mode matches all.
func (e *Engine) UnlockSessionScoped(sessionID, harness, mode string, all bool) (quarantined int, grounded int, err error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" || m == "quarantined" || m == "quarantine" {
		q, qerr := e.UnquarantineSessionForHarness(sessionID, harness, all)
		if qerr != nil {
			return 0, 0, qerr
		}
		quarantined = q
	}
	if m == "" || m == "grounded" || m == "ground" {
		g, gerr := e.UngroundSessionForHarness(sessionID, harness, all)
		if gerr != nil {
			return quarantined, 0, gerr
		}
		grounded = g
	}
	return quarantined, grounded, nil
}

// Resolve the existing prefix too. Commands that create a new marker can name
// a symlinked directory even though the marker itself does not yet exist.
func canonicalStatePath(path string) string {
	for prefix := path; ; prefix = filepath.Dir(prefix) {
		_, err := os.Lstat(prefix)
		if err == nil {
			if real, err := filepath.EvalSymlinks(prefix); err == nil {
				return filepath.Join(real, path[len(prefix):])
			}
			return path
		}
		if !os.IsNotExist(err) || filepath.Dir(prefix) == prefix {
			return path
		}
	}
}

// Keep the configured cache and the standard user cache protected, even if
// the guard is running with an override. Resolve aliases once per engine.
func guardCacheRoots(cache string) []string {
	caches := []string{cache}
	if home, err := os.UserHomeDir(); err == nil {
		caches = append(caches, filepath.Join(home, ".cache", "egress-guard"))
	}
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		caches = append(caches, filepath.Join(xdg, "egress-guard"))
	}
	var roots []string
	for _, dir := range caches {
		if dir == "" {
			continue
		}
		root, err := filepath.Abs(expandUserPath(dir))
		if err != nil || slices.Contains(roots, root) {
			continue
		}
		roots = append(roots, root)
		if real := canonicalStatePath(root); real != root {
			roots = append(roots, real)
		}
	}
	return roots
}

// Standard cache paths may belong to another account. Require the entire
// cache layout so a project directory named egress-grounded is harmless.
func guardStateRelativePath(rel string) bool {
	if rel == "paused.json" {
		return true
	}
	name, _, _ := strings.Cut(rel, "/")
	switch name {
	case "egress-grounded", "agy-tainted", "claude-tainted":
		return true
	}
	return false
}

func (e *Engine) isGuardStatePath(cwd, arg string) bool {
	if strings.TrimSpace(arg) == "" {
		return false
	}
	matches := func(path string) bool {
		path = filepath.ToSlash(path)
		if _, rel, ok := strings.Cut(strings.ToLower(path), "/.cache/egress-guard/"); ok && guardStateRelativePath(rel) {
			return true
		}
		for _, root := range e.guardRoots {
			if rel, ok := strings.CutPrefix(path, filepath.ToSlash(root)+"/"); ok && guardStateRelativePath(rel) {
				return true
			}
		}
		return false
	}
	path := expandUserPath(resolveHookPath(cwd, arg))
	if matches(path) || (strings.Contains(arg, "/../") && matches(arg)) {
		return true
	}
	real := canonicalStatePath(path)
	return real != path && matches(real)
}

func isGuardTamperSubcmd(cmdBase string, args []string, words []*syntax.Word) bool {
	if cmdBase != "egress-guard" || len(args) == 0 {
		return false
	}
	if len(words) <= len(args) {
		return true
	}
	tail := words[len(words)-len(args):]
	switch args[0] {
	case "unlock":
		// Bare unlock lists locks. Require literal listing arguments because
		// evalShellWord can omit substitutions that supply a session ID.
		if tail[0].Lit() != "unlock" {
			return true
		}
		for _, word := range tail[1:] {
			switch word.Lit() {
			case "-list", "--list", "-json", "--json":
			default:
				return true
			}
		}
		return false
	case "pause":
		// Only a literal read-only status query is allowed; any state change
		// (--for/--reason, bare pause, --json alone) stays blocked.
		if tail[0].Lit() != "pause" {
			return true
		}
		sawStatus := false
		for _, word := range tail[1:] {
			switch word.Lit() {
			case "-status", "--status":
				sawStatus = true
			case "-json", "--json":
			default:
				return true
			}
		}
		return !sawStatus
	case "allow", "unquarantine", "unground", "resume", "disable", "enable":
		return true
	}
	return false
}

// PauseState persists an operator-controlled pause/disable marker for coding-agent hooks.
// Intentionally ignored by Git hooks (pre-commit, commit-msg, pre-push) and CLI scans.
type PauseState struct {
	Paused    bool   `json:"paused"`
	PausedAt  string `json:"paused_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func (e *Engine) pauseStatePath() string {
	if e == nil || e.Cfg == nil || strings.TrimSpace(e.Cfg.CacheDir) == "" {
		return ""
	}
	return filepath.Join(e.Cfg.CacheDir, "paused.json")
}

// GetPauseState returns the current operator pause state, auto-clearing expired timed pauses.
func (e *Engine) GetPauseState() PauseState {
	p := e.pauseStatePath()
	if p == "" {
		return PauseState{}
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return PauseState{}
	}
	var st PauseState
	if err := json.Unmarshal(data, &st); err != nil || !st.Paused {
		return PauseState{}
	}
	if strings.TrimSpace(st.ExpiresAt) != "" {
		exp, perr := time.Parse(time.RFC3339, strings.TrimSpace(st.ExpiresAt))
		if perr != nil || !time.Now().UTC().Before(exp) {
			_ = os.Remove(p)
			return PauseState{}
		}
	}
	return st
}

// SetPaused persists an operator pause marker (duration <= 0 means paused until resumed).
func (e *Engine) SetPaused(duration time.Duration, reason string) (PauseState, error) {
	p := e.pauseStatePath()
	if p == "" {
		return PauseState{}, fmt.Errorf("cache directory unavailable")
	}
	now := time.Now().UTC()
	st := PauseState{
		Paused:   true,
		PausedAt: now.Format(time.RFC3339),
		Reason:   strings.TrimSpace(reason),
	}
	if duration > 0 {
		st.ExpiresAt = now.Add(duration).Format(time.RFC3339)
	}
	writeJSONAtomic(p, st)
	if _, err := os.Stat(p); err != nil {
		return PauseState{}, err
	}
	return st, nil
}

// ClearPaused removes any active operator pause marker.
func (e *Engine) ClearPaused() error {
	p := e.pauseStatePath()
	if p == "" {
		return nil
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// isHookBypassed returns true when coding-agent hooks are explicitly bypassed via
// EGRESS_GUARD_DISABLED=1 or an active operator pause marker (`egress-guard pause`).
// Intentionally NOT honored by git-hook or scan.
func (e *Engine) isHookBypassed() bool {
	if isHookDisabled() {
		return true
	}
	return e != nil && e.GetPauseState().Paused
}

// inspectAndEnforceHarnessTool centralizes outbound-grounding checks, tool inspection,
// tripwire grounding, and sanitized desktop notifications across CLI harnesses.
// Returns (decision: "allow"|"deny"|"incomplete"|"force_ask", reason, findings).
func (e *Engine) inspectAndEnforceHarnessTool(harnessLabel, event, sessionID, cwd, toolName string, args map[string]any, forceOutbound bool) (string, string, []Finding) {
	out := e.enforceToolOperation(toolEnforceOpts{
		harness:       harnessLabel,
		event:         event,
		sessionID:     sessionID,
		cwd:           cwd,
		toolName:      toolName,
		args:          args,
		forceOutbound: forceOutbound,
		askOnIncomp:   harnessLabel == "Antigravity",
		denyDecision:  "deny",
	})
	return out.decision, out.reason, out.findings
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
	if cmd, ok := extractShellCommandFromArgs(toolName, args); ok {
		return shellCommandHasOutboundNetwork(cmd)
	}
	return false
}
