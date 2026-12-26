package egress

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var investigateAutoOrder = []string{"agy", "codex", "claude", "opencode", "pi", "gemini"}

// InvestigateTarget selects an audit event or locked session to diagnose.
type InvestigateTarget struct {
	EventID       string
	SessionID     string
	SourceHarness string
	Latest        bool
}

// InvestigateProbe reports which interactive investigator harnesses are installed and configured.
type InvestigateProbe struct {
	ConfiguredHarness string            `json:"configured_harness"`
	ConfiguredModel   string            `json:"configured_model,omitempty"`
	HasCustomCommand  bool              `json:"has_custom_command,omitempty"`
	Available         []string          `json:"available"`
	DisplayNames      map[string]string `json:"display_names"`
	DefaultHarness    string            `json:"default_harness,omitempty"`
	DefaultDisplay    string            `json:"default_display,omitempty"`
}

// InvestigatePlan is the resolved, read-only launcher plan for diagnosing an egress-guard incident.
type InvestigatePlan struct {
	Harness        string              `json:"harness"`
	HarnessDisplay string              `json:"harness_display"`
	Workdir        string              `json:"workdir"`
	Argv           []string            `json:"argv,omitempty"`
	Prompt         string              `json:"prompt"`
	Diagnostic     ShareableDiagnostic `json:"diagnostic"`
}

func augmentedSearchPath() string {
	parts := filepath.SplitList(os.Getenv("PATH"))
	seen := make(map[string]bool, len(parts)+8)
	out := make([]string, 0, len(parts)+8)
	for _, p := range parts {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extras := []string{
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".npm-global", "bin"),
			filepath.Join(home, ".cargo", "bin"),
			filepath.Join(home, "go", "bin"),
			filepath.Join(home, ".bun", "bin"),
			filepath.Join(home, ".gemini", "antigravity-cli", "bin"),
		}
		for _, d := range extras {
			if st, serr := os.Stat(d); serr == nil && st.IsDir() && !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return strings.Join(out, string(os.PathListSeparator))
}

func lookupInvestigateBinary(name string) string {
	cand := strings.TrimSpace(expandUserPath(name))
	if cand == "" || strings.ContainsAny(cand, "\x00\r\n") {
		return ""
	}
	if strings.ContainsRune(cand, filepath.Separator) {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			if abs, aerr := filepath.Abs(cand); aerr == nil {
				return abs
			}
			return cand
		}
		return ""
	}
	for _, dir := range filepath.SplitList(augmentedSearchPath()) {
		full := filepath.Join(dir, cand)
		if st, err := os.Stat(full); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return full
		}
	}
	if p, err := exec.LookPath(cand); err == nil {
		return p
	}
	return ""
}

func canonicalInvestigateHarness(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto"
	case "agy", "antigravity":
		return "agy"
	case "codex":
		return "codex"
	case "claude", "claude code", "claude-code":
		return "claude"
	case "opencode":
		return "opencode"
	case "pi":
		return "pi"
	case "gemini", "gemini cli", "gemini-cli":
		return "gemini"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isKnownInvestigateHarness(h string) bool {
	for _, k := range investigateAutoOrder {
		if k == h {
			return true
		}
	}
	return false
}

// ProbeInvestigators discovers installed interactive agent CLIs and configured preferences.
func (e *Engine) ProbeInvestigators() InvestigateProbe {
	cfgHarness := canonicalInvestigateHarness("")
	cfgModel := ""
	hasCustom := false
	if e != nil && e.Cfg != nil {
		cfgHarness = canonicalInvestigateHarness(e.Cfg.Policy.InvestigateHarness)
		cfgModel = strings.TrimSpace(e.Cfg.Policy.InvestigateModel)
		hasCustom = len(e.Cfg.Policy.InvestigateCommand) > 0
	}
	avail := make([]string, 0, len(investigateAutoOrder))
	names := make(map[string]string, len(investigateAutoOrder))
	for _, h := range investigateAutoOrder {
		if lookupInvestigateBinary(h) != "" {
			avail = append(avail, h)
			names[h] = harnessDisplayName(h)
		}
	}
	probe := InvestigateProbe{
		ConfiguredHarness: cfgHarness,
		ConfiguredModel:   cfgModel,
		HasCustomCommand:  hasCustom,
		Available:         avail,
		DisplayNames:      names,
	}
	if hasCustom && lookupInvestigateBinary(e.Cfg.Policy.InvestigateCommand[0]) != "" {
		probe.DefaultHarness = "custom"
		probe.DefaultDisplay = filepath.Base(expandUserPath(e.Cfg.Policy.InvestigateCommand[0]))
		return probe
	}
	if cfgHarness != "auto" && isKnownInvestigateHarness(cfgHarness) {
		if lookupInvestigateBinary(cfgHarness) != "" {
			probe.DefaultHarness = cfgHarness
			probe.DefaultDisplay = harnessDisplayName(cfgHarness)
		}
		return probe
	}
	if len(avail) > 0 {
		probe.DefaultHarness = avail[0]
		probe.DefaultDisplay = harnessDisplayName(avail[0])
	}
	return probe
}

func (e *Engine) resolveInvestigateWorkdir() (string, error) {
	if e != nil && e.Cfg != nil && strings.TrimSpace(e.Cfg.Policy.InvestigateWorkdir) != "" {
		w := filepath.Clean(expandUserPath(strings.TrimSpace(e.Cfg.Policy.InvestigateWorkdir)))
		st, err := os.Stat(w)
		if err != nil || !st.IsDir() {
			return "", fmt.Errorf("configured investigate_workdir %q does not exist or is not a directory", e.Cfg.Policy.InvestigateWorkdir)
		}
		return w, nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if st, serr := os.Stat(home); serr == nil && st.IsDir() {
			return home, nil
		}
	}
	return os.TempDir(), nil
}

func lockedSessionToDiagnostic(rec LockedSession) ShareableDiagnostic {
	ev := NotifyEvent{
		Timestamp:  rec.LockedAt,
		Harness:    rec.HarnessDisplay,
		Event:      rec.Mode,
		Decision:   rec.Mode,
		Tool:       rec.Tool,
		Rules:      rec.RuleIDs,
		ReasonCode: ReasonSessionGrounded,
	}
	if rec.Mode == "quarantined" {
		ev.ReasonCode = ReasonSessionQuarantined
	}
	diag := ev.ToShareableDiagnostic()
	if rec.Summary != "" && diag.Explanation == "" {
		diag.Explanation = rec.Summary
	}
	return diag
}

func (e *Engine) resolveIncidentDiagnostic(target InvestigateTarget) (ShareableDiagnostic, string, error) {
	if strings.TrimSpace(target.EventID) != "" {
		ev, ambig, corrupt, err := e.FindEventByID(target.EventID)
		if err != nil {
			return ShareableDiagnostic{}, "", fmt.Errorf("lookup event %q: %w", target.EventID, err)
		}
		if ambig > 1 {
			return ShareableDiagnostic{}, "", fmt.Errorf("event ID prefix %q matched %d events; pass a longer ID", target.EventID, ambig)
		}
		if ev == nil {
			hint := "it may have been rotated out or cleared via `egress-guard events --clear`"
			if corrupt > 0 {
				hint = fmt.Sprintf("%d unreadable line(s) found in events log; event may be missing or corrupt", corrupt)
			}
			return ShareableDiagnostic{}, "", fmt.Errorf("event %q not found (%s)", target.EventID, hint)
		}
		return ev.ToShareableDiagnostic(), normalizeHarnessKey(ev.Harness), nil
	}

	if strings.TrimSpace(target.SessionID) != "" {
		sid := strings.TrimSpace(target.SessionID)
		srcFilter := ""
		if strings.TrimSpace(target.SourceHarness) != "" {
			srcFilter = normalizeHarnessKey(target.SourceHarness)
		}
		if locks, err := e.ListLockedSessions(); err == nil {
			var matchedLocks []LockedSession
			for _, l := range locks {
				if l.SessionID != sid {
					continue
				}
				if srcFilter != "" && normalizeHarnessKey(l.Harness) != srcFilter {
					continue
				}
				matchedLocks = append(matchedLocks, l)
			}
			if len(matchedLocks) == 1 {
				return lockedSessionToDiagnostic(matchedLocks[0]), normalizeHarnessKey(matchedLocks[0].Harness), nil
			}
			if len(matchedLocks) > 1 {
				return ShareableDiagnostic{}, "", fmt.Errorf("session %q matched %d harnesses; specify --source-harness", sid, len(matchedLocks))
			}
		}
		evs, err := e.ReadRecentEvents(500)
		if err != nil {
			return ShareableDiagnostic{}, "", fmt.Errorf("read events: %w", err)
		}
		byHarness := map[string]NotifyEvent{}
		for _, ev := range evs {
			if ev.SessionID != sid {
				continue
			}
			hk := normalizeHarnessKey(ev.Harness)
			if srcFilter != "" && hk != srcFilter {
				continue
			}
			byHarness[hk] = ev
		}
		if len(byHarness) == 0 {
			return ShareableDiagnostic{}, "", fmt.Errorf("no locked session or recent event found for session %q", sid)
		}
		if len(byHarness) > 1 {
			return ShareableDiagnostic{}, "", fmt.Errorf("session %q has events across %d harnesses; specify --source-harness", sid, len(byHarness))
		}
		for hk, ev := range byHarness {
			return ev.ToShareableDiagnostic(), hk, nil
		}
	}

	if target.Latest {
		evs, err := e.ReadRecentEvents(1)
		if err != nil {
			return ShareableDiagnostic{}, "", fmt.Errorf("read events: %w", err)
		}
		if len(evs) == 0 {
			return ShareableDiagnostic{}, "", fmt.Errorf("no recent egress-guard events found")
		}
		ev := evs[len(evs)-1]
		return ev.ToShareableDiagnostic(), normalizeHarnessKey(ev.Harness), nil
	}

	return ShareableDiagnostic{}, "", fmt.Errorf("specify --latest, --event-id ID, or --session-id ID")
}

// BuildInvestigationPrompt builds a concise, strictly sanitized, fixed-vocabulary prompt for diagnosing an incident.
func BuildInvestigationPrompt(diag ShareableDiagnostic) string {
	b, _ := json.MarshalIndent(diag, "", "  ")
	var sb strings.Builder
	sb.WriteString("Investigate this egress-guard incident and classify it as:\n")
	sb.WriteString("1) real sensitive-data protection,\n")
	sb.WriteString("2) rule/policy false positive, or\n")
	sb.WriteString("3) operational/limit fail-closed block (e.g. timeout, helper error, cap).\n\n")
	sb.WriteString("Sanitized incident diagnostic (fixed-vocabulary, no raw secrets):\n```json\n")
	sb.Write(b)
	sb.WriteString("\n```\n\n")
	sb.WriteString("Context & constraints:\n")
	sb.WriteString("- Start from ~/.config/egress-guard/policy.toml and ~/.cache/egress-guard/events.jsonl (`egress-guard events --json`, match by `id` for workspace/session context).\n")
	sb.WriteString("- Verify the causal mechanism from real evidence (relevant logs, service/runtime health, and source code if available) rather than guessing from the reason code alone.\n")
	sb.WriteString("- Explain what rule or inspection limit triggered, why it happened, and whether any related failure modes share the same root cause.\n")
	sb.WriteString("- Only clean, general root-cause fixes are accepted: reject band-aid workarounds, one-off substring/path allowlist churn, speculative config knobs, or overfitting to a single alert. If a rare synthetic/test-fixture false positive does not justify weakening or bloating general rules, recommend fixing the fixture or using a scoped `egress-guard allow` instead.\n")
	sb.WriteString("- Stay strictly read-only until approved: do NOT edit files, modify egress-guard state, unlock sessions, read ~/.config/egress-guard/pii-private.toml, or echo raw secrets.\n")
	return sb.String()
}

func buildHarnessInteractiveArgv(harness, binPath, model, workdir, prompt string) ([]string, error) {
	switch harness {
	case "agy":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "--model", model)
		}
		return append(argv, "-i", prompt), nil
	case "codex":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "-m", model)
		}
		if workdir != "" {
			argv = append(argv, "-C", workdir)
		}
		return append(argv, prompt), nil
	case "claude":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "--model", model)
		}
		return append(argv, prompt), nil
	case "opencode":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "--model", model)
		}
		argv = append(argv, "--prompt", prompt)
		if workdir != "" {
			argv = append(argv, workdir)
		}
		return argv, nil
	case "pi":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "--model", model)
		}
		return append(argv, prompt), nil
	case "gemini":
		argv := []string{binPath}
		if model != "" {
			argv = append(argv, "-m", model)
		}
		return append(argv, "-i", prompt), nil
	default:
		return nil, fmt.Errorf("unsupported investigator harness %q (supported: agy, codex, claude, opencode, pi, gemini)", harness)
	}
}

// ResolveInvestigatePlan validates target/config and returns the sanitized diagnostic, prompt, and optional launcher argv.
// When requireLauncher is false (e.g. --print-prompt), succeeds even if no interactive agent CLI is installed.
func (e *Engine) ResolveInvestigatePlan(target InvestigateTarget, overrideHarness, overrideModel string, requireLauncher bool) (*InvestigatePlan, error) {
	diag, srcHarness, err := e.resolveIncidentDiagnostic(target)
	if err != nil {
		return nil, err
	}
	workdir, err := e.resolveInvestigateWorkdir()
	if err != nil {
		return nil, err
	}
	prompt := BuildInvestigationPrompt(diag)

	plan := &InvestigatePlan{
		Workdir:    workdir,
		Prompt:     prompt,
		Diagnostic: diag,
	}
	if !requireLauncher {
		return plan, nil
	}

	model := strings.TrimSpace(overrideModel)
	if model == "" && e != nil && e.Cfg != nil {
		model = strings.TrimSpace(e.Cfg.Policy.InvestigateModel)
	}
	explicitHarness := strings.TrimSpace(overrideHarness)
	if explicitHarness == "" && e != nil && e.Cfg != nil && len(e.Cfg.Policy.InvestigateCommand) > 0 {
		if strings.TrimSpace(overrideModel) != "" {
			return nil, fmt.Errorf("--model cannot be combined with custom investigate_command in policy.toml")
		}
		tpl := e.Cfg.Policy.InvestigateCommand
		if strings.Contains(tpl[0], "{") {
			return nil, fmt.Errorf("investigate_command[0] must be a fixed executable path, not a template placeholder")
		}
		binPath := lookupInvestigateBinary(tpl[0])
		if binPath == "" {
			return nil, fmt.Errorf("configured investigate_command executable %q not found", tpl[0])
		}
		argv := make([]string, 0, len(tpl))
		argv = append(argv, binPath)
		for _, tok := range tpl[1:] {
			switch tok {
			case "{prompt}":
				argv = append(argv, prompt)
			case "{workdir}":
				argv = append(argv, workdir)
			default:
				argv = append(argv, tok)
			}
		}
		plan.Harness = "custom"
		plan.HarnessDisplay = filepath.Base(binPath)
		plan.Argv = argv
		return plan, nil
	}

	reqHarness := explicitHarness
	if reqHarness == "" && e != nil && e.Cfg != nil {
		reqHarness = e.Cfg.Policy.InvestigateHarness
	}
	canon := canonicalInvestigateHarness(reqHarness)
	if canon != "auto" {
		if !isKnownInvestigateHarness(canon) {
			return nil, fmt.Errorf("unknown investigate_harness %q (supported: auto, agy, codex, claude, opencode, pi, gemini)", reqHarness)
		}
		binPath := lookupInvestigateBinary(canon)
		if binPath == "" {
			return nil, fmt.Errorf("configured investigator harness %q is not installed in PATH", canon)
		}
		argv, aerr := buildHarnessInteractiveArgv(canon, binPath, model, workdir, prompt)
		if aerr != nil {
			return nil, aerr
		}
		plan.Harness = canon
		plan.HarnessDisplay = harnessDisplayName(canon)
		plan.Argv = argv
		return plan, nil
	}

	// Auto-detect: prefer the originating interactive CLI harness if installed, then deterministic fallback.
	candidates := make([]string, 0, len(investigateAutoOrder)+1)
	if isKnownInvestigateHarness(srcHarness) {
		candidates = append(candidates, srcHarness)
	}
	for _, h := range investigateAutoOrder {
		if h != srcHarness {
			candidates = append(candidates, h)
		}
	}
	for _, h := range candidates {
		if binPath := lookupInvestigateBinary(h); binPath != "" {
			argv, aerr := buildHarnessInteractiveArgv(h, binPath, model, workdir, prompt)
			if aerr != nil {
				return nil, aerr
			}
			plan.Harness = h
			plan.HarnessDisplay = harnessDisplayName(h)
			plan.Argv = argv
			return plan, nil
		}
	}
	return nil, fmt.Errorf("no supported interactive agent CLI found in PATH (checked: %s); use --print-prompt or configure investigate_command in policy.toml", strings.Join(investigateAutoOrder, ", "))
}
