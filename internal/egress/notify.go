package egress

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	notifyEscalateWindow   = 5 * time.Minute
	notifyGlobalBurstCap   = 6
	notifyGlobalBurstWin   = 60 * time.Second
	notifyCriticalCooldown = 60 * time.Second
	maxEventsLogBytes      = 1024 * 1024
)

var (
	reSafeRuleID = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,64}$`)
	reSafeHexFP  = regexp.MustCompile(`^[a-fA-F0-9]{8,32}$`)
	reSafeTool   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,48}$`)
	reDigitsOnly = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// NotifyEvent is a strictly sanitized egress block event safe for desktop notification
// daemons and append-only audit logs (zero raw secrets, prompts, commands, or full paths).
type NotifyEvent struct {
	Timestamp    string   `json:"timestamp"`
	Harness      string   `json:"harness"`
	Event        string   `json:"event"`
	Decision     string   `json:"decision"`
	Workspace    string   `json:"workspace"`
	Tool         string   `json:"tool,omitempty"`
	Rules        []string `json:"rules"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	Urgency      string   `json:"urgency"` // "normal" | "critical"
	RepeatCount  int      `json:"repeat_count"`
	WindowID     string   `json:"window_id,omitempty"`
	Title        string   `json:"title"`
	Body         string   `json:"body"`
}

type notifyState struct {
	RecentBlocks map[string][]int64 `json:"recent_blocks"` // key: harness|workspace -> unix timestamps
	LastNotified map[string]int64   `json:"last_notified"` // key: harness|workspace|rule -> unix timestamp
	LastCritical map[string]int64   `json:"last_critical"` // key: harness|workspace -> unix timestamp
	GlobalSent   []int64            `json:"global_sent"`   // unix timestamps for global anti-spam burst cap
}

func sanitizeWorkspaceLabel(cwd string) string {
	s := strings.TrimSpace(cwd)
	if s == "" {
		return "session"
	}
	base := filepath.Base(filepath.Clean(s))
	if base == "" || base == "." || base == "/" {
		return "session"
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 48 {
			break
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}

func sanitizeToolLabel(tool string) string {
	t := strings.TrimSpace(tool)
	if reSafeTool.MatchString(t) {
		return t
	}
	return ""
}

func sanitizeWindowID(raw string) string {
	w := strings.TrimSpace(raw)
	if reDigitsOnly.MatchString(w) && w != "0" {
		return w
	}
	return ""
}

func sanitizeRulesAndFPs(findings []Finding, fallbackRule string) ([]string, []string) {
	var rules []string
	var fps []string
	seenR := map[string]bool{}
	seenF := map[string]bool{}
	for _, f := range findings {
		if f.Advisory || f.Action != ActionBlock {
			continue
		}
		r := strings.TrimSpace(f.RuleID)
		if reSafeRuleID.MatchString(r) && !seenR[r] {
			seenR[r] = true
			rules = append(rules, r)
		}
		fp := strings.TrimSpace(f.Fingerprint)
		if reSafeHexFP.MatchString(fp) && !seenF[fp] {
			seenF[fp] = true
			fps = append(fps, fp)
		}
		if len(rules) >= 4 {
			break
		}
	}
	if len(rules) == 0 {
		fb := strings.TrimSpace(fallbackRule)
		if !reSafeRuleID.MatchString(fb) {
			fb = "policy.block"
		}
		rules = []string{fb}
	}
	return rules, fps
}

func (e *Engine) eventsLogPath() string {
	return filepath.Join(e.Cfg.CacheDir, "events.jsonl")
}

func (e *Engine) notifyStatePath() string {
	return filepath.Join(e.Cfg.CacheDir, "notify-state.json")
}

func (e *Engine) appendEventLog(ev NotifyEvent) {
	p := e.eventsLogPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if st, err := os.Stat(p); err == nil && st.Size() >= maxEventsLogBytes {
		_ = os.Rename(p, p+".1")
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	_ = f.Close()
}

// ReadRecentEvents returns up to limit recent sanitized block events (newest last).
func (e *Engine) ReadRecentEvents(limit int) ([]NotifyEvent, error) {
	if limit <= 0 {
		limit = 20
	}
	f, err := os.Open(e.eventsLogPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var all []NotifyEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16*1024), 512*1024)
	for sc.Scan() {
		var ev NotifyEvent
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Timestamp != "" {
			all = append(all, ev)
		}
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

// ClearRecentEvents truncates the local sanitized events log and notification cooldown state.
func (e *Engine) ClearRecentEvents() error {
	_ = os.Remove(e.notifyStatePath())
	if err := os.Remove(e.eventsLogPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (e *Engine) loadNotifyState() notifyState {
	st := notifyState{
		RecentBlocks: map[string][]int64{},
		LastNotified: map[string]int64{},
		LastCritical: map[string]int64{},
	}
	b, err := os.ReadFile(e.notifyStatePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	if st.RecentBlocks == nil {
		st.RecentBlocks = map[string][]int64{}
	}
	if st.LastNotified == nil {
		st.LastNotified = map[string]int64{}
	}
	if st.LastCritical == nil {
		st.LastCritical = map[string]int64{}
	}
	return st
}

func (e *Engine) saveNotifyState(st notifyState) {
	p := e.notifyStatePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// updateNotifyState acquires a brief flock on notify-state.lock, updates repeat counters,
// and returns (repeatCount, urgency, shouldSendDesktop).
func (e *Engine) updateNotifyState(harness, workspace, primaryRule string, now time.Time) (int, string, bool) {
	if err := os.MkdirAll(e.Cfg.CacheDir, 0o700); err != nil {
		return 1, "normal", true
	}
	lockPath := filepath.Join(e.Cfg.CacheDir, "notify-state.lock")
	lf, lerr := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if lerr == nil {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX)
		defer func() {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
		}()
	}

	nowSec := now.Unix()
	winCutoff := now.Add(-notifyEscalateWindow).Unix()
	burstCutoff := now.Add(-notifyGlobalBurstWin).Unix()
	cooldownSec := int64(e.Cfg.NotifyCooldown())
	threshold := e.Cfg.NotifyEscalateCount()

	st := e.loadNotifyState()

	// Prune old timestamps across all workspaces.
	for k, tsList := range st.RecentBlocks {
		var kept []int64
		for _, ts := range tsList {
			if ts >= winCutoff {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(st.RecentBlocks, k)
		} else {
			st.RecentBlocks[k] = kept
		}
	}
	for k, ts := range st.LastNotified {
		if ts < winCutoff {
			delete(st.LastNotified, k)
		}
	}
	for k, ts := range st.LastCritical {
		if ts < winCutoff {
			delete(st.LastCritical, k)
		}
	}
	var keptGlobal []int64
	for _, ts := range st.GlobalSent {
		if ts >= burstCutoff {
			keptGlobal = append(keptGlobal, ts)
		}
	}
	st.GlobalSent = keptGlobal

	scopeKey := harness + "|" + workspace
	ruleKey := scopeKey + "|" + primaryRule
	st.RecentBlocks[scopeKey] = append(st.RecentBlocks[scopeKey], nowSec)
	repeatCount := len(st.RecentBlocks[scopeKey])

	urgency := "normal"
	shouldSend := false

	if repeatCount >= threshold {
		urgency = "critical"
		lastCrit := st.LastCritical[scopeKey]
		// Fire immediately on hitting the threshold, and at most once per 60s on sustained retry loops.
		if repeatCount == threshold || (nowSec-lastCrit) >= int64(notifyCriticalCooldown/time.Second) {
			shouldSend = true
			st.LastCritical[scopeKey] = nowSec
			st.LastNotified[ruleKey] = nowSec
			st.GlobalSent = append(st.GlobalSent, nowSec)
		}
	} else {
		lastRule := st.LastNotified[ruleKey]
		if (nowSec-lastRule) >= cooldownSec && len(st.GlobalSent) < notifyGlobalBurstCap {
			shouldSend = true
			st.LastNotified[ruleKey] = nowSec
			st.GlobalSent = append(st.GlobalSent, nowSec)
		}
	}

	e.saveNotifyState(st)
	return repeatCount, urgency, shouldSend
}

// RecordAndNotify appends a strictly sanitized audit entry and (when enabled and within
// anti-spam limits) fires a non-blocking desktop notification with zero raw secrets.
func (e *Engine) RecordAndNotify(harness, event, decision, cwd, tool string, findings []Finding, fallbackRule string) {
	if e == nil || e.Cfg == nil {
		return
	}
	now := time.Now().UTC()
	ws := sanitizeWorkspaceLabel(cwd)
	safeTool := sanitizeToolLabel(tool)
	rules, fps := sanitizeRulesAndFPs(findings, fallbackRule)
	wid := sanitizeWindowID(os.Getenv("WINDOWID"))

	repeatCount, urgency, shouldSend := e.updateNotifyState(harness, ws, rules[0], now)

	title := fmt.Sprintf("egress-guard · %s · %s", harness, ws)
	if urgency == "critical" {
		title = fmt.Sprintf("egress-guard · %s · %s — REPEATED BLOCKS (%dx/5m)", harness, ws, repeatCount)
	}
	actionDesc := event
	if safeTool != "" {
		actionDesc = fmt.Sprintf("%s (%s)", event, safeTool)
	}
	body := fmt.Sprintf("%s %s: %s", actionDesc, decision, strings.Join(rules, ", "))
	if urgency == "critical" {
		body += " — possible retry loop; click to inspect session"
	}

	ev := NotifyEvent{
		Timestamp:    now.Format(time.RFC3339),
		Harness:      harness,
		Event:        event,
		Decision:     decision,
		Workspace:    ws,
		Tool:         safeTool,
		Rules:        rules,
		Fingerprints: fps,
		Urgency:      urgency,
		RepeatCount:  repeatCount,
		WindowID:     wid,
		Title:        title,
		Body:         body,
	}

	// Always record in local 0600 audit log (even if toast is rate-limited).
	e.appendEventLog(ev)

	if !shouldSend {
		return
	}
	if os.Getenv("EGRESS_GUARD_NO_NOTIFY") == "1" || isHookDisabled() {
		return
	}
	mode := e.Cfg.NotifyMode()
	if mode == "off" {
		return
	}

	e.dispatchNotification(ev)
}

func startDetachedWithStdin(argv []string, stdinBytes []byte) {
	if len(argv) == 0 {
		return
	}
	bin := expandUserPath(strings.TrimSpace(argv[0]))
	if bin == "" {
		return
	}
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return
	}
	cmd := exec.Command(resolved, argv[1:]...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	// Detach into its own session so exiting the short-lived hook process never kills the notifier.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if len(stdinBytes) > 0 {
		pr, pw, perr := os.Pipe()
		if perr != nil {
			return
		}
		// Payload is tiny (<2 KiB), well below OS pipe buffer (64 KiB): write & close before Start().
		_, _ = pw.Write(stdinBytes)
		_ = pw.Close()
		cmd.Stdin = pr
		_ = cmd.Start()
		_ = pr.Close()
		return
	}
	_ = cmd.Start()
}

func (e *Engine) dispatchNotification(ev NotifyEvent) {
	// 1. Optional custom notifier command (receives sanitized NotifyEvent JSON on stdin).
	if len(e.Cfg.Policy.NotifyCommand) > 0 {
		payload, err := json.Marshal(ev)
		if err != nil {
			return
		}
		startDetachedWithStdin(e.Cfg.Policy.NotifyCommand, append(payload, '\n'))
		return
	}

	// 2. Built-in OS desktop notification fallback (zero external dependencies).
	switch runtime.GOOS {
	case "linux":
		if strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
			return
		}
		stackTag := fmt.Sprintf("string:x-dunst-stack-tag:egress-guard-%s-%s", strings.ToLower(strings.ReplaceAll(ev.Harness, " ", "-")), ev.Workspace)
		startDetachedWithStdin([]string{
			"notify-send",
			"-a", "egress-guard",
			"-u", ev.Urgency,
			"-h", stackTag,
			"--", ev.Title, ev.Body,
		}, nil)
	case "darwin":
		startDetachedWithStdin([]string{
			"osascript",
			"-e", "on run argv",
			"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
			"-e", "end run",
			"--", ev.Title, ev.Body,
		}, nil)
	}
}

// CheckNotifyStatus reports a read-only summary of desktop notification readiness for doctor-check.
func (e *Engine) CheckNotifyStatus() string {
	mode := e.Cfg.NotifyMode()
	if mode == "off" {
		return "disabled (notify = \"off\" in policy.toml)"
	}
	if len(e.Cfg.Policy.NotifyCommand) > 0 {
		bin := expandUserPath(strings.TrimSpace(e.Cfg.Policy.NotifyCommand[0]))
		if p, err := exec.LookPath(bin); err == nil {
			return fmt.Sprintf("ready (custom notify_command: %s)", p)
		}
		return fmt.Sprintf("WARN notify_command binary not found: %s", bin)
	}
	switch runtime.GOOS {
	case "linux":
		hasDisplay := strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
		if p, err := exec.LookPath("notify-send"); err == nil {
			if hasDisplay {
				return fmt.Sprintf("ready (%s, auto)", p)
			}
			return fmt.Sprintf("ready (%s; headless session, silent until desktop display present)", p)
		}
		return "not available (install libnotify / notify-send, or configure notify_command)"
	case "darwin":
		if p, err := exec.LookPath("osascript"); err == nil {
			return fmt.Sprintf("ready (%s, auto)", p)
		}
		return "not available"
	default:
		return "unsupported OS (configure notify_command)"
	}
}
