package egress

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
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
	reSafeRuleID    = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,64}$`)
	reSafeHexFP     = regexp.MustCompile(`^[a-fA-F0-9]{8,32}$`)
	reSafeTool      = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,48}$`)
	reDigitsOnly    = regexp.MustCompile(`^[0-9]{1,20}$`)
	reSafeSessionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

	allowedReasonCodes = map[string]bool{
		ReasonPolicyBlock:           true,
		ReasonPolicyAmbiguous:       true,
		ReasonShellGlobUnresolved:   true,
		ReasonSessionGrounded:       true,
		ReasonSessionQuarantined:    true,
		ReasonHookDeadlineExceeded:  true,
		ReasonContainerSizeCap:      true,
		ReasonContainerReadError:    true,
		ReasonArchiveExpansionCap:   true,
		ReasonArchiveMemberCap:      true,
		ReasonArchiveDepthCap:       true,
		ReasonArchiveEncrypted:      true,
		ReasonArchiveUnreadable:     true,
		ReasonPDFSuspectedEncrypted: true,
		ReasonPDFToTextMissing:      true,
		ReasonPDFExtractTimeout:     true,
		ReasonPDFExtractFailed:      true,
		ReasonPDFNoTextLayer:        true,
		ReasonPDFOCRCapped:          true,
		ReasonPDFRenderFailed:       true,
		ReasonMediaHelperUnavail:    true,
		ReasonMediaExtractFailed:    true,
		ReasonMediaPartialExtract:   true,
		ReasonMediaImageBudget:      true,
		ReasonUploadSizeCap:         true,
		ReasonUploadReadError:       true,
		ReasonUploadDeadline:        true,
		ReasonUploadExtractFailed:   true,
	}

	allowedCmdBases = map[string]bool{
		"cat": true, "head": true, "tail": true, "less": true, "more": true,
		"rg": true, "grep": true, "egrep": true, "fgrep": true, "ag": true,
		"find": true, "ls": true, "sed": true, "awk": true, "jq": true,
		"unzip": true, "zipinfo": true, "tar": true, "gzip": true, "gunzip": true,
		"zcat": true, "gzcat": true, "pdftotext": true, "pdfinfo": true,
		"curl": true, "wget": true, "scp": true, "rsync": true, "ssh": true,
		"gh": true, "glab": true, "aws": true, "gcloud": true, "rclone": true,
		"python": true, "python3": true, "node": true, "ruby": true, "perl": true, "php": true,
		"bash": true, "sh": true, "zsh": true, "base64": true, "dd": true,
		"xxd": true, "od": true, "hexdump": true, "strings": true,
		"openssl": true, "ssh-keygen": true, "mkcert": true, "chmod": true, "rm": true, "mv": true,
		"egress-guard": true, "git": true, "docker": true, "podman": true,
		"npm": true, "pnpm": true, "yarn": true, "cargo": true, "go": true,
	}

	allowedTargetExts = map[string]bool{
		".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".jar": true,
		".pdf": true, ".docx": true, ".xlsx": true, ".pptx": true, ".odt": true, ".ods": true, ".odp": true,
		".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true, ".tif": true, ".tiff": true, ".bmp": true,
		".env": true, ".pem": true, ".key": true, ".p12": true, ".pfx": true, ".kdbx": true, ".jks": true, ".ppk": true,
		".json": true, ".yaml": true, ".yml": true, ".toml": true, ".csv": true, ".jsonl": true,
		".txt": true, ".md": true, ".xml": true, ".sql": true, ".conf": true, ".cfg": true, ".ini": true,
		".sh": true, ".py": true, ".js": true, ".ts": true, ".go": true, ".rs": true,
	}
)

// EventMeta carries strictly sanitized, fixed-vocabulary diagnostic metadata for audit records.
type EventMeta struct {
	SessionID   string
	ReasonCode  string
	CmdBase     string
	TargetExt   string
	TargetBytes int64
	HasBytes    bool
	ElapsedMS   int64
	HasElapsed  bool
}

// NotifyEvent is a strictly sanitized local audit record (0600 events.jsonl).
// Never stores raw secrets, raw commands, full paths, or CWD.
type NotifyEvent struct {
	ID           string   `json:"id,omitempty"`
	Timestamp    string   `json:"timestamp"`
	Harness      string   `json:"harness"`
	Event        string   `json:"event"`
	Decision     string   `json:"decision"`
	AuditOnly    bool     `json:"audit_only,omitempty"`
	Workspace    string   `json:"workspace"`
	SessionID    string   `json:"session_id,omitempty"`
	Tool         string   `json:"tool,omitempty"`
	Rules        []string `json:"rules"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	ReasonCode   string   `json:"reason_code,omitempty"`
	CmdBase      string   `json:"cmd_base,omitempty"`
	TargetExt    string   `json:"target_ext,omitempty"`
	TargetBytes  *int64   `json:"target_bytes,omitempty"`
	ElapsedMS    *int64   `json:"elapsed_ms,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Urgency      string   `json:"urgency"` // "normal" | "critical"
	RepeatCount  int      `json:"repeat_count"`
	WindowID     string   `json:"window_id,omitempty"`
	Title        string   `json:"title"`
	Body         string   `json:"body"`
}

// DesktopNotification is the minimal, bounded projection dispatched to desktop notifiers
// (notify-send / osascript / custom notify_command). Never includes session IDs, CWD, or prose.
type DesktopNotification struct {
	ID           string   `json:"id,omitempty"`
	Timestamp    string   `json:"timestamp"`
	Harness      string   `json:"harness"`
	Event        string   `json:"event"`
	Decision     string   `json:"decision"`
	Workspace    string   `json:"workspace"`
	Tool         string   `json:"tool,omitempty"`
	Rules        []string `json:"rules"`
	Fingerprints []string `json:"fingerprints,omitempty"`
	ReasonCode   string   `json:"reason_code,omitempty"`
	Urgency      string   `json:"urgency"`
	RepeatCount  int      `json:"repeat_count"`
	WindowID     string   `json:"window_id,omitempty"`
	Title        string   `json:"title"`
	Body         string   `json:"body"`
}

// ShareableDiagnostic is the fixed-vocabulary projection safe to paste into external issues or
// seed into interactive investigation chats (no fingerprints, raw paths, or saved free-form prose).
type ShareableDiagnostic struct {
	ID          string   `json:"id,omitempty"`
	Timestamp   string   `json:"timestamp"`
	Harness     string   `json:"harness"`
	Event       string   `json:"event"`
	Decision    string   `json:"decision"`
	AuditOnly   bool     `json:"audit_only,omitempty"`
	Tool        string   `json:"tool,omitempty"`
	Rules       []string `json:"rules"`
	ReasonCode  string   `json:"reason_code,omitempty"`
	CmdBase     string   `json:"cmd_base,omitempty"`
	TargetExt   string   `json:"target_ext,omitempty"`
	TargetBytes *int64   `json:"target_bytes,omitempty"`
	ElapsedMS   *int64   `json:"elapsed_ms,omitempty"`
	Explanation string   `json:"explanation"`
}

func generateEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func sanitizeSessionID(raw string) string {
	s := strings.TrimSpace(raw)
	if reSafeSessionID.MatchString(s) {
		return s
	}
	return ""
}

func sanitizeReasonCode(raw string) string {
	r := strings.TrimSpace(raw)
	if allowedReasonCodes[r] {
		return r
	}
	return ""
}

func sanitizeCmdBase(raw string) string {
	c := strings.ToLower(strings.TrimSpace(filepath.Base(strings.TrimSpace(raw))))
	if c == "" || c == "." || c == "/" {
		return ""
	}
	if allowedCmdBases[c] {
		return c
	}
	return "other"
}

func sanitizeTargetExt(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	ext := strings.ToLower(s)
	if !strings.HasPrefix(ext, ".") {
		ext = strings.ToLower(filepath.Ext(s))
	}
	if allowedTargetExts[ext] {
		return ext
	}
	// Handle dotfiles like .env or .env.local
	base := strings.ToLower(filepath.Base(s))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return ".env"
	}
	return ""
}

func formatCompactBytes(n int64) string {
	if n < 0 {
		return ""
	}
	const (
		kib = 1024
		mib = 1024 * 1024
	)
	if n >= mib {
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	}
	if n >= kib {
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	}
	return fmt.Sprintf("%d B", n)
}

// ExplainEvent reconstructs a crisp, fixed-vocabulary plain-English explanation from validated fields.
func ExplainEvent(ev NotifyEvent) string {
	rc := sanitizeReasonCode(ev.ReasonCode)
	var base string
	switch rc {
	case ReasonPolicyAmbiguous:
		base = "Withheld ambiguous secret-like match at egress boundary"
	case ReasonShellGlobUnresolved:
		base = "Shell wildcard could not be resolved safely for inspection"
	case ReasonHookDeadlineExceeded:
		base = "Hook inspection timed out before completing"
	case ReasonContainerSizeCap:
		base = "File exceeded the 16 MiB pre-read inspection cap"
	case ReasonContainerReadError:
		base = "Container or document could not be read for inspection"
	case ReasonArchiveExpansionCap:
		base = "Archive expansion cap exceeded during inspection"
	case ReasonArchiveMemberCap:
		base = "Archive exceeded the 256-member inspection cap"
	case ReasonArchiveDepthCap:
		base = "Nested archive exceeded the depth-2 inspection cap"
	case ReasonArchiveEncrypted:
		base = "Encrypted archive entry cannot be inspected"
	case ReasonArchiveUnreadable:
		base = "Archive could not be decoded for inspection"
	case ReasonPDFSuspectedEncrypted:
		base = "PDF appears encrypted and cannot be inspected"
	case ReasonPDFToTextMissing:
		base = "pdftotext is unavailable for PDF inspection"
	case ReasonPDFExtractTimeout:
		base = "PDF text extraction timed out"
	case ReasonPDFExtractFailed:
		base = "PDF text extraction failed"
	case ReasonPDFNoTextLayer:
		base = "PDF has no text layer and OCR is unavailable"
	case ReasonPDFOCRCapped:
		base = "Scanned PDF exceeded the image-only OCR page cap"
	case ReasonPDFRenderFailed:
		base = "PDF page rendering failed during OCR inspection"
	case ReasonMediaHelperUnavail:
		base = "Offline media OCR/barcode helper is not configured"
	case ReasonMediaExtractFailed:
		base = "Offline media OCR/barcode extraction failed"
	case ReasonMediaPartialExtract:
		base = "Media inspection was partial (frame, size, or metadata cap)"
	case ReasonMediaImageBudget:
		base = "Embedded image OCR budget exceeded"
	case ReasonUploadSizeCap:
		base = "Outbound upload file exceeded the 16 MiB inspection cap"
	case ReasonUploadReadError:
		base = "Outbound upload file could not be read"
	case ReasonUploadDeadline:
		base = "Outbound upload inspection timed out"
	case ReasonUploadExtractFailed:
		base = "Outbound upload inspection failed"
	case ReasonSessionGrounded:
		base = "Outbound egress is grounded for this session"
	case ReasonSessionQuarantined:
		base = "Session is quarantined due to retained blocked history"
	}
	if base == "" {
		primaryRule := ""
		if len(ev.Rules) > 0 {
			primaryRule = strings.ToLower(strings.TrimSpace(ev.Rules[0]))
		}
		switch {
		case primaryRule == "shell.guard-tamper":
			base = "Blocked attempt to modify egress-guard state or policy"
		case primaryRule == "shell.sensitive-glob":
			base = "Blocked wildcard matching a protected credential path"
		case strings.HasPrefix(primaryRule, "file."):
			base = "Blocked access to a protected credential or key file"
		case primaryRule == "pii.payment-card":
			base = "Blocked Luhn-validated payment card number"
		case primaryRule == "pii.ssn-contextual":
			base = "Blocked contextual US Social Security Number"
		case primaryRule == "pii.iban":
			base = "Blocked validated IBAN"
		case primaryRule == "pii.exif-gps":
			base = "Blocked image containing EXIF GPS coordinates"
		case primaryRule == "pii.banned-word" || primaryRule == "policy.banned-word":
			base = "Blocked configured banned word or phrase"
		case strings.HasPrefix(primaryRule, "pii."):
			base = "Blocked configured private PII"
		case strings.HasPrefix(primaryRule, "crypto."):
			base = "Blocked cryptocurrency wallet or key material"
		case strings.HasPrefix(primaryRule, "secret."):
			base = "Blocked detected credential or secret"
		case primaryRule == ReasonPolicyAmbiguous:
			base = "Withheld ambiguous secret-like match at egress boundary"
		case primaryRule == ReasonShellGlobUnresolved:
			base = "Shell wildcard could not be resolved safely for inspection"
		case primaryRule == "media.incomplete":
			base = "Document or media inspection was incomplete"
		default:
			base = "Blocked by egress policy"
		}
	}

	var details []string
	if ext := sanitizeTargetExt(ev.TargetExt); ext != "" {
		details = append(details, strings.ToUpper(strings.TrimPrefix(ext, ".")))
	}
	if ev.TargetBytes != nil && *ev.TargetBytes > 0 {
		details = append(details, formatCompactBytes(*ev.TargetBytes))
	}
	if cmd := sanitizeCmdBase(ev.CmdBase); cmd != "" && cmd != "other" {
		details = append(details, cmd)
	}
	if len(details) > 0 {
		return base + " (" + strings.Join(details, ", ") + ")"
	}
	return base
}

// ToShareableDiagnostic builds the strictly sanitized, fixed-vocabulary projection of ev.
func (ev NotifyEvent) ToShareableDiagnostic() ShareableDiagnostic {
	var safeRules []string
	for _, r := range ev.Rules {
		if reSafeRuleID.MatchString(strings.TrimSpace(r)) {
			safeRules = append(safeRules, strings.TrimSpace(r))
		}
	}
	if len(safeRules) == 0 {
		safeRules = []string{ReasonPolicyBlock}
	}
	var cmdBase string
	if c := sanitizeCmdBase(ev.CmdBase); c != "" {
		cmdBase = c
	}
	return ShareableDiagnostic{
		ID:          ev.ID,
		Timestamp:   ev.Timestamp,
		Harness:     harnessDisplayName(ev.Harness),
		Event:       sanitizeToolLabel(ev.Event),
		Decision:    sanitizeToolLabel(ev.Decision),
		AuditOnly:   ev.AuditOnly,
		Tool:        sanitizeToolLabel(ev.Tool),
		Rules:       safeRules,
		ReasonCode:  sanitizeReasonCode(ev.ReasonCode),
		CmdBase:     cmdBase,
		TargetExt:   sanitizeTargetExt(ev.TargetExt),
		TargetBytes: ev.TargetBytes,
		ElapsedMS:   ev.ElapsedMS,
		Explanation: ExplainEvent(ev),
	}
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

func (e *Engine) eventsLockPath() string {
	return filepath.Join(e.Cfg.CacheDir, "events.lock")
}

func (e *Engine) withEventsLock(fn func() error) error {
	if err := os.MkdirAll(e.Cfg.CacheDir, 0o700); err != nil {
		return err
	}
	lf, lerr := os.OpenFile(e.eventsLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if lerr == nil {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_EX)
		defer func() {
			_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
			_ = lf.Close()
		}()
	}
	return fn()
}

func (e *Engine) appendEventLog(ev NotifyEvent) {
	_ = e.withEventsLock(func() error {
		p := e.eventsLogPath()
		if st, err := os.Stat(p); err == nil && st.Size() >= maxEventsLogBytes {
			_ = os.Rename(p, p+".1")
		}
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_ = f.Chmod(0o600)
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
		return nil
	})
}

func readEventsFile(path string) ([]NotifyEvent, int, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()

	var out []NotifyEvent
	corrupt := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev NotifyEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Timestamp != "" {
			out = append(out, ev)
		} else {
			corrupt++
		}
	}
	if serr := sc.Err(); serr != nil {
		return out, corrupt, serr
	}
	return out, corrupt, nil
}

// ReadRecentEvents returns up to limit recent sanitized block events across rotated generations (newest last).
func (e *Engine) ReadRecentEvents(limit int) ([]NotifyEvent, error) {
	if limit <= 0 {
		limit = 20
	}
	var all []NotifyEvent
	err := e.withEventsLock(func() error {
		prev, _, perr := readEventsFile(e.eventsLogPath() + ".1")
		if perr != nil {
			return perr
		}
		cur, _, cerr := readEventsFile(e.eventsLogPath())
		if cerr != nil {
			return cerr
		}
		all = append(all, prev...)
		all = append(all, cur...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

// FindEventByID looks up an event by exact ID or unambiguous prefix across retained event logs.
// Returns (event, ambiguousMatches, corruptCount, err).
func (e *Engine) FindEventByID(id string) (*NotifyEvent, int, int, error) {
	needle := strings.ToLower(strings.TrimSpace(id))
	if needle == "" {
		return nil, 0, 0, fmt.Errorf("empty event ID")
	}
	var matched []NotifyEvent
	totalCorrupt := 0
	err := e.withEventsLock(func() error {
		for _, path := range []string{e.eventsLogPath() + ".1", e.eventsLogPath()} {
			evs, c, rerr := readEventsFile(path)
			totalCorrupt += c
			if rerr != nil {
				return rerr
			}
			for _, ev := range evs {
				eid := strings.ToLower(strings.TrimSpace(ev.ID))
				if eid == "" {
					continue
				}
				if eid == needle {
					matched = []NotifyEvent{ev}
					return nil
				}
				if len(needle) >= 6 && strings.HasPrefix(eid, needle) {
					matched = append(matched, ev)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, totalCorrupt, err
	}
	if len(matched) == 0 {
		return nil, 0, totalCorrupt, nil
	}
	if len(matched) > 1 {
		return nil, len(matched), totalCorrupt, nil
	}
	cp := matched[0]
	return &cp, 0, totalCorrupt, nil
}

// ClearRecentEvents truncates all retained local sanitized events logs and notification cooldown state.
func (e *Engine) ClearRecentEvents() error {
	return e.withEventsLock(func() error {
		_ = os.Remove(e.notifyStatePath())
		_ = os.Remove(e.eventsLogPath() + ".1")
		if err := os.Remove(e.eventsLogPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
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
	e.RecordAndNotifyDetailed(harness, event, decision, cwd, tool, findings, fallbackRule, EventMeta{})
}

func buildAuditEvent(harness, event, decision, cwd, tool string, findings []Finding, fallbackRule string, meta EventMeta, auditOnly bool, repeatCount int, urgency string, now time.Time) NotifyEvent {
	ws := sanitizeWorkspaceLabel(cwd)
	safeTool := sanitizeToolLabel(tool)
	rules, fps := sanitizeRulesAndFPs(findings, fallbackRule)
	wid := sanitizeWindowID(os.Getenv("WINDOWID"))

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
		ID:           generateEventID(),
		Timestamp:    now.Format(time.RFC3339Nano),
		Harness:      harness,
		Event:        event,
		Decision:     decision,
		AuditOnly:    auditOnly,
		Workspace:    ws,
		SessionID:    sanitizeSessionID(meta.SessionID),
		Tool:         safeTool,
		Rules:        rules,
		Fingerprints: fps,
		ReasonCode:   sanitizeReasonCode(meta.ReasonCode),
		CmdBase:      sanitizeCmdBase(meta.CmdBase),
		TargetExt:    sanitizeTargetExt(meta.TargetExt),
		Urgency:      urgency,
		RepeatCount:  repeatCount,
		WindowID:     wid,
		Title:        title,
		Body:         body,
	}
	if meta.HasBytes && meta.TargetBytes >= 0 {
		v := meta.TargetBytes
		ev.TargetBytes = &v
	}
	if meta.HasElapsed && meta.ElapsedMS >= 0 {
		v := meta.ElapsedMS
		ev.ElapsedMS = &v
	}
	ev.Summary = ExplainEvent(ev)
	return ev
}

// RecordAndNotifyDetailed records a structured sanitized audit entry and optionally dispatches a minimal desktop toast.
func (e *Engine) RecordAndNotifyDetailed(harness, event, decision, cwd, tool string, findings []Finding, fallbackRule string, meta EventMeta) {
	if e == nil || e.Cfg == nil {
		return
	}
	now := time.Now().UTC()
	ws := sanitizeWorkspaceLabel(cwd)
	rules, _ := sanitizeRulesAndFPs(findings, fallbackRule)

	repeatCount, urgency, shouldSend := e.updateNotifyState(harness, ws, rules[0], now)
	ev := buildAuditEvent(harness, event, decision, cwd, tool, findings, fallbackRule, meta, false, repeatCount, urgency, now)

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

	e.dispatchNotification(DesktopNotification{
		ID:           ev.ID,
		Timestamp:    ev.Timestamp,
		Harness:      ev.Harness,
		Event:        ev.Event,
		Decision:     ev.Decision,
		Workspace:    ev.Workspace,
		Tool:         ev.Tool,
		Rules:        ev.Rules,
		Fingerprints: ev.Fingerprints,
		ReasonCode:   ev.ReasonCode,
		Urgency:      ev.Urgency,
		RepeatCount:  ev.RepeatCount,
		WindowID:     ev.WindowID,
		Title:        ev.Title,
		Body:         ev.Body,
	})
}

// RecordAuditEvent appends an audit-only record (e.g. interactive prompt block) directly to
// events.jsonl without updating notification escalation state or dispatching desktop toasts.
func (e *Engine) RecordAuditEvent(harness, event, decision, cwd, tool string, findings []Finding, fallbackRule string, meta EventMeta) {
	if e == nil || e.Cfg == nil {
		return
	}
	ev := buildAuditEvent(harness, event, decision, cwd, tool, findings, fallbackRule, meta, true, 1, "normal", time.Now().UTC())
	e.appendEventLog(ev)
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

func (e *Engine) dispatchNotification(ev DesktopNotification) {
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
