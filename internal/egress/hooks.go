package egress

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// isHookDisabled returns true when the operator explicitly launched a coding harness
// with EGRESS_GUARD_DISABLED=1 in the parent harness environment. Intentionally NOT
// honored by git-hook so an agent running shell commands cannot bypass Git hooks.
func isHookDisabled() bool {
	return os.Getenv("EGRESS_GUARD_DISABLED") == "1"
}

// SessionQuarantineRecord marks a harness session (Antigravity conversationId or
// Claude Code session_id) whose unsent trajectory retains a previously blocked prompt
// or sensitive tool output that would flush to the cloud LLM on a later clean turn.
// Never stores raw secret values — only rule summaries and metadata.
type SessionQuarantineRecord struct {
	Harness    string   `json:"harness"`
	SessionID  string   `json:"session_id"`
	Reason     string   `json:"reason,omitempty"` // "prompt_block" | "tool_output" | "transcript_history"
	Tool       string   `json:"tool,omitempty"`
	RuleIDs    []string `json:"rule_ids,omitempty"`
	Workspace  string   `json:"workspace,omitempty"`
	CWD        string   `json:"cwd,omitempty"`
	WindowID   string   `json:"window_id,omitempty"`
	WindowKind string   `json:"window_kind,omitempty"` // "x11"
	BlockedAt  string   `json:"blocked_at"`
	Rules      string   `json:"rules"`
}

func (e *Engine) quarantineDir(harness string) string {
	switch harness {
	case "claude":
		return filepath.Join(e.Cfg.CacheDir, "claude-tainted")
	default:
		return filepath.Join(e.Cfg.CacheDir, "agy-tainted")
	}
}

func safeConversationFilename(conversationID string) string {
	id := strings.TrimSpace(conversationID)
	if id == "" {
		return ""
	}
	clean := true
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			clean = false
			break
		}
	}
	if clean && len(id) <= 80 {
		return id + ".json"
	}
	sum := sha256.Sum256([]byte(id))
	return "cid-" + hex.EncodeToString(sum[:16]) + ".json"
}

func (e *Engine) sessionQuarantinePath(harness, sessionID string) string {
	name := safeConversationFilename(sessionID)
	if name == "" {
		return ""
	}
	return filepath.Join(e.quarantineDir(harness), name)
}

func (e *Engine) isSessionQuarantined(harness, sessionID string) (*SessionQuarantineRecord, bool) {
	p := e.sessionQuarantinePath(harness, sessionID)
	if p == "" {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var rec SessionQuarantineRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return &SessionQuarantineRecord{
			Harness:   harness,
			SessionID: sessionID,
			Rules:     "earlier blocked content",
		}, true
	}
	if rec.Harness == "" {
		rec.Harness = harness
	}
	if rec.SessionID == "" {
		rec.SessionID = sessionID
	}
	return &rec, true
}

func (e *Engine) backfillQuarantineNav(harness, sessionID, cwd string) {
	rec, ok := e.isSessionQuarantined(harness, sessionID)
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
		if ws := sanitizeWorkspaceLabel(cwd); ws != "session" {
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
		if p := e.sessionQuarantinePath(harness, sessionID); p != "" {
			writeJSONAtomic(p, rec)
		}
	}
}

func (e *Engine) quarantineSession(harness, sessionID, rules string) {
	e.quarantineSessionDetailed(harness, sessionID, "transcript_history", "", rules, "")
}

func (e *Engine) quarantineSessionDetailed(harness, sessionID, reason, tool, rules, cwd string) {
	p := e.sessionQuarantinePath(harness, sessionID)
	if p == "" {
		return
	}
	if existing, ok := e.isSessionQuarantined(harness, sessionID); ok {
		changed := false
		if existing.WindowID == "" {
			if wid, wkind := currentWindowTarget(); wid != "" {
				existing.WindowID = wid
				existing.WindowKind = wkind
				changed = true
			}
		}
		if existing.Workspace == "" && strings.TrimSpace(cwd) != "" {
			if ws := sanitizeWorkspaceLabel(cwd); ws != "session" {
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
	rec := SessionQuarantineRecord{
		Harness:    harness,
		SessionID:  sessionID,
		Reason:     reason,
		Tool:       sanitizeToolLabel(tool),
		RuleIDs:    extractSafeRuleIDs(rules),
		Workspace:  ws,
		CWD:        sanitizeLocalCWD(cwd),
		WindowID:   wid,
		WindowKind: wkind,
		BlockedAt:  time.Now().UTC().Format(time.RFC3339),
		Rules:      cleanQuarantineRules(rules),
	}
	writeJSONAtomic(p, rec)
}

// ListQuarantinedSessions returns all quarantined Antigravity and Claude sessions.
func (e *Engine) ListQuarantinedSessions() ([]SessionQuarantineRecord, error) {
	var out []SessionQuarantineRecord
	for _, harness := range []string{"agy", "claude"} {
		dir := e.quarantineDir(harness)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			data, rerr := os.ReadFile(filepath.Join(dir, ent.Name()))
			if rerr != nil {
				continue
			}
			var rec SessionQuarantineRecord
			if json.Unmarshal(data, &rec) == nil {
				if rec.Harness == "" {
					rec.Harness = harness
				}
				out = append(out, rec)
			}
		}
	}
	return out, nil
}

// UnquarantineSession removes one or all quarantined Antigravity/Claude session markers.
func (e *Engine) UnquarantineSession(sessionID string, all bool) (int, error) {
	return e.UnquarantineSessionForHarness(sessionID, "", all)
}

// UnquarantineSessionForHarness removes quarantined markers optionally narrowed to one harness.
func (e *Engine) UnquarantineSessionForHarness(sessionID, harness string, all bool) (int, error) {
	removed := 0
	filterHarness := ""
	if strings.TrimSpace(harness) != "" {
		filterHarness = normalizeHarnessKey(harness)
	}
	for _, h := range []string{"agy", "claude"} {
		if filterHarness != "" && h != filterHarness {
			continue
		}
		if all {
			dir := e.quarantineDir(h)
			entries, err := os.ReadDir(dir)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return removed, err
			}
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				if os.Remove(filepath.Join(dir, ent.Name())) == nil {
					removed++
				}
			}
			continue
		}
		p := e.sessionQuarantinePath(h, sessionID)
		if p == "" {
			return 0, fmt.Errorf("empty session/conversation ID")
		}
		if err := os.Remove(p); err == nil {
			removed++
		} else if !os.IsNotExist(err) {
			return removed, err
		}
	}
	return removed, nil
}

// inspectUnsentClaudeTranscript scans trailing Claude Code transcript JSONL entries
// after the last assistant end_turn text message for unsent tool_result blocks that
// contain blocking secrets/PII (defense-in-depth if quarantine cache was cleared).
func (e *Engine) inspectUnsentClaudeTranscript(transcriptPath, cwd string) (bool, string) {
	tp := strings.TrimSpace(transcriptPath)
	if tp == "" {
		return false, ""
	}
	f, err := os.Open(tp)
	if err != nil {
		return false, ""
	}
	defer f.Close()

	var trailingToolResults []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var raw map[string]any
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		typ, _ := raw["type"].(string)
		msg, _ := raw["message"].(map[string]any)
		role := ""
		if msg != nil {
			role, _ = msg["role"].(string)
		}
		// An assistant message without tool_use marks a completed turn boundary.
		if typ == "assistant" || role == "assistant" {
			hasToolUse := false
			if msg != nil {
				if content, ok := msg["content"].([]any); ok {
					for _, blk := range content {
						if m, ok := blk.(map[string]any); ok && m["type"] == "tool_use" {
							hasToolUse = true
						}
					}
				}
			}
			if !hasToolUse {
				trailingToolResults = trailingToolResults[:0]
			}
			continue
		}
		if msg != nil {
			if content, ok := msg["content"].([]any); ok {
				for _, blk := range content {
					m, ok := blk.(map[string]any)
					if !ok || m["type"] != "tool_result" {
						continue
					}
					if text := stringifyAny(m["content"]); strings.TrimSpace(text) != "" {
						trailingToolResults = append(trailingToolResults, text)
					}
				}
			}
		}
	}
	for _, tr := range trailingToolResults {
		out, _, serr := e.evaluateTextPolicy(tr, cwd, "claude-tool-result-history", true)
		if serr != nil || out.decision == "allow" {
			continue
		}
		return true, summarizeRuleList(out.findings)
	}
	return false, ""
}

// inspectUnsentAgyTranscript checks Antigravity transcript JSONL steps occurring after
// the last PLANNER_RESPONSE so previously blocked USER_INPUT steps cannot flush to the
// cloud LLM on a subsequent clean message even if cache files were cleared.
func (e *Engine) inspectUnsentAgyTranscript(transcriptPath, cwd string) (bool, string) {
	tp := strings.TrimSpace(transcriptPath)
	if tp == "" {
		return false, ""
	}
	// Prefer transcript_full.jsonl alongside transcript.jsonl when available.
	fullPath := filepath.Join(filepath.Dir(tp), "transcript_full.jsonl")
	if st, err := os.Stat(fullPath); err == nil && !st.IsDir() {
		tp = fullPath
	}
	f, err := os.Open(tp)
	if err != nil {
		return false, ""
	}
	defer f.Close()

	type stepLine struct {
		Type    string `json:"type"`
		Content any    `json:"content"`
		Error   string `json:"error"`
	}

	var unsent []stepLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var st stepLine
		if json.Unmarshal([]byte(line), &st) != nil {
			continue
		}
		if st.Type == "PLANNER_RESPONSE" {
			unsent = unsent[:0]
			continue
		}
		unsent = append(unsent, st)
	}

	for _, st := range unsent {
		if st.Type == "ERROR_MESSAGE" && strings.Contains(st.Error, "Blocked by egress-guard:") {
			return true, "earlier blocked prompt in unsent transcript"
		}
		if st.Type == "USER_INPUT" && st.Content != nil {
			text := stringifyAny(st.Content)
			if strings.TrimSpace(text) == "" {
				continue
			}
			out, _, serr := e.evaluateTextPolicy(text, cwd, "user-prompt-history", true)
			if serr != nil || out.decision == "allow" {
				continue
			}
			return true, summarizeRuleList(out.findings)
		}
	}
	return false, ""
}

var (
	// Inline interpreter file/archive-open patterns (python -c, node -e, ruby -e, perl -e, php -r).
	reInlineCodeFileAccess   = regexp.MustCompile(`(?i)(?:open|read_text|read_bytes|readFileSync|readFile|File\.read|file_get_contents|Path|ZipFile|PdfReader|expanduser)\s*\(\s*['"]([^'"]+)['"]`)
	reInlinePyPathHomeJoin   = regexp.MustCompile(`(?:pathlib\.)?Path\.home\s*\(\s*\)((?:\s*/\s*(?:'[^'\r\n]+'|"[^"\r\n]+"))+)`)
	reInlinePathSlashSegs    = regexp.MustCompile(`^\s*\)((?:\s*/\s*(?:'[^'\r\n]+'|"[^"\r\n]+"))+)`)
	reInlinePathExistsSuffix = regexp.MustCompile(`^\s*\)\s*\.\s*exists\s*\(\s*\)`)
	reInlineDotExistsSuffix  = regexp.MustCompile(`^\s*\)?\s*\.\s*exists\s*\(\s*\)`)
	reInlineQuotedLiteral    = regexp.MustCompile(`'([^'\r\n]+)'|"([^"\r\n]+)"`)

	reStdoutPseudoPath = regexp.MustCompile(`^(?:-|/(?:dev/(?:stdout|stderr|tty|fd/\d+)|proc/[^/]+/fd/\d+))$`)

	protectedKeyGenDirs = []string{
		"/.ssh/", "/.aws/", "/.kube/", "/.gnupg/", "/.docker/",
		"/.config/", "/.pi/", "/.bitcoin/", "/.electrum/", "/.ethereum/", "/.solana/",
		"/etc/ssl/", "/etc/pki/", "/etc/letsencrypt/",
	}
)

func isStdoutPseudoPath(raw string) bool {
	return reStdoutPseudoPath.MatchString(strings.TrimSpace(raw))
}

// canSkipKeyGenOutput validates that a write-only key/cert generation destination
// is a concrete, non-stdout file outside protected credential directories and guard state.
func (e *Engine) canSkipKeyGenOutput(cwd, cmd, raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isStdoutPseudoPath(trimmed) || strings.ContainsAny(trimmed, "*?[") {
		return false
	}
	if e.isGuardStatePath(cwd, trimmed) {
		return false
	}
	resolved := resolveHookPath(cwd, trimmed)
	for _, candidate := range []string{trimmed, resolved} {
		norm := "/" + strings.TrimPrefix(strings.ToLower(filepath.ToSlash(filepath.Clean(candidate))), "/")
		for _, dir := range protectedKeyGenDirs {
			if strings.Contains(norm, dir) {
				return false
			}
		}
	}
	matched, ruleID, _ := IsSensitiveFilePath(resolved, e.Cfg.Policy.ExtraSensitiveFileGlobs)
	if !matched || ruleID == "file.key-material" {
		return true
	}
	if cmd == "ssh-keygen" && ruleID == "file.sensitive" {
		switch strings.ToLower(filepath.Base(resolved)) {
		case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
			return true
		}
	}
	return false
}

func joinInlineQuotedSegments(base, segs string) string {
	parts := []string{strings.TrimRight(base, "/")}
	for _, m := range reInlineQuotedLiteral.FindAllStringSubmatch(segs, -1) {
		seg := m[1]
		if seg == "" {
			seg = m[2]
		}
		seg = strings.TrimLeft(seg, "/")
		if seg != "" {
			parts = append(parts, seg)
		}
	}
	return strings.Join(parts, "/")
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// inlineReadPaths extracts concrete file operands from inline interpreter code
// (python -c, node -e, ruby -e, perl -e, php -r), exempting literal Python
// Path('<path>').exists() and Path.home() / '<path>' .exists() checks while
// preserving actual reads and guard-state paths.
func (e *Engine) inlineReadPaths(cwd, code string) []string {
	var out []string
	for _, idx := range reInlineCodeFileAccess.FindAllStringSubmatchIndex(code, -1) {
		if len(idx) < 4 {
			continue
		}
		fullStart, fullEnd := idx[0], idx[1]
		pathStart, pathEnd := idx[2], idx[3]
		path := code[pathStart:pathEnd]
		paren := strings.IndexByte(code[fullStart:pathStart], '(')
		fn := ""
		if paren >= 0 {
			fn = strings.TrimSpace(code[fullStart : fullStart+paren])
		}
		before := code[:fullStart]
		trimmed := strings.TrimSuffix(before, "pathlib.")
		isPyPath := fn == "Path" && (trimmed == "" || (!isIdentByte(trimmed[len(trimmed)-1]) && trimmed[len(trimmed)-1] != '.'))
		tail := code[fullEnd:]
		joined := false
		if isPyPath && pathStart > 0 && pathEnd < len(code) && code[pathStart-1] == code[pathEnd] {
			if sm := reInlinePathSlashSegs.FindStringSubmatchIndex(tail); len(sm) >= 4 {
				path = joinInlineQuotedSegments(path, tail[sm[2]:sm[3]])
				tail = tail[sm[1]:]
				joined = true
			}
			existsOnly := (!joined && reInlinePathExistsSuffix.MatchString(tail)) || (joined && reInlineDotExistsSuffix.MatchString(tail))
			if existsOnly && !e.isGuardStatePath(cwd, path) {
				continue
			}
		}
		out = append(out, path)
	}
	for _, idx := range reInlinePyPathHomeJoin.FindAllStringSubmatchIndex(code, -1) {
		if len(idx) < 4 {
			continue
		}
		fullStart, fullEnd := idx[0], idx[1]
		if fullStart > 0 && (isIdentByte(code[fullStart-1]) || code[fullStart-1] == '.') {
			continue
		}
		path := joinInlineQuotedSegments("~", code[idx[2]:idx[3]])
		if reInlineDotExistsSuffix.MatchString(code[fullEnd:]) && !e.isGuardStatePath(cwd, path) {
			continue
		}
		out = append(out, path)
	}
	return out
}

func (e *Engine) inlineCodeTargetsGuardState(cwd, code string) bool {
	for _, m := range reInlineQuotedLiteral.FindAllStringSubmatch(code, -1) {
		lit := m[1]
		if lit == "" {
			lit = m[2]
		}
		if e.isGuardStatePath(cwd, lit) {
			return true
		}
	}
	return false
}

type inspectDiag struct {
	blockMeta      EventMeta
	hasBlockMeta   bool
	incompleteMeta EventMeta
	hasIncompMeta  bool
}

func (d *inspectDiag) recordBlock(cmdBase, targetExt string, targetBytes int64, hasBytes bool) {
	if d == nil || d.hasBlockMeta {
		return
	}
	d.hasBlockMeta = true
	d.blockMeta = EventMeta{
		ReasonCode:  ReasonPolicyBlock,
		CmdBase:     cmdBase,
		TargetExt:   targetExt,
		TargetBytes: targetBytes,
		HasBytes:    hasBytes,
	}
}

func (d *inspectDiag) recordIncomplete(reasonCode, cmdBase, targetExt string, targetBytes int64, hasBytes bool) {
	if d == nil || d.hasIncompMeta {
		return
	}
	d.hasIncompMeta = true
	d.incompleteMeta = EventMeta{
		ReasonCode:  reasonCode,
		CmdBase:     cmdBase,
		TargetExt:   targetExt,
		TargetBytes: targetBytes,
		HasBytes:    hasBytes,
	}
}

func expandUserPath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func isEditStyleTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "edit_file", "edit", "multi_edit", "multiedit", "replace", "replace_file_content", "multi_replace_file_content":
		return true
	}
	return false
}

const hookInspectTimeout = 3500 * time.Millisecond

func isReadStyleTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "read_file", "read", "readfile", "read_many_files", "read_text_file", "view_file", "view_file_outline", "view_code_item", "get_file", "view_image":
		return true
	}
	return false
}

func isContainerReadingCmd(cmdBase string) bool {
	switch cmdBase {
	case "pdftotext", "pdfinfo", "unzip", "zipinfo", "zcat", "gzcat", "gunzip", "gzip", "tar", "strings", "cat", "head", "tail", "less", "more", "dd", "base64", "xxd", "od", "hexdump", "awk", "sed", "jq":
		return true
	}
	return false
}

// isPythonArchiveModule returns true when python/python3 runs `-m zipfile` or `-m tarfile`
// in an extracting/creating mode (skipping metadata-only `-l` listings).
func isPythonArchiveModule(cmdBase string, args []string) bool {
	if cmdBase != "python" && cmdBase != "python3" {
		return false
	}
	isMod := false
	isListOnly := false
	for i := 0; i < len(args); i++ {
		if args[i] == "-m" && i+1 < len(args) {
			mod := strings.ToLower(strings.TrimSpace(args[i+1]))
			if mod == "zipfile" || mod == "tarfile" {
				isMod = true
				for j := i + 2; j < len(args); j++ {
					if args[j] == "-l" || args[j] == "--list" {
						isListOnly = true
					} else if args[j] == "-e" || args[j] == "--extract" || args[j] == "-c" || args[j] == "--create" {
						return true
					}
				}
				return !isListOnly
			}
		}
	}
	return isMod
}

// parseArchiveCmd classifies archive CLI invocations so list/test-only commands
// (zipinfo, unzip -l/-v/-t/-Z, tar -t/--list) skip content decompression, and
// targeted extractions (unzip -p a.zip README.md, tar -xOf a.tar README.md)
// inspect only the requested concrete members. Falls back to full-archive scan
// on wildcards, exclude lists, or unrecognized flags.
func parseArchiveCmd(cmdBase string, args []string) (skipContent bool, archiveIdx int, members []string) {
	switch cmdBase {
	case "zipinfo":
		return true, -1, nil

	case "unzip":
		hasListOrTest := false
		hasExtract := false
		hasExclude := false
		hasCaseInsensitive := false
		archiveIdx = -1
		sawDashDash := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if !sawDashDash && a == "--" {
				sawDashDash = true
				continue
			}
			if !sawDashDash && a == "-x" {
				hasExclude = true
				break
			}
			if !sawDashDash && strings.HasPrefix(a, "-") && len(a) > 1 {
				if strings.HasPrefix(a, "--") {
					continue
				}
				for j := 1; j < len(a); j++ {
					switch a[j] {
					case 'd', 'P', 'O', 'I':
						if j == len(a)-1 {
							i++ // value is in the next arg
						}
						j = len(a) // remainder of token (if any) is the flag value
					case 'p', 'c':
						hasExtract = true
					case 'l', 'v', 't', 'Z':
						hasListOrTest = true
					case 'C':
						hasCaseInsensitive = true
					}
				}
				continue
			}
			if archiveIdx < 0 {
				archiveIdx = i
			} else {
				members = append(members, a)
			}
		}
		if hasListOrTest && !hasExtract {
			return true, -1, nil
		}
		if archiveIdx < 0 || len(members) == 0 || hasExclude || hasCaseInsensitive {
			return false, archiveIdx, nil
		}
		for _, m := range members {
			if m == "" || strings.HasPrefix(m, "-") || strings.ContainsAny(m, "*?[\\") {
				return false, archiveIdx, nil
			}
		}
		return false, archiveIdx, members

	case "tar":
		hasList := false
		hasExtract := false
		unsafeFilter := false
		archiveIdx = -1
		sawDashDash := false
		isTarBSDCluster := func(s string) bool {
			if len(s) == 0 || strings.ContainsAny(s, "/.=") {
				return false
			}
			for j := 0; j < len(s); j++ {
				c := s[j]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
					return false
				}
			}
			return true
		}
		parseShortCluster := func(cluster string, i *int) {
			for j := 0; j < len(cluster); j++ {
				switch cluster[j] {
				case 't':
					hasList = true
				case 'x', 'O':
					hasExtract = true
				case 'f':
					if j == len(cluster)-1 && *i+1 < len(args) {
						archiveIdx = *i + 1
						*i++
					} else {
						// Attached value (e.g. -farchive.tar): fall back conservatively.
						archiveIdx = -1
						unsafeFilter = true
					}
					return
				case 'T', 'X':
					unsafeFilter = true
					if j == len(cluster)-1 {
						*i++
					}
					return
				case 'C', 'I', 'b', 'V', 'g', 'L', 'K', 'N', 'H':
					if j == len(cluster)-1 {
						*i++
					}
					return
				}
			}
		}
		for i := 0; i < len(args); i++ {
			a := args[i]
			if i == 0 && !strings.HasPrefix(a, "-") && len(args) >= 2 && isTarBSDCluster(a) {
				parseShortCluster(a, &i)
				continue
			}
			if !sawDashDash && a == "--" {
				sawDashDash = true
				continue
			}
			if !sawDashDash && strings.HasPrefix(a, "--") {
				switch {
				case a == "--list":
					hasList = true
				case a == "--extract" || a == "--get" || a == "--to-stdout" || a == "--to-command" || strings.HasPrefix(a, "--to-command="):
					hasExtract = true
				case a == "--file":
					if i+1 < len(args) {
						archiveIdx = i + 1
						i++
					}
				case strings.HasPrefix(a, "--file="):
					archiveIdx = i
				case a == "--directory":
					i++
				case strings.HasPrefix(a, "--directory="):
				case a == "--gzip" || a == "--gunzip" || a == "--ungzip" || a == "--bzip2" || a == "--xz" || a == "--zstd" ||
					a == "--verbose" || a == "--preserve-permissions" || a == "--same-owner" || a == "--no-same-owner" || a == "--keep-old-files":
				default:
					unsafeFilter = true
				}
				continue
			}
			if !sawDashDash && strings.HasPrefix(a, "-") && len(a) > 1 {
				parseShortCluster(a[1:], &i)
				continue
			}
			members = append(members, a)
		}
		if hasList && !hasExtract {
			return true, -1, nil
		}
		if !hasExtract || archiveIdx < 0 || len(members) == 0 || unsafeFilter {
			return false, -1, nil
		}
		for _, m := range members {
			if m == "" || strings.HasPrefix(m, "-") || strings.ContainsAny(m, "*?[\\") {
				return false, archiveIdx, nil
			}
		}
		return false, archiveIdx, members

	default:
		return false, -1, nil
	}
}

func containerDedupKey(canonicalPath string, members []string) string {
	norm := normalizeArchiveMembers(members)
	if len(norm) == 0 {
		return canonicalPath + "\x00*"
	}
	slices.Sort(norm)
	return canonicalPath + "\x00" + strings.Join(norm, "\x00")
}

// inspectContainerOrMediaFile runs a bounded container, document, or image inspection during PreToolUse.
// Go owns all file access: resolves canonical target via EvalSymlinks (preventing workspace->Downloads
// symlink escapes), verifies regular file and 16 MiB cap on the opened fd, and propagates the single
// hook-level deadline ctx.
func (e *Engine) inspectContainerOrMediaFile(ctx context.Context, cwd, cmdBase, resolved string, checkMagic bool, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	e.inspectContainerOrMediaFileMembers(ctx, cwd, cmdBase, resolved, checkMagic, nil, dedup, blocked, incomplete, incompleteReason, diag)
}

func (e *Engine) inspectContainerOrMediaFileMembers(ctx context.Context, cwd, cmdBase, resolved string, checkMagic bool, archiveMembers []string, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	isContExt := isContainerFileExt(resolved)
	isImgExt := isImageFileExt(resolved)
	if !isContExt && !isImgExt && !checkMagic {
		return
	}
	diskPath := expandUserPath(resolved)
	// Resolve canonical path so symlinks out of workspace into ~/Downloads are subject to sensitive_media_dirs.
	canonicalPath := diskPath
	if evalPath, err := filepath.EvalSymlinks(diskPath); err == nil {
		canonicalPath = evalPath
	}
	// Re-check path policy against canonical target in case a benignly named symlink targets a credential file.
	if canonicalPath != diskPath {
		if pf := e.ScanPathOnly(cwd, canonicalPath, "", ProfileCloudSession); len(pf) > 0 {
			*blocked = append(*blocked, pf...)
			diag.recordBlock(cmdBase, sanitizeTargetExt(canonicalPath), 0, false)
			return
		}
	}

	fullKey := containerDedupKey(canonicalPath, nil)
	cacheKey := containerDedupKey(canonicalPath, archiveMembers)
	applyCached := func(entry containerCacheEntry) {
		if len(entry.blocked) > 0 {
			*blocked = append(*blocked, entry.blocked...)
			diag.recordBlock(cmdBase, entry.targetExt, entry.targetBytes, entry.hasBytes)
		}
		if entry.incomplete {
			*incomplete = true
			if *incompleteReason == "" {
				*incompleteReason = entry.incompleteReason
			}
			diag.recordIncomplete(entry.reasonCode, cmdBase, entry.targetExt, entry.targetBytes, entry.hasBytes)
		}
	}
	if cached, ok := dedup.getContainer(fullKey); ok {
		applyCached(cached)
		return
	}
	if cacheKey != fullKey {
		if cached, ok := dedup.getContainer(cacheKey); ok {
			applyCached(cached)
			return
		}
	}

	f, err := os.Open(canonicalPath)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return
	}

	var head [512]byte
	n, _ := f.Read(head[:])
	contKind := detectContainerKind(head[:n])
	imgKind := detectImageKind(head[:n])
	if !isContExt && !isImgExt && contKind == "" && imgKind == "" {
		return
	}
	if _, serr := f.Seek(0, 0); serr != nil {
		return
	}

	ext := sanitizeTargetExt(resolved)
	if ext == "" {
		ext = sanitizeTargetExt(canonicalPath)
	}
	fileSize := info.Size()

	inSensitiveDir := e.isCanonicalInSensitiveMediaDir(canonicalPath)
	if fileSize > maxContainerExpandedSize {
		reason := "Blocked by egress-guard: document/media file exceeds 16 MiB pre-read inspection cap."
		*incomplete = true
		*incompleteReason = reason
		diag.recordIncomplete(ReasonContainerSizeCap, cmdBase, ext, fileSize, true)
		dedup.putContainer(cacheKey, containerCacheEntry{
			incomplete:       true,
			incompleteReason: reason,
			reasonCode:       ReasonContainerSizeCap,
			targetExt:        ext,
			targetBytes:      fileSize,
			hasBytes:         true,
		})
		return
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxContainerExpandedSize+1))
	if rerr != nil || int64(len(data)) > maxContainerExpandedSize {
		reason := "Blocked by egress-guard: unreadable or oversized document/media file during pre-read inspection."
		*incomplete = true
		*incompleteReason = reason
		diag.recordIncomplete(ReasonContainerReadError, cmdBase, ext, fileSize, true)
		dedup.putContainer(cacheKey, containerCacheEntry{
			incomplete:       true,
			incompleteReason: reason,
			reasonCode:       ReasonContainerReadError,
			targetExt:        ext,
			targetBytes:      fileSize,
			hasBytes:         true,
		})
		return
	}

	if ctx.Err() != nil {
		*incomplete = true
		*incompleteReason = "Incomplete document/media inspection: hook deadline exceeded."
		diag.recordIncomplete(ReasonHookDeadlineExceeded, cmdBase, ext, fileSize, true)
		return
	}

	cres, serr := e.ScanContent(ctx, data, cwd, resolved, "", ScanOptions{
		Profile:        ProfileCloudSession,
		RepoRoot:       cwd,
		ScanMedia:      true,
		RequireMedia:   inSensitiveDir,
		MediaImageCap:  6,
		OCRPDFPages:    0,
		ArchiveMembers: archiveMembers,
		MediaDedup:     dedup,
	})
	if serr != nil {
		reason := "Blocked by egress-guard: document/media inspection failed."
		*incomplete = true
		*incompleteReason = reason
		diag.recordIncomplete(ReasonContainerReadError, cmdBase, ext, fileSize, true)
		return
	}
	entry := containerCacheEntry{
		targetExt:   ext,
		targetBytes: fileSize,
		hasBytes:    true,
	}
	for _, x := range cres.Findings {
		if x.Action == ActionBlock && !x.Advisory {
			entry.blocked = append(entry.blocked, x)
			*blocked = append(*blocked, x)
			diag.recordBlock(cmdBase, ext, fileSize, true)
		}
	}
	if cres.Incomplete {
		entry.incomplete = true
		*incomplete = true
		rc := cres.ReasonCode
		if rc == "" && ctx.Err() != nil {
			rc = ReasonHookDeadlineExceeded
		}
		if rc == "" {
			rc = ReasonContainerReadError
		}
		entry.reasonCode = rc
		diag.recordIncomplete(rc, cmdBase, ext, fileSize, true)
		if len(cres.Warnings) > 0 {
			entry.incompleteReason = "Incomplete document/media inspection: " + cres.Warnings[0]
		} else {
			entry.incompleteReason = "Incomplete document/media inspection; explicit confirmation required."
		}
		*incompleteReason = entry.incompleteReason
	}
	if ctx.Err() == nil {
		dedup.putContainer(cacheKey, entry)
	}
}

func resolveHookPath(cwd, raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "$HOME/") || strings.HasPrefix(p, "${HOME}/") {
		p = strings.TrimPrefix(p, "${HOME}")
		p = strings.TrimPrefix(p, "$HOME")
		if strings.HasPrefix(p, "/") {
			return "~" + p
		}
		return p
	}
	if !filepath.IsAbs(p) && cwd != "" {
		return filepath.Join(cwd, p)
	}
	return filepath.Clean(p)
}

func summarizeRuleList(findings []Finding) string {
	var rules []string
	seen := map[string]bool{}
	for _, f := range findings {
		if f.Action != ActionBlock || f.Advisory {
			continue
		}
		key := fmt.Sprintf("%s (%s)", f.RuleID, f.Fingerprint)
		if !seen[key] {
			seen[key] = true
			rules = append(rules, key)
		}
	}
	if len(rules) == 0 {
		return "egress policy block"
	}
	if len(rules) > 4 {
		return fmt.Sprintf("%s (+%d more)", strings.Join(rules[:4], ", "), len(rules)-4)
	}
	return strings.Join(rules, ", ")
}

func cleanQuarantineRules(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "Blocked by egress-guard: ")
	if s == "" {
		return "earlier blocked content"
	}
	return s
}

func summarizeFindings(findings []Finding) string {
	list := summarizeRuleList(findings)
	if list == "egress policy block" {
		return list
	}
	return "Blocked by egress-guard: " + list
}

// expandSimpleBraces expands bounded bash brace expressions like `.e{n,}v` -> [".env", ".ev"]
// (max 16 expansions to prevent brace-bomb amplification). Reports complete=false when
// expansion was truncated at the cap or encountered unsupported brace syntax (e.g. `{a..z}`).
func expandSimpleBraces(s string) ([]string, bool) {
	open := strings.IndexByte(s, '{')
	if open < 0 {
		return []string{s}, true
	}
	closeIdx := strings.IndexByte(s[open+1:], '}')
	if closeIdx < 0 {
		return []string{s}, false
	}
	closePos := open + 1 + closeIdx
	inner := s[open+1 : closePos]
	if !strings.Contains(inner, ",") {
		if strings.Contains(inner, "..") {
			return []string{s}, false
		}
		return []string{s}, true
	}
	prefix := s[:open]
	suffix := s[closePos+1:]
	parts := strings.Split(inner, ",")
	out := make([]string, 0, min(len(parts), 16))
	complete := true
	for _, p := range parts {
		if len(out) >= 16 {
			complete = false
			break
		}
		cand := prefix + p + suffix
		if strings.Contains(cand, "{") {
			subList, subComplete := expandSimpleBraces(cand)
			if !subComplete {
				complete = false
			}
			for _, sub := range subList {
				if len(out) >= 16 {
					complete = false
					break
				}
				out = append(out, sub)
			}
		} else {
			out = append(out, cand)
		}
	}
	return out, complete
}

// evalShellWord reconstructs an unquoted shell word (evaluating quotes like `.e""nv` -> `.env`,
// preserving variable names like `$HOME`, and surfacing literal words inside command substitutions
// such as `cat $(echo .env)`).
func evalShellWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	var walkParts func(parts []syntax.WordPart)
	walkParts = func(parts []syntax.WordPart) {
		for _, p := range parts {
			switch x := p.(type) {
			case *syntax.Lit:
				b.WriteString(x.Value)
			case *syntax.SglQuoted:
				b.WriteString(x.Value)
			case *syntax.DblQuoted:
				walkParts(x.Parts)
			case *syntax.ParamExp:
				if x.Param != nil {
					b.WriteString("$" + x.Param.Value)
				}
			case *syntax.CmdSubst:
				syntax.Walk(x, func(sub syntax.Node) bool {
					call, ok := sub.(*syntax.CallExpr)
					if !ok || len(call.Args) < 2 {
						return true
					}
					c0 := strings.ToLower(filepath.Base(evalShellWord(call.Args[0])))
					if c0 == "echo" || c0 == "printf" {
						startIdx := 1
						if c0 == "printf" && len(call.Args) >= 3 && strings.Contains(evalShellWord(call.Args[1]), "%") {
							startIdx = 2
						}
						for _, a := range call.Args[startIdx:] {
							wStr := evalShellWord(a)
							if !strings.HasPrefix(wStr, "-") {
								b.WriteString(wStr)
							}
						}
					}
					return true
				})
			}
		}
	}
	walkParts(w.Parts)
	return b.String()
}

// Only called after a protected basename or directory has matched.
// Ordinary wildcard collisions still require a concrete entry.
func isExplicitSensitiveGlob(base string, extra []string) bool {
	if base == "*" || base == "**" || strings.HasPrefix(base, ".") || !strings.Contains(base, "*") {
		return true
	}
	literal := strings.TrimRight(base, "*")
	protected, _, _ := IsSensitiveFilePath(literal, extra)
	return protected
}

func matchesSensitiveGlob(arg string, extraGlobs []string) (bool, string) {
	if !strings.ContainsAny(arg, "*?[") {
		return false, ""
	}
	dir := filepath.ToSlash(filepath.Dir(arg))
	basePat := strings.ToLower(filepath.Base(arg))
	if basePat == "*" || basePat == "**" {
		normDir := "/" + strings.TrimPrefix(strings.ToLower(dir), "/") + "/"
		if strings.Contains(normDir, "/.ssh/") || strings.Contains(normDir, "/.aws/") ||
			strings.Contains(normDir, "/.kube/") || strings.Contains(normDir, "/.gnupg/") ||
			strings.Contains(normDir, "/.docker/") || strings.Contains(normDir, "/.config/gh/") ||
			strings.Contains(normDir, "/.config/egress-guard/") {
			return true, "Sensitive credential directory glob"
		}
		return false, ""
	}
	for _, probe := range SensitiveGlobProbes() {
		if ok, _ := filepath.Match(basePat, probe); ok {
			return true, "Shell glob matches protected credential file (" + probe + ")"
		}
	}
	for _, g := range extraGlobs {
		if ok, _ := filepath.Match(basePat, strings.ToLower(g)); ok {
			return true, "Shell glob matches policy sensitive file"
		}
	}
	return false, ""
}

// A basename probe can match a hypothetical credential (e.g. *app* matches
// application_default_credentials.json). Expand the glob against the concrete
// directory when bounded and unambiguous; returns (matches, resolvedCleanly) so
// callers can distinguish an empty benign directory from symlink escapes or errors.
func concreteGlobMatches(ctx context.Context, cwd, arg string) ([]string, bool) {
	first := strings.IndexAny(arg, "*?[")
	if first < 0 || strings.ContainsAny(arg, "$\\") || strings.Contains(arg, "../") ||
		strings.Contains(arg, "**") {
		return nil, false
	}
	// Resolve only the literal prefix. Walk wildcard directories one component
	// at a time so public/*/*.json shares the same budget as a single glob.
	dir, _ := filepath.Split(arg[:first])
	patterns := strings.Split(filepath.Clean(arg[len(dir):]), "/")
	parent := filepath.Clean(expandUserPath(dir))
	relative := !filepath.IsAbs(parent)
	if relative {
		if !filepath.IsAbs(cwd) || strings.HasPrefix(arg, "~") {
			return nil, false
		}
		// The workspace itself may be an alias. Don't follow additional
		// symlinks in a relative glob's directory below that workspace.
		root, err := filepath.EvalSymlinks(cwd)
		if err != nil {
			return nil, false
		}
		parent = filepath.Join(root, parent)
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil || (relative && real != parent) {
		return nil, false
	}
	if relative {
		parent = filepath.Join(cwd, dir)
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return nil, false
	}
	// A search can read a matched directory recursively. Share one entry
	// budget across the parent and every matched subtree.
	remaining := 4096
	type globDir struct {
		path     string
		patterns []string
	}
	dirs := []globDir{{patterns: patterns}}
	var matches []string
	for len(dirs) > 0 {
		if ctx.Err() != nil {
			return nil, false
		}
		sub := dirs[0]
		dirs = dirs[1:]
		f, err := os.Open(filepath.Join(real, sub.path))
		if err != nil {
			return nil, false
		}
		entries, err := f.ReadDir(remaining + 1)
		f.Close()
		if (err != nil && err != io.EOF) || len(entries) > remaining {
			return nil, false
		}
		remaining -= len(entries)
		for _, entry := range entries {
			rest := sub.patterns
			if len(rest) > 0 {
				if ok, err := filepath.Match(rest[0], entry.Name()); err != nil {
					return nil, false
				} else if !ok {
					continue
				}
				rest = rest[1:]
			}
			rel := filepath.Join(sub.path, entry.Name())
			if entry.IsDir() {
				dirs = append(dirs, globDir{rel, rest})
			} else if !entry.Type().IsRegular() {
				return nil, false
			}
			if len(rest) > 0 {
				continue
			}
			// Apply path policy to both the alias and its target.
			if real != parent {
				matches = append(matches, filepath.Join(real, rel))
			}
			matches = append(matches, filepath.Join(parent, rel))
		}
	}
	return matches, true
}

func isURLString(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "ftp://") || strings.HasPrefix(low, "ssh://") ||
		strings.HasPrefix(low, "git://")
}

func isMetadataOnlyShellCmd(cmdBase string, args []string, pipedToXargs bool) bool {
	switch cmdBase {
	case "ls", "dir", "vdir", "stat", "file", "wc", "du", "basename", "dirname", "realpath", "readlink", "test", "[", "[[", "zipinfo":
		return true
	case "find":
		return !pipedToXargs && !findInvokesCommand(args)
	case "git":
		return !pipedToXargs && isGitCheckIgnore(args)
	}
	return false
}

// collectPipedOrSubstNodes marks CallExprs whose stdout feeds a pipe or substitution
// (command or process substitution) in a single linear AST pass, so metadata-only
// exemptions do not hide paths piped outward or to readers.
func collectPipedOrSubstNodes(root syntax.Node) map[*syntax.CallExpr]bool {
	out := map[*syntax.CallExpr]bool{}
	var walk func(n syntax.Node, sink bool)
	walk = func(n syntax.Node, sink bool) {
		if n == nil {
			return
		}
		syntax.Walk(n, func(sub syntax.Node) bool {
			if sub == nil {
				return false
			}
			switch s := sub.(type) {
			case *syntax.CallExpr:
				if sink {
					out[s] = true
				}
			case *syntax.BinaryCmd:
				if !sink && (s.Op == syntax.Pipe || s.Op == syntax.PipeAll) {
					walk(s.X, true)
					walk(s.Y, false)
					return false
				}
			case *syntax.CmdSubst, *syntax.ProcSubst:
				if !sink {
					walk(s, true)
					return false
				}
			}
			return true
		})
	}
	walk(root, false)
	return out
}

// collectXargsUpstreamNodes marks every CallExpr sitting in the left-hand side of a
// pipeline whose right-hand side invokes xargs or parallel.
func collectXargsUpstreamNodes(root syntax.Node) map[*syntax.CallExpr]bool {
	out := map[*syntax.CallExpr]bool{}
	syntax.Walk(root, func(node syntax.Node) bool {
		bc, ok := node.(*syntax.BinaryCmd)
		if !ok || (bc.Op != syntax.Pipe && bc.Op != syntax.PipeAll) {
			return true
		}
		rhsHasXargs := false
		syntax.Walk(bc.Y, func(sub syntax.Node) bool {
			if ce, ok := sub.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				c0, _ := unwrapShellCommandWords(ce.Args)
				if c0 == "xargs" || c0 == "parallel" {
					rhsHasXargs = true
				}
			}
			return true
		})
		if rhsHasXargs {
			syntax.Walk(bc.X, func(sub syntax.Node) bool {
				if ce, ok := sub.(*syntax.CallExpr); ok {
					out[ce] = true
				}
				return true
			})
		}
		return true
	})
	return out
}

type shellReadMode uint8

const (
	shellReadPathOnly  shellReadMode = iota // concrete path & glob policy only
	shellReadContainer                      // concrete path, glob, and container/media pre-read
	shellReadUpload                         // concrete path, glob, and full upload content inspection
)

func (e *Engine) checkShellPath(ctx context.Context, cwd, cmdBase, path, location string, readMode shellReadMode, archiveMembers []string, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	if e.isGuardStatePath(cwd, path) {
		*blocked = append(*blocked, Finding{
			RuleID:      "shell.guard-tamper",
			Category:    "secret",
			Description: "Agent shell command may not access egress-guard state",
			Action:      ActionBlock,
			Profile:     ProfileCloudSession,
			Location:    location,
			Fingerprint: FingerprintValue("shell.guard-tamper", path),
			Redacted:    "<REDACTED:CMD>",
			Source:      "hook",
		})
		diag.recordBlock(cmdBase, sanitizeTargetExt(path), 0, false)
		return
	}
	if readMode == shellReadUpload {
		e.inspectUploadFile(ctx, cwd, cmdBase, path, dedup, blocked, incomplete, incompleteReason, diag)
		return
	}
	resolved := resolveHookPath(cwd, path)
	if resolved == "" {
		return
	}
	if pf := e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession); len(pf) > 0 {
		*blocked = append(*blocked, pf...)
		diag.recordBlock(cmdBase, sanitizeTargetExt(resolved), 0, false)
		return
	}
	if readMode == shellReadContainer {
		e.inspectContainerOrMediaFileMembers(ctx, cwd, cmdBase, resolved, true, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
	}
}

func (e *Engine) checkShellFileArg(ctx context.Context, cwd, cmdBase, rawArg, location string, readMode shellReadMode, expandGlob bool, archiveMembers []string, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	rawArg = strings.TrimSpace(rawArg)
	if rawArg == "" || isURLString(rawArg) {
		return
	}
	if eq := strings.IndexByte(rawArg, '='); eq > 0 && eq < len(rawArg)-1 {
		rhs := rawArg[eq+1:]
		if !isURLString(rhs) {
			rawArg = rhs
		}
	}
	beforeBlocked := len(*blocked)
	expandedList, bracesComplete := expandSimpleBraces(rawArg)
	if !bracesComplete {
		collapsed := collapseBracesToWildcard(rawArg)
		if sensitive, _ := matchesSensitiveGlob(collapsed, e.Cfg.Policy.ExtraSensitiveFileGlobs); sensitive || readMode == shellReadUpload {
			*incomplete = true
			if *incompleteReason == "" {
				*incompleteReason = "Could not resolve the shell wildcard within inspection limits."
			}
			diag.recordIncomplete(ReasonShellGlobUnresolved, cmdBase, sanitizeTargetExt(collapsed), 0, false)
			return
		}
	}
	for _, expanded := range expandedList {
		sensitive, desc := matchesSensitiveGlob(expanded, e.Cfg.Policy.ExtraSensitiveFileGlobs)
		uploadGlob := readMode == shellReadUpload && expandGlob && strings.ContainsAny(expanded, "*?[")
		if !sensitive && !uploadGlob {
			e.checkShellPath(ctx, cwd, cmdBase, expanded, location, readMode, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
			continue
		}
		var paths []string
		resolvedCleanly := false
		if expandGlob && bracesComplete && !strings.ContainsAny(expanded, "{}") && !(sensitive && filepath.Base(expanded) == "*") {
			paths, resolvedCleanly = concreteGlobMatches(ctx, cwd, expanded)
		}
		basePat := strings.ToLower(filepath.Base(expanded))
		explicit := sensitive && isExplicitSensitiveGlob(basePat, e.Cfg.Policy.ExtraSensitiveFileGlobs)
		if !resolvedCleanly || (explicit && len(paths) == 0 && strings.HasPrefix(basePat, ".")) {
			if explicit {
				*blocked = append(*blocked, Finding{
					RuleID:      "shell.sensitive-glob",
					Category:    "secret",
					Description: desc,
					Action:      ActionBlock,
					Profile:     ProfileCloudSession,
					Location:    location,
					Fingerprint: FingerprintValue("shell.sensitive-glob", expanded),
					Redacted:    "<REDACTED:CMD>",
					Source:      "hook",
				})
				diag.recordBlock(cmdBase, sanitizeTargetExt(expanded), 0, false)
			} else {
				*incomplete = true
				if *incompleteReason == "" {
					*incompleteReason = "Could not resolve the shell wildcard within inspection limits."
				}
				diag.recordIncomplete(ReasonShellGlobUnresolved, cmdBase, sanitizeTargetExt(expanded), 0, false)
			}
			return
		}
		for _, path := range paths {
			if ctx.Err() != nil {
				*incomplete = true
				if *incompleteReason == "" {
					*incompleteReason = "Incomplete shell glob inspection: hook deadline exceeded."
				}
				diag.recordIncomplete(ReasonShellGlobUnresolved, cmdBase, sanitizeTargetExt(expanded), 0, false)
				return
			}
			e.checkShellPath(ctx, cwd, cmdBase, path, location, readMode, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
			if len(*blocked) > beforeBlocked {
				return
			}
		}
	}
}

func collapseBracesToWildcard(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			if depth == 0 {
				sb.WriteByte('*')
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
			} else {
				sb.WriteByte('}')
			}
		default:
			if depth == 0 {
				sb.WriteByte(s[i])
			}
		}
	}
	return sb.String()
}

func nodeMayChangeDir(root syntax.Node) bool {
	if root == nil {
		return false
	}
	for node := range syntax.Preorder(root) {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			continue
		}
		cmd, _ := unwrapShellCommandWords(call.Args)
		switch cmd {
		case "cd", "pushd", "popd", "source", ".", "eval":
			return true
		}
	}
	return false
}

func progHasUnsafeDirState(prog *syntax.File) bool {
	if os.Getenv("CDPATH") != "" {
		return true
	}
	hasFunc := false
	hasDirChange := false
	for node := range syntax.Preorder(prog) {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			hasFunc = true
		case *syntax.Assign:
			if n.Name != nil && n.Name.Value == "CDPATH" {
				return true
			}
		case *syntax.CallExpr:
			cmd, _ := unwrapShellCommandWords(n.Args)
			switch cmd {
			case "cd", "pushd", "popd", "source", ".", "eval":
				hasDirChange = true
			}
		}
	}
	return hasFunc && hasDirChange
}

func staticCDLiteral(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[$`") {
				return "", false
			}
			sb.WriteString(p.Value)
		case *syntax.SglQuoted:
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, sub := range p.Parts {
				lit, ok := sub.(*syntax.Lit)
				if !ok {
					return "", false
				}
				sb.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return sb.String(), true
}

// resolveStaticCD computes the directory after a plain literal top-level `cd [target]`,
// failing closed on flags, dynamic targets, nonexistent directories, or `..` traversals
// where logical and physical paths diverge across a symlink.
func resolveStaticCD(curDir string, dirKnown bool, args []*syntax.Word) (string, bool) {
	if len(args) > 0 && args[0].Lit() == "--" {
		args = args[1:]
	}
	if len(args) > 1 {
		return "", false
	}
	var target string
	if len(args) == 0 {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", false
		}
		target = home
	} else {
		lit, ok := staticCDLiteral(args[0])
		if !ok || lit == "" || lit == "-" || strings.HasPrefix(lit, "-") {
			return "", false
		}
		if lit == "~" {
			home, err := os.UserHomeDir()
			if err != nil || !filepath.IsAbs(home) {
				return "", false
			}
			target = home
		} else if strings.HasPrefix(lit, "~/") {
			target = expandUserPath(lit)
		} else if strings.HasPrefix(lit, "~") {
			return "", false
		} else {
			target = lit
		}
	}

	var nextDir string
	if filepath.IsAbs(target) {
		nextDir = filepath.Clean(target)
	} else {
		if !dirKnown || !filepath.IsAbs(curDir) {
			return "", false
		}
		nextDir = filepath.Clean(filepath.Join(curDir, target))
	}

	if strings.Contains(filepath.ToSlash(target), "..") {
		physLogical, err1 := filepath.EvalSymlinks(nextDir)
		if err1 != nil {
			return "", false
		}
		physical := nextDir
		if !filepath.IsAbs(target) {
			physStart, err2 := filepath.EvalSymlinks(curDir)
			if err2 != nil {
				return "", false
			}
			physical = filepath.Clean(filepath.Join(physStart, target))
		}
		physPhysical, err3 := filepath.EvalSymlinks(physical)
		if err3 != nil || physLogical != physPhysical {
			return "", false
		}
	}

	info, err := os.Stat(nextDir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	return nextDir, true
}

// forEachSequentialUnit walks top-level `;` and `&&` statements in execution order,
// tracking only plain literal `cd` transitions and failing closed (`dirKnown=false`)
// on any loop, branch, subshell, function, dynamic `cd`, or `pushd`/`popd`/`source`/`eval`.
func forEachSequentialUnit(prog *syntax.File, startCWD string, trackCD bool, fn func(unit syntax.Node, unitCWD string, dirKnown bool)) {
	if !trackCD || progHasUnsafeDirState(prog) {
		fn(prog, startCWD, trackCD && !nodeMayChangeDir(prog))
		return
	}
	var units []*syntax.Stmt
	var flatten func(s *syntax.Stmt)
	flatten = func(s *syntax.Stmt) {
		if s == nil {
			return
		}
		if !s.Background && !s.Negated && !s.Coprocess && len(s.Redirs) == 0 {
			if bc, ok := s.Cmd.(*syntax.BinaryCmd); ok && bc.Op == syntax.AndStmt {
				flatten(bc.X)
				flatten(bc.Y)
				return
			}
		}
		units = append(units, s)
	}
	for _, st := range prog.Stmts {
		flatten(st)
	}

	curDir := startCWD
	dirKnown := filepath.IsAbs(startCWD)
	for _, unit := range units {
		if !unit.Background && !unit.Negated && !unit.Coprocess && len(unit.Redirs) == 0 {
			if call, ok := unit.Cmd.(*syntax.CallExpr); ok && len(call.Assigns) == 0 && len(call.Args) > 0 && call.Args[0].Lit() == "cd" {
				fn(unit, curDir, dirKnown)
				if next, ok := resolveStaticCD(curDir, dirKnown, call.Args[1:]); ok {
					curDir = next
					dirKnown = true
				} else {
					curDir = startCWD
					dirKnown = false
				}
				continue
			}
		}
		if nodeMayChangeDir(unit) {
			dirKnown = false
			curDir = startCWD
		}
		effectiveCWD := startCWD
		if dirKnown {
			effectiveCWD = curDir
		}
		fn(unit, effectiveCWD, dirKnown)
	}
}

// inspectShellCommand parses a shell command using mvdan.cc/sh/v3/syntax so actual command names,
// unquoted file arguments, brace expansions, command substitutions, redirects, and inline scripts
// are checked accurately without false positives on heredoc bodies, commit messages, or URLs.
func (e *Engine) inspectShellCommand(ctx context.Context, cwd, cmdLine string, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	e.inspectShellCommandDepth(ctx, cwd, cmdLine, 0, dedup, blocked, incomplete, incompleteReason, diag)
}

func (e *Engine) inspectShellCommandDepth(ctx context.Context, cwd, cmdLine string, depth int, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	if strings.TrimSpace(cmdLine) == "" || depth > 2 {
		return
	}

	beforeCmdScan := len(*blocked)
	e.scanStringWithURLDecode(cwd, "shell-command", cmdLine, blocked)
	if len(*blocked) > beforeCmdScan {
		diag.recordBlock("", "", 0, false)
	}

	addShellBlock := func(cmdBase, ruleID, desc, raw string) {
		*blocked = append(*blocked, Finding{
			RuleID:      ruleID,
			Category:    "secret",
			Description: desc,
			Action:      ActionBlock,
			Profile:     ProfileCloudSession,
			Location:    "shell-command",
			Fingerprint: FingerprintValue(ruleID, raw),
			Redacted:    "<REDACTED:CMD>",
			Source:      "hook",
		})
		diag.recordBlock(cmdBase, sanitizeTargetExt(raw), 0, false)
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(cmdLine), "cmd")
	if err != nil {
		low := strings.ToLower(cmdLine)
		if strings.Contains(low, "/proc/self/environ") || strings.Contains(low, "/proc/thread-self/environ") {
			addShellBlock("", "file.proc-environ", "Shell command accesses /proc/*/environ", "/proc/self/environ")
		}
		return
	}

	hasGlobChars := strings.ContainsAny(cmdLine, "*?[")
	xargsUpstream := collectXargsUpstreamNodes(prog)
	pipedOrSubst := collectPipedOrSubstNodes(prog)
	forEachSequentialUnit(prog, cwd, depth == 0, func(unit syntax.Node, unitCWD string, dirKnown bool) {
		resolveRelativeGlobs := depth == 0 && hasGlobChars && dirKnown
		checkFileArg := func(cmdBase, rawArg string, checkContainers, expandGlob bool, archiveMembers []string) {
			mode := shellReadPathOnly
			if checkContainers {
				mode = shellReadContainer
			}
			e.checkShellFileArg(ctx, unitCWD, cmdBase, rawArg, "shell-command", mode, expandGlob, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
		}
		syntax.Walk(unit, func(node syntax.Node) bool {
			switch n := node.(type) {
			case *syntax.Redirect:
				if n.Word != nil {
					// Only inspect container contents on input redirects (< / <>), never output redirects (> / >>).
					isInputRedir := n.Op == syntax.RdrIn || n.Op == syntax.RdrInOut
					checkFileArg("", evalShellWord(n.Word), isInputRedir, false, nil)
				}
				if n.Hdoc != nil {
					return false
				}

			case *syntax.CallExpr:
				if len(n.Args) == 0 {
					return true
				}
				cmdBase, args, tailWords := unwrapShellPrefixesWithWords(n.Args)
				if cmdBase == "" {
					return true
				}
				// Recursively inspect nested `bash/sh/zsh -c '...'` and `eval '...'` strings.
				if cmdBase == "eval" && len(args) > 0 {
					e.inspectShellCommandDepth(ctx, unitCWD, strings.Join(args, " "), depth+1, dedup, blocked, incomplete, incompleteReason, diag)
					return true
				}
				if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
					for i := 0; i < len(args); i++ {
						if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
							e.inspectShellCommandDepth(ctx, unitCWD, args[i+1], depth+1, dedup, blocked, incomplete, incompleteReason, diag)
						}
					}
				}

				if isGuardTamperSubcmd(cmdBase, args, n.Args) {
					addShellBlock(cmdBase, "shell.guard-tamper", "Agent shell command may not modify egress-guard allowlist or session locks ("+args[0]+")", "egress-guard:"+args[0])
					return true
				}

				if codes := inlineCodeArgs(cmdBase, args); len(codes) > 0 {

					for _, code := range codes {
						lowCode := strings.ToLower(code)
						if strings.Contains(lowCode, "/proc/self/environ") || strings.Contains(lowCode, "/proc/thread-self/environ") {
							addShellBlock(cmdBase, "file.proc-environ", "Inline script accesses /proc/*/environ", "/proc/self/environ")
						}
						if e.inlineCodeTargetsGuardState(unitCWD, code) {
							addShellBlock(cmdBase, "shell.guard-tamper", "Inline script may not access egress-guard state", cmdBase+":tamper")
						}
						for _, p := range e.inlineReadPaths(unitCWD, code) {
							checkFileArg(cmdBase, p, true, false, nil)
						}
					}
				}

				// Inspect explicit curl/wget file-upload flags (-F file=@path, -T path, --data-binary @path, --post-file).
				if cmdBase == "curl" || cmdBase == "wget" {
					for _, p := range extractCurlAndWgetUploadPaths(cmdBase, args) {
						e.inspectUploadFile(ctx, unitCWD, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
					}
					return true
				}

				// Inspect local source files passed to scp/rsync uploads (plain text, docs, archives, or media).
				if cmdBase == "scp" || cmdBase == "rsync" {
					for _, src := range extractTransferSourceEntries(args, tailWords) {
						knownDir := (resolveRelativeGlobs && len(n.Args) == len(args)+1) || filepath.IsAbs(src.raw) || strings.HasPrefix(src.raw, "~/")
						expand := knownDir && src.word != nil && src.word.Lit() == src.raw
						e.checkShellFileArg(ctx, unitCWD, cmdBase, src.raw, "shell-command", shellReadUpload, expand, nil, dedup, blocked, incomplete, incompleteReason, diag)
					}
					return true
				}
				pipedToXargs := xargsUpstream[n]
				if cmdBase == "git" && isGitCheckIgnore(args) && !pipedOrSubst[n] {
					for _, a := range args {
						if e.isGuardStatePath(unitCWD, a) {
							addShellBlock(cmdBase, "shell.guard-tamper", "Agent shell command may not access egress-guard state", a)
						}
					}
					return true
				}
				archiveSkipContent, archiveIdx, archiveMembers := parseArchiveCmd(cmdBase, args)

				cmdReadsContainers := (isContainerReadingCmd(cmdBase) && !archiveSkipContent) || isPythonArchiveModule(cmdBase, args)
				for _, item := range shellOperands(cmdBase, args, tailWords, pipedToXargs) {
					if item.keyGenOutput != keyGenNone {
						if item.keyGenOutput == keyGenPrivateOutput && isStdoutPseudoPath(item.raw) {
							addShellBlock(cmdBase, "file.key-material", "Key-generation command writes private key directly to stdout", cmdBase+":keyout:"+item.raw)
							continue
						}
						if e.canSkipKeyGenOutput(unitCWD, cmdBase, item.raw) {
							continue
						}
					}
					knownDir := (resolveRelativeGlobs && len(n.Args) == len(args)+1) || filepath.IsAbs(item.raw) || strings.HasPrefix(item.raw, "~/")
					expand := knownDir && item.expand
					checkContainers := cmdReadsContainers && !item.pathOnly
					var memberFilter []string
					if checkContainers && archiveIdx >= 0 {
						if item.argIndex == archiveIdx {
							memberFilter = archiveMembers
						} else if len(archiveMembers) > 0 {
							// Member operands of unzip/tar name archive entries rather than disk containers.
							checkContainers = false
						}
					}
					checkFileArg(cmdBase, item.raw, checkContainers, expand, memberFilter)
				}
			}
			return true
		})
	})
}

// inspectToolInvocation checks a tool call's arguments (paths, shell commands, written content,
// and pre-read document/archive/media contents) under a single shared hook-level deadline.
// Returns (decision: "allow"|"deny"|"incomplete", reason, findings).
func (e *Engine) inspectToolInvocation(cwd, toolName string, args map[string]any) (string, string, []Finding) {
	return e.inspectToolInvocationOpts(cwd, toolName, args, isOutboundNetworkToolName(toolName))
}

func (e *Engine) inspectToolInvocationOpts(cwd, toolName string, args map[string]any, outbound bool) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationDetailed(cwd, toolName, args, outbound)
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationDetailed(cwd, toolName string, args map[string]any, outbound bool) (string, string, []Finding, EventMeta) {
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	return e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, newMediaDedupCache(), outbound)
}

func (e *Engine) inspectToolInvocationWithContext(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, dedup, isOutboundNetworkToolName(toolName))
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationWithContextOpts(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache, outbound bool) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, dedup, outbound)
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationWithContextDetailed(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache, outbound bool) (string, string, []Finding, EventMeta) {
	start := time.Now()
	var blocked []Finding
	incomplete := false
	incompleteReason := ""
	var diag inspectDiag
	readTool := isReadStyleTool(toolName)
	editTool := isEditStyleTool(toolName)

	// Old text being removed by an edit tool is skipped so agents can remediate/delete
	// leaked secrets or false-positive literals instead of deadlocking on PreToolUse.
	editRemovalKeys := map[string]bool{
		"target": true, "old_string": true, "oldstring": true, "targetcontent": true, "target_content": true,
	}

	checkPath := func(rawPath string) {
		if isURLString(rawPath) {
			before := len(blocked)
			e.scanStringWithURLDecodeOpts(cwd, "tool-arg:url", rawPath, outbound, &blocked)
			if len(blocked) > before {
				diag.recordBlock("", "", 0, false)
			}
			return
		}
		resolved := resolveHookPath(cwd, rawPath)
		if resolved == "" {
			return
		}
		if pf := e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession); len(pf) > 0 {
			blocked = append(blocked, pf...)
			diag.recordBlock("", sanitizeTargetExt(resolved), 0, false)
			return
		}
		if readTool {
			e.inspectContainerOrMediaFile(ctx, cwd, "", resolved, false, dedup, &blocked, &incomplete, &incompleteReason, &diag)
		}
	}

	// Note: "target" is intentionally in contentKeys (not pathKeys) because edit_file uses Target for code snippets.
	pathKeys := map[string]bool{
		"path": true, "paths": true, "file_path": true, "filepath": true,
		"targetfile": true, "target_file": true, "absolute_path": true,
		"absolutepath": true, "filename": true, "file": true, "files": true,
		"dir": true, "directory": true, "searchpath": true, "search_path": true,
		"src": true, "dst": true, "source": true, "dest": true, "destination": true,
		"uri": true, "glob": true, "cwd": true, "workdir": true,
	}
	cmdKeys := map[string]bool{
		"commandline": true, "command_line": true, "command": true, "cmd": true, "script": true,
	}
	contentKeys := map[string]bool{
		"content": true, "codecontent": true, "replacement": true, "target": true,
		"new_string": true, "old_string": true, "newstring": true, "oldstring": true,
		"input": true, "patch": true, "text": true, "body": true, "prompt": true, "message": true,
	}

	var walkArgs func(key string, val any)
	walkArgs = func(key string, val any) {
		lk := strings.ToLower(key)
		switch v := val.(type) {
		case string:
			if editTool && editRemovalKeys[lk] {
				return
			}
			if pathKeys[lk] {
				checkPath(v)
			} else if cmdKeys[lk] {
				e.inspectShellCommand(ctx, cwd, v, dedup, &blocked, &incomplete, &incompleteReason, &diag)
			} else if contentKeys[lk] {
				before := len(blocked)
				e.scanStringWithURLDecodeOpts(cwd, "tool-arg:"+key, v, outbound, &blocked)
				if len(blocked) > before {
					diag.recordBlock("", "", 0, false)
				}
			} else if len(v) >= 4 {
				before := len(blocked)
				e.scanStringWithURLDecodeOpts(cwd, "tool-arg:"+key, v, outbound, &blocked)
				if len(blocked) > before {
					diag.recordBlock("", "", 0, false)
				}
			}
		case []any:
			for _, item := range v {
				walkArgs(key, item)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for subK := range v {
				keys = append(keys, subK)
			}
			slices.Sort(keys)
			for _, subK := range keys {
				walkArgs(subK, v[subK])
			}
		}
	}

	topKeys := make([]string, 0, len(args))
	for k := range args {
		topKeys = append(topKeys, k)
	}
	slices.Sort(topKeys)
	for _, k := range topKeys {
		walkArgs(k, args[k])
	}

	if !outbound && !readTool {
		blocked = slices.DeleteFunc(blocked, localLiteral)
	}
	elapsed := time.Since(start).Milliseconds()
	if len(blocked) > 0 {
		m := diag.blockMeta
		m.ElapsedMS = elapsed
		m.HasElapsed = true
		return "deny", summarizeFindings(blocked), blocked, m
	}
	if incomplete {
		m := diag.incompleteMeta
		m.ElapsedMS = elapsed
		m.HasElapsed = true
		return "incomplete", incompleteReason, nil, m
	}
	return "allow", "", nil, EventMeta{ElapsedMS: elapsed, HasElapsed: true}
}

// HandleAgyHook processes Antigravity hook stdin JSON and returns strict protojson-compatible output.
func (e *Engine) HandleAgyHook(raw []byte) ([]byte, error) {
	var payload struct {
		HookEventName  string `json:"hookEventName"`
		ConversationID string `json:"conversationId"`
		TranscriptPath string `json:"transcriptPath"`
		CWD            string `json:"cwd"`
		InvocationNum  int    `json:"invocationNum"`
		LastUserInput  string `json:"lastUserInput"`
		ToolCall       struct {
			ID   string         `json:"id"`
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"toolCall"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return []byte("{}"), nil
	}

	if e.isHookBypassed() {
		if payload.HookEventName == "PreToolUse" {
			return json.Marshal(map[string]any{"decision": "allow"})
		}
		return []byte("{}"), nil
	}

	terminateAgy := func(msg string) ([]byte, error) {
		return json.Marshal(map[string]any{
			"injectSteps": []map[string]any{
				{
					"errorMessage": map[string]any{
						"userMessage": msg,
					},
				},
			},
			"terminationBehavior": "terminate",
		})
	}

	switch payload.HookEventName {
	case "PreToolUse":
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Antigravity", "PreToolUse", payload.ConversationID, payload.CWD, payload.ToolCall.Name, payload.ToolCall.Args, false)
		if decision == "allow" {
			return json.Marshal(map[string]any{"decision": "allow"})
		}
		return json.Marshal(map[string]any{
			"decision": decision,
			"reason":   reason,
		})

	case "PreInvocation":
		// Layer 1: Check persistent quarantine for this conversation across ALL invocationNum values.
		// Antigravity retains rejected USER_INPUT steps in conversation history, so sending a later
		// clean message in the same conversation would otherwise flush earlier blocked prompts to the cloud.
		if rec, ok := e.isSessionQuarantined("agy", payload.ConversationID); ok {
			e.backfillQuarantineNav("agy", payload.ConversationID, payload.CWD)
			return terminateAgy(fmt.Sprintf(
				"Blocked by egress-guard: this conversation is quarantined (%s) because Antigravity retains earlier blocked prompts in history and would flush them to the cloud model. Start a new session (/new) to continue safely, or use a local zero-egress session for sensitive material.",
				cleanQuarantineRules(rec.Rules),
			))
		}

		// Inspect the current prompt first on invocationNum == 0 so a first-turn block reports the
		// current prompt directly instead of blaming "unsent conversation history" (Antigravity writes
		// the current USER_INPUT step to transcript.jsonl before firing PreInvocation).
		if payload.InvocationNum == 0 && strings.TrimSpace(payload.LastUserInput) != "" {
			if out, _, err := e.evaluateTextPolicy(payload.LastUserInput, payload.CWD, "user-prompt", false); err == nil && out.decision != "allow" {
				ruleList := summarizeRuleList(out.findings)
				e.quarantineSessionDetailed("agy", payload.ConversationID, "prompt_block", "", ruleList, payload.CWD)
				out.meta.SessionID = payload.ConversationID
				e.RecordAuditEvent("Antigravity", "PreInvocation", "block", payload.CWD, "", out.findings, out.meta.ReasonCode, out.meta)
				return terminateAgy(fmt.Sprintf(
					"Blocked by egress-guard: %s — conversation quarantined so this blocked prompt cannot flush to the cloud on a later message. Start a new session (/new) to continue safely, or use a local zero-egress session for sensitive material.",
					ruleList,
				))
			}
		}

		// Layer 2: Defense-in-depth inspection of unsent steps in transcriptPath (after last PLANNER_RESPONSE).
		if tainted, reason := e.inspectUnsentAgyTranscript(payload.TranscriptPath, payload.CWD); tainted {
			cleanReason := cleanQuarantineRules(reason)
			e.quarantineSessionDetailed("agy", payload.ConversationID, "transcript_history", "", cleanReason, payload.CWD)
			e.RecordAuditEvent("Antigravity", "PreInvocation", "quarantine", payload.CWD, "", nil, ReasonSessionQuarantined, EventMeta{
				SessionID:  payload.ConversationID,
				ReasonCode: ReasonSessionQuarantined,
			})
			return terminateAgy(fmt.Sprintf(
				"Blocked by egress-guard: unsent conversation history contains blocked material (%s) that would flush to the cloud model. Conversation is now quarantined — start a new session (/new) to continue safely, or use a local zero-egress session for sensitive material.",
				cleanReason,
			))
		}

		return json.Marshal(map[string]any{})

	default:
		return []byte("{}"), nil
	}
}

// HandleClaudeHook processes Claude Code hook stdin JSON (UserPromptSubmit, PreToolUse, PostToolUse).
func (e *Engine) HandleClaudeHook(raw []byte) ([]byte, error) {
	if e.isHookBypassed() {
		return []byte("{}"), nil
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
		return []byte("{}"), nil
	}

	switch payload.HookEventName {
	case "UserPromptSubmit":
		// Layer 1: Block immediately if this Claude session was quarantined by a prior PostToolUse halt.
		// Claude Code retains the unsent tool_result in its transcript after PostToolUse `continue: false`,
		// so resuming or sending another message in the same session would otherwise flush that secret.
		if rec, ok := e.isSessionQuarantined("claude", payload.SessionID); ok {
			e.backfillQuarantineNav("claude", payload.SessionID, payload.CWD)
			return json.Marshal(map[string]any{
				"decision": "block",
				"reason": fmt.Sprintf(
					"Blocked by egress-guard: this Claude session is quarantined (%s) because an earlier sensitive tool output remains in the session transcript and would flush to the cloud on your next message. Start a fresh session (/clear or new claude session) to continue safely.",
					cleanQuarantineRules(rec.Rules),
				),
			})
		}
		// Layer 2: Defense-in-depth inspection of unsent tool_result blocks in transcript_path.
		if tainted, reason := e.inspectUnsentClaudeTranscript(payload.TranscriptPath, payload.CWD); tainted {
			cleanReason := cleanQuarantineRules(reason)
			e.quarantineSessionDetailed("claude", payload.SessionID, "transcript_history", "", cleanReason, payload.CWD)
			return json.Marshal(map[string]any{
				"decision": "block",
				"reason": fmt.Sprintf(
					"Blocked by egress-guard: unsent session transcript contains blocked tool output (%s) that would flush to the cloud model. Session is now quarantined — start a fresh session (/clear or new claude session) to continue safely.",
					cleanReason,
				),
			})
		}

		out, _, err := e.evaluateTextPolicy(payload.Prompt, payload.CWD, "user-prompt", false)
		if err != nil || out.decision == "allow" {
			return []byte("{}"), nil
		}
		out.meta.SessionID = payload.SessionID
		e.RecordAuditEvent("Claude Code", "UserPromptSubmit", "block", payload.CWD, "", out.findings, out.meta.ReasonCode, out.meta)
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   out.reason + " (use a local zero-egress session for sensitive data).",
		})

	case "PreToolUse":
		if rec, ok := e.isSessionQuarantined("claude", payload.SessionID); ok {
			e.backfillQuarantineNav("claude", payload.SessionID, payload.CWD)
			e.RecordAndNotifyDetailed("Claude Code", "PreToolUse", "quarantine", payload.CWD, payload.ToolName, nil, ReasonSessionQuarantined, EventMeta{
				SessionID:  payload.SessionID,
				ReasonCode: ReasonSessionQuarantined,
			})
			return json.Marshal(map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":            "PreToolUse",
					"permissionDecision":       "deny",
					"permissionDecisionReason": fmt.Sprintf("Blocked by egress-guard: session is quarantined (%s). Start a fresh session to continue safely.", cleanQuarantineRules(rec.Rules)),
				},
			})
		}
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Claude Code", "PreToolUse", payload.SessionID, payload.CWD, payload.ToolName, payload.ToolInput, false)
		if decision != "deny" && decision != "incomplete" {
			return []byte("{}"), nil
		}
		return json.Marshal(map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		})

	case "PostToolUse":
		respText := stringifyAny(payload.ToolResponse)
		out, _, err := e.evaluateTextPolicy(respText, payload.CWD, "tool-response:"+payload.ToolName, true)
		if err != nil || out.decision == "allow" {
			return []byte("{}"), nil
		}
		ruleList := summarizeRuleList(out.findings)
		e.quarantineSessionDetailed("claude", payload.SessionID, "tool_output", payload.ToolName, ruleList, payload.CWD)
		out.meta.SessionID = payload.SessionID
		e.RecordAndNotifyDetailed("Claude Code", "PostToolUse", "quarantine", payload.CWD, payload.ToolName, out.findings, out.meta.ReasonCode, out.meta)
		return json.Marshal(map[string]any{
			"continue":   false,
			"stopReason": out.reason + " — turn halted and session quarantined so sensitive tool output cannot flush on a later message. Start a fresh session (/clear or new claude session) to continue safely.",
			"decision":   "block",
			"reason":     out.reason + " — sensitive tool output detected; session quarantined.",
		})

	default:
		return []byte("{}"), nil
	}
}

// HandleCodexHook processes Codex 0.179+ hook stdin JSON (UserPromptSubmit, PreToolUse, PostToolUse).
func (e *Engine) HandleCodexHook(raw []byte) ([]byte, error) {
	if e.isHookBypassed() {
		return []byte("{}"), nil
	}
	var payload struct {
		HookEventName string         `json:"hook_event_name"`
		SessionID     string         `json:"session_id"`
		CWD           string         `json:"cwd"`
		Prompt        string         `json:"prompt"`
		ToolName      string         `json:"tool_name"`
		ToolInput     map[string]any `json:"tool_input"`
		ToolResponse  any            `json:"tool_response"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return []byte("{}"), nil
	}

	switch payload.HookEventName {
	case "UserPromptSubmit":
		out, _, err := e.evaluateTextPolicy(payload.Prompt, payload.CWD, "user-prompt", false)
		if err != nil || out.decision == "allow" {
			return []byte("{}"), nil
		}
		out.meta.SessionID = payload.SessionID
		e.RecordAuditEvent("Codex", "UserPromptSubmit", "block", payload.CWD, "", out.findings, out.meta.ReasonCode, out.meta)
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   out.reason + " (use a local zero-egress session for sensitive data).",
		})

	case "PreToolUse":
		decision, reason, _ := e.inspectAndEnforceHarnessTool("Codex", "PreToolUse", payload.SessionID, payload.CWD, payload.ToolName, payload.ToolInput, false)
		if decision != "deny" && decision != "incomplete" {
			return []byte("{}"), nil
		}
		return json.Marshal(map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		})

	case "PostToolUse":
		respText := stringifyAny(payload.ToolResponse)
		out, _, err := e.evaluateTextPolicy(respText, payload.CWD, "tool-response:"+payload.ToolName, true)
		if err != nil || out.decision == "allow" {
			return []byte("{}"), nil
		}
		reason := out.reason + " — tool output redacted before reaching cloud model."
		out.meta.SessionID = payload.SessionID
		e.RecordAndNotifyDetailed("Codex", "PostToolUse", "block", payload.CWD, payload.ToolName, out.findings, out.meta.ReasonCode, out.meta)
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   reason,
			"hookSpecificOutput": map[string]any{
				"hookEventName":     "PostToolUse",
				"additionalContext": "[egress-guard] Sensitive tool output was withheld: " + reason,
			},
		})

	default:
		return []byte("{}"), nil
	}
}

// PiHookRequest is the generic JSON request sent by plugin-based harness extensions
// (Pi and OpenCode) over either CLI stdin or ephemeral Unix domain socket (serve-uds).
type PiHookRequest struct {
	Harness    string         `json:"harness,omitempty"`    // optional ("pi" | "opencode") when sharing serve-uds
	SessionID  string         `json:"session_id,omitempty"` // per-session identifier for taint & egress grounding
	Kind       string         `json:"kind"`                 // input/prompt | tool_call/tool_before | user_bash/shell_before | tool_result/tool_after | context | request/http_request | tool_egress | shell_egress | taint_check
	CWD        string         `json:"cwd,omitempty"`
	ToolName   string         `json:"tool_name,omitempty"`
	ToolStatus string         `json:"tool_status,omitempty"` // optional tool execution status (e.g., "completed", "error") for taint_check
	Args       map[string]any `json:"args,omitempty"`
	Text       string         `json:"text,omitempty"`
}

// PiHookResponse is the generic JSON response returned to plugin-based extensions.
type PiHookResponse struct {
	Decision      string    `json:"decision"` // allow | block | sanitize | warn
	Reason        string    `json:"reason,omitempty"`
	SanitizedText string    `json:"sanitized_text,omitempty"`
	Findings      []Finding `json:"findings,omitempty"`
	Grounded      bool      `json:"grounded,omitempty"`
}

// HandlePiHook processes Pi extension checks cleanly without ever echoing raw secrets.
func (e *Engine) HandlePiHook(req PiHookRequest) PiHookResponse {
	return e.handlePluginHook("Pi", req)
}

func (e *Engine) handlePluginHook(harness string, req PiHookRequest) PiHookResponse {
	if e.isHookBypassed() {
		return PiHookResponse{Decision: "allow"}
	}
	harnessTag := strings.ToLower(strings.ReplaceAll(harness, " ", "-"))
	switch req.Kind {
	case "taint_check":
		// Passive information-flow taint check for local-model sessions: never blocks local work,
		// silently grounds external-egress tools only on confirmed sensitive evidence.
		grounded := e.evaluateLocalTaint(harness, req.SessionID, req.CWD, req.ToolName, req.ToolStatus, req.Args, req.Text)
		return PiHookResponse{Decision: "allow", Grounded: grounded}

	case "tool_egress":
		out := e.enforceToolOperation(toolEnforceOpts{
			harness:       harness,
			event:         "tool_egress",
			sessionID:     req.SessionID,
			cwd:           req.CWD,
			toolName:      req.ToolName,
			args:          req.Args,
			forceOutbound: true,
			denyDecision:  "block",
			appendGround:  true,
		})
		if out.decision == "allow" {
			return PiHookResponse{Decision: "allow"}
		}
		return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings, Grounded: out.grounded}

	case "tool_call", "tool_before":
		out := e.enforceToolOperation(toolEnforceOpts{
			harness:      harness,
			event:        req.Kind,
			sessionID:    req.SessionID,
			cwd:          req.CWD,
			toolName:     req.ToolName,
			args:         req.Args,
			denyDecision: "block",
		})
		if out.decision == "allow" {
			return PiHookResponse{Decision: "allow"}
		}
		return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings, Grounded: out.grounded}

	case "shell_egress":
		cmd := req.Text
		if strings.TrimSpace(cmd) == "" && req.Args != nil {
			if c, ok := req.Args["command"].(string); ok {
				cmd = c
			}
		}
		out := e.enforceShellEgressOperation(toolEnforceOpts{
			harness:      harness,
			event:        "shell_egress",
			sessionID:    req.SessionID,
			cwd:          req.CWD,
			toolName:     "shell",
			denyDecision: "block",
			appendGround: true,
		}, cmd)
		if out.decision == "allow" {
			return PiHookResponse{Decision: "allow"}
		}
		return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings, Grounded: out.grounded}

	case "user_bash", "shell_before":
		cmd := req.Text
		if strings.TrimSpace(cmd) == "" && req.Args != nil {
			if c, ok := req.Args["command"].(string); ok {
				cmd = c
			}
		}
		out := e.enforceToolOperation(toolEnforceOpts{
			harness:      harness,
			event:        req.Kind,
			sessionID:    req.SessionID,
			cwd:          req.CWD,
			toolName:     "bash",
			args:         map[string]any{"command": cmd},
			denyDecision: "block",
		})
		if out.decision == "allow" {
			return PiHookResponse{Decision: "allow"}
		}
		return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings, Grounded: out.grounded}

	case "input", "prompt", "context", "tool_result", "tool_after", "request", "http_request":
		// Prompts with attached files (e.g., OpenCode prompt.files) also inspect file paths & containers/media.
		if (req.Kind == "prompt" || req.Kind == "input") && len(req.Args) > 0 {
			out := e.enforceToolOperation(toolEnforceOpts{
				harness:      harness,
				event:        req.Kind,
				sessionID:    req.SessionID,
				cwd:          req.CWD,
				toolName:     "read_file",
				args:         req.Args,
				auditOnly:    true,
				denyDecision: "block",
			})
			if out.decision != "allow" {
				return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings}
			}
		}
		if strings.TrimSpace(req.Text) == "" {
			return PiHookResponse{Decision: "allow"}
		}
		expandJSON := req.Kind == "http_request" || req.Kind == "request" || req.Kind == "context" || req.Kind == "tool_result" || req.Kind == "tool_after"
		out, warnings, err := e.evaluateTextPolicy(req.Text, req.CWD, harnessTag+":"+req.Kind, expandJSON)
		if err != nil {
			return PiHookResponse{
				Decision:      "block",
				Reason:        fmt.Sprintf("egress-guard scan error: %v", err),
				SanitizedText: "[REDACTED BY EGRESS-GUARD: scanner error]",
			}
		}
		if out.decision != "allow" {
			out.meta.SessionID = req.SessionID
			switch req.Kind {
			case "tool_result", "tool_after", "context", "request":
				e.RecordAndNotifyDetailed(harness, req.Kind, "sanitize", req.CWD, req.ToolName, out.findings, out.meta.ReasonCode, out.meta)
				return PiHookResponse{
					Decision:      "sanitize",
					Reason:        out.reason,
					SanitizedText: fmt.Sprintf("[REDACTED BY EGRESS-GUARD: %s]", out.reason),
					Findings:      out.findings,
				}
			case "http_request":
				e.RecordAndNotifyDetailed(harness, req.Kind, "block", req.CWD, req.ToolName, out.findings, out.meta.ReasonCode, out.meta)
				return PiHookResponse{
					Decision:      "block",
					Reason:        out.reason,
					SanitizedText: fmt.Sprintf("[REDACTED BY EGRESS-GUARD: %s]", out.reason),
					Findings:      out.findings,
				}
			default:
				e.RecordAuditEvent(harness, req.Kind, "block", req.CWD, req.ToolName, out.findings, out.meta.ReasonCode, out.meta)
				return PiHookResponse{Decision: "block", Reason: out.reason, Findings: out.findings}
			}
		}
		if len(warnings) > 0 {
			return PiHookResponse{Decision: "warn", Reason: fmt.Sprintf("Advisory PII warning (%d item(s))", len(warnings)), Findings: warnings}
		}
		return PiHookResponse{Decision: "allow"}

	default:
		return PiHookResponse{
			Decision:      "block",
			Reason:        fmt.Sprintf("Blocked by egress-guard: unrecognized %s hook kind %q", harness, req.Kind),
			SanitizedText: "[REDACTED BY EGRESS-GUARD: unrecognized hook kind]",
		}
	}
}
