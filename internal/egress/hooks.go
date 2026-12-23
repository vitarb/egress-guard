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
					if b, merr := json.Marshal(m["content"]); merr == nil {
						trailingToolResults = append(trailingToolResults, string(b))
					}
				}
			}
		}
	}
	for _, tr := range trailingToolResults {
		findings, serr := e.ScanBytes([]byte(tr), cwd, "claude-tool-result-history", "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    cwd,
			TreatAsText: true,
		})
		if serr != nil {
			continue
		}
		var blocked []Finding
		for _, x := range findings {
			if x.Action == ActionBlock {
				blocked = append(blocked, x)
			}
		}
		if len(blocked) > 0 {
			return true, summarizeRuleList(blocked)
		}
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
			var text string
			switch v := st.Content.(type) {
			case string:
				text = v
			default:
				if b, merr := json.Marshal(v); merr == nil {
					text = string(b)
				}
			}
			if strings.TrimSpace(text) == "" {
				continue
			}
			findings, serr := e.ScanBytes([]byte(text), cwd, "user-prompt-history", "", ScanOptions{
				Profile:     ProfileCloudSession,
				RepoRoot:    cwd,
				TreatAsText: true,
			})
			if serr != nil {
				continue
			}
			var blocked []Finding
			for _, x := range findings {
				if x.Action == ActionBlock {
					blocked = append(blocked, x)
				}
			}
			if len(blocked) > 0 {
				return true, summarizeRuleList(blocked)
			}
		}
	}
	return false, ""
}

var (
	// Inline interpreter file/archive-open patterns (python -c, node -e, ruby -e, perl -e, php -r).
	reInlineCodeFileAccess = regexp.MustCompile(`(?i)(?:open|read_text|read_bytes|readFileSync|readFile|File\.read|file_get_contents|Path|ZipFile|PdfReader)\s*\(\s*['"]([^'"]+)['"]`)
)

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
// (max 16 expansions to prevent brace-bomb amplification).
func expandSimpleBraces(s string) []string {
	open := strings.IndexByte(s, '{')
	if open < 0 {
		return []string{s}
	}
	closeIdx := strings.IndexByte(s[open+1:], '}')
	if closeIdx < 0 {
		return []string{s}
	}
	closePos := open + 1 + closeIdx
	inner := s[open+1 : closePos]
	if !strings.Contains(inner, ",") {
		return []string{s}
	}
	prefix := s[:open]
	suffix := s[closePos+1:]
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		cand := prefix + p + suffix
		if strings.Contains(cand, "{") && len(out) < 16 {
			for _, sub := range expandSimpleBraces(cand) {
				if len(out) >= 16 {
					break
				}
				out = append(out, sub)
			}
		} else if len(out) < 16 {
			out = append(out, cand)
		}
	}
	return out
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
	dir, pattern := filepath.Split(arg)
	if strings.ContainsAny(dir, "*?[") || strings.ContainsAny(arg, "$\\") ||
		strings.Contains(dir, "../") || strings.Contains(arg, "**") || pattern == "*" {
		return nil, false
	}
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
	dirs := []string{""}
	var matches []string
	for len(dirs) > 0 {
		if ctx.Err() != nil {
			return nil, false
		}
		sub := dirs[0]
		dirs = dirs[1:]
		f, err := os.Open(filepath.Join(real, sub))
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
			if sub == "" {
				if ok, _ := filepath.Match(pattern, entry.Name()); !ok {
					continue
				}
			}
			rel := filepath.Join(sub, entry.Name())
			if entry.IsDir() {
				dirs = append(dirs, rel)
			} else if !entry.Type().IsRegular() {
				return nil, false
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

func isMessageOnlyFlag(cmdBase, prevFlag string) bool {
	switch cmdBase {
	case "git":
		return prevFlag == "-m" || prevFlag == "--message" || prevFlag == "--grep" || prevFlag == "-S" || prevFlag == "-G"
	case "rg", "grep", "egrep", "fgrep", "ag":
		return prevFlag == "-e" || prevFlag == "--regexp"
	case "echo", "printf":
		return true
	}
	return false
}

// Functions and loops can execute a glob after a directory change that appears
// later in the syntax tree. Check the whole program before resolving any glob.
func shellMayChangeDir(prog *syntax.File) bool {
	for node := range syntax.Preorder(prog) {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			continue
		}
		cmd, _ := unwrapShellPrefixes(call.Args, true)
		switch cmd {
		case "cd", "pushd", "popd", "source", ".", "eval":
			return true
		}
	}
	return false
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

	checkPath := func(cmdBase, path string, checkContainers bool, archiveMembers []string) {
		if isGuardStatePath(path) {
			addShellBlock(cmdBase, "shell.guard-tamper", "Agent shell command may not access egress-guard state", path)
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
		if checkContainers {
			e.inspectContainerOrMediaFileMembers(ctx, cwd, cmdBase, resolved, true, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
		}
	}

	checkFileArg := func(cmdBase, rawArg string, checkContainers, expandGlob bool, archiveMembers []string) {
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
		for _, expanded := range expandSimpleBraces(rawArg) {
			sensitive, desc := matchesSensitiveGlob(expanded, e.Cfg.Policy.ExtraSensitiveFileGlobs)
			if !sensitive {
				checkPath(cmdBase, expanded, checkContainers, archiveMembers)
				continue
			}
			var paths []string
			resolvedCleanly := false
			if expandGlob && expanded == rawArg {
				paths, resolvedCleanly = concreteGlobMatches(ctx, cwd, expanded)
			}
			basePat := strings.ToLower(filepath.Base(expanded))
			if !resolvedCleanly || (len(paths) == 0 && strings.HasPrefix(basePat, ".")) {
				addShellBlock(cmdBase, "shell.sensitive-glob", desc, expanded)
				return
			}
			for _, path := range paths {
				if ctx.Err() != nil {
					addShellBlock(cmdBase, "shell.sensitive-glob", desc, expanded)
					return
				}
				checkPath(cmdBase, path, checkContainers, archiveMembers)
				if len(*blocked) > 0 {
					return
				}
			}
		}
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

	resolveRelativeGlobs := depth == 0 && strings.ContainsAny(cmdLine, "*?[") && !shellMayChangeDir(prog)
	syntax.Walk(prog, func(node syntax.Node) bool {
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

		case *syntax.BinaryCmd:
			// Catch `echo .env | xargs cat` / `printf ... | parallel ...` indirection.
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				rhsHasXargs := false
				syntax.Walk(n.Y, func(sub syntax.Node) bool {
					if ce, ok := sub.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
						c0 := strings.ToLower(filepath.Base(evalShellWord(ce.Args[0])))
						if c0 == "xargs" || c0 == "parallel" {
							rhsHasXargs = true
						}
					}
					return true
				})
				if rhsHasXargs {
					syntax.Walk(n.X, func(sub syntax.Node) bool {
						if ce, ok := sub.(*syntax.CallExpr); ok && len(ce.Args) >= 2 {
							c0 := strings.ToLower(filepath.Base(evalShellWord(ce.Args[0])))
							if c0 == "echo" || c0 == "printf" || c0 == "find" {
								startIdx := 1
								if c0 == "printf" && len(ce.Args) >= 3 && strings.Contains(evalShellWord(ce.Args[1]), "%") {
									startIdx = 2
								}
								for _, a := range ce.Args[startIdx:] {
									wStr := evalShellWord(a)
									if !strings.HasPrefix(wStr, "-") {
										checkFileArg(c0, wStr, true, false, nil)
									}
								}
							}
						}
						return true
					})
				}
			}

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			cmdBase, args := unwrapShellPrefixes(n.Args, true)
			if cmdBase == "" {
				return true
			}
			// Recursively inspect nested `bash/sh/zsh -c '...'` and `eval '...'` strings.
			if cmdBase == "eval" && len(args) > 0 {
				e.inspectShellCommandDepth(ctx, cwd, strings.Join(args, " "), depth+1, dedup, blocked, incomplete, incompleteReason, diag)
				return true
			}
			if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
				for i := 0; i < len(args); i++ {
					if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
						e.inspectShellCommandDepth(ctx, cwd, args[i+1], depth+1, dedup, blocked, incomplete, incompleteReason, diag)
					}
				}
			}

			if cmdBase == "egress-guard" && isGuardTamperSubcmd(cmdBase, args) {
				addShellBlock(cmdBase, "shell.guard-tamper", "Agent shell command may not modify egress-guard allowlist or session locks ("+args[0]+")", "egress-guard:"+args[0])
				return true
			}

			if cmdBase == "python" || cmdBase == "python3" || cmdBase == "node" || cmdBase == "ruby" || cmdBase == "perl" || cmdBase == "php" {
				for i := 0; i < len(args); i++ {
					if (args[i] == "-c" || args[i] == "-e" || args[i] == "-r") && i+1 < len(args) {
						code := args[i+1]
						if strings.Contains(strings.ToLower(code), "/proc/self/environ") || strings.Contains(strings.ToLower(code), "/proc/thread-self/environ") {
							addShellBlock(cmdBase, "file.proc-environ", "Inline script accesses /proc/*/environ", "/proc/self/environ")
						}
						for _, m := range reInlineCodeFileAccess.FindAllStringSubmatch(code, -1) {
							if len(m) >= 2 {
								checkFileArg(cmdBase, m[1], true, false, nil)
							}
						}
					}
				}
			}

			// Inspect explicit curl/wget file-upload flags (-F file=@path, -T path, --data-binary @path, --post-file).
			if cmdBase == "curl" || cmdBase == "wget" {
				for _, p := range extractCurlAndWgetUploadPaths(cmdBase, args) {
					e.inspectUploadFile(ctx, cwd, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
				}
				return true
			}

			// Inspect local source files passed to scp/rsync uploads (plain text, docs, archives, or media).
			if cmdBase == "scp" || cmdBase == "rsync" {
				for _, src := range extractTransferSourcePaths(args) {
					e.inspectUploadFile(ctx, cwd, cmdBase, src, dedup, blocked, incomplete, incompleteReason, diag)
				}
				return true
			}

			if cmdBase == "echo" || cmdBase == "printf" {
				return true
			}

			findNames := cmdBase == "find" && !slices.ContainsFunc(args, func(s string) bool {
				return strings.HasPrefix(s, "-exec") || strings.HasPrefix(s, "-ok") || s == "-delete"
			})
			archiveSkipContent, archiveIdx, archiveMembers := parseArchiveCmd(cmdBase, args)
			cmdReadsContainers := (isContainerReadingCmd(cmdBase) && !archiveSkipContent) || isPythonArchiveModule(cmdBase, args)
			prevFlag := ""
			for i, a := range args {
				if strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
					prevFlag = a
					continue
				}
				if (cmdBase == "rg" || cmdBase == "grep" || cmdBase == "egrep" || cmdBase == "fgrep" || cmdBase == "ag") && i == 0 && prevFlag == "" {
					prevFlag = ""
					continue
				}
				word := n.Args[len(n.Args)-len(args)+i]
				// A quoted find pattern only filters names. The pipe check above
				// handles names forwarded to xargs or parallel as file operands.
				if findNames && (prevFlag == "-name" || prevFlag == "-iname") && word.Lit() == "" && strings.ContainsAny(a, "*?[") {
					prevFlag = ""
					continue
				}
				if isMessageOnlyFlag(cmdBase, prevFlag) {
					prevFlag = ""
					continue
				}
				prevFlag = ""
				knownDir := (resolveRelativeGlobs && len(n.Args) == len(args)+1) || filepath.IsAbs(a) || strings.HasPrefix(a, "~/")
				checkContainers := cmdReadsContainers
				var memberFilter []string
				if checkContainers && archiveIdx >= 0 {
					if i == archiveIdx {
						memberFilter = archiveMembers
					} else if len(archiveMembers) > 0 {
						// Member operands of unzip/tar name archive entries rather than disk containers.
						checkContainers = false
					}
				}
				checkFileArg(cmdBase, a, checkContainers, knownDir && word.Lit() == a, memberFilter)
			}
		}
		return true
	})
}

// inspectToolInvocation checks a tool call's arguments (paths, shell commands, written content,
// and pre-read document/archive/media contents) under a single shared hook-level deadline.
// Returns (decision: "allow"|"deny"|"incomplete", reason, findings).
func (e *Engine) inspectToolInvocation(cwd, toolName string, args map[string]any) (string, string, []Finding) {
	return e.inspectToolInvocationOpts(cwd, toolName, args, isOutboundNetworkToolName(toolName))
}

func (e *Engine) inspectToolInvocationOpts(cwd, toolName string, args map[string]any, strictPAN bool) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationDetailed(cwd, toolName, args, strictPAN)
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationDetailed(cwd, toolName string, args map[string]any, strictPAN bool) (string, string, []Finding, EventMeta) {
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	return e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, newMediaDedupCache(), strictPAN)
}

func (e *Engine) inspectToolInvocationWithContext(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, dedup, isOutboundNetworkToolName(toolName))
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationWithContextOpts(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache, strictPAN bool) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectToolInvocationWithContextDetailed(ctx, cwd, toolName, args, dedup, strictPAN)
	return dec, reason, findings
}

func (e *Engine) inspectToolInvocationWithContextDetailed(ctx context.Context, cwd, toolName string, args map[string]any, dedup *mediaDedupCache, strictPAN bool) (string, string, []Finding, EventMeta) {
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
			e.scanStringWithURLDecodeOpts(cwd, "tool-arg:url", rawPath, strictPAN, &blocked)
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
				e.scanStringWithURLDecodeOpts(cwd, "tool-arg:"+key, v, strictPAN, &blocked)
				if len(blocked) > before {
					diag.recordBlock("", "", 0, false)
				}
			} else if len(v) >= 4 {
				before := len(blocked)
				e.scanStringWithURLDecodeOpts(cwd, "tool-arg:"+key, v, strictPAN, &blocked)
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
			start := time.Now()
			if findings, err := e.ScanBytes([]byte(payload.LastUserInput), payload.CWD, "user-prompt", "", ScanOptions{
				Profile:     ProfileCloudSession,
				RepoRoot:    payload.CWD,
				TreatAsText: true,
			}); err == nil {
				var blocked []Finding
				for _, f := range findings {
					if f.Action == ActionBlock {
						blocked = append(blocked, f)
					}
				}
				if len(blocked) > 0 {
					ruleList := summarizeRuleList(blocked)
					e.quarantineSessionDetailed("agy", payload.ConversationID, "prompt_block", "", ruleList, payload.CWD)
					e.RecordAuditEvent("Antigravity", "PreInvocation", "block", payload.CWD, "", blocked, ReasonPolicyBlock, EventMeta{
						SessionID:  payload.ConversationID,
						ReasonCode: ReasonPolicyBlock,
						ElapsedMS:  time.Since(start).Milliseconds(),
						HasElapsed: true,
					})
					return terminateAgy(fmt.Sprintf(
						"Blocked by egress-guard: %s — conversation quarantined so this blocked prompt cannot flush to the cloud on a later message. Start a new session (/new) to continue safely, or use a local zero-egress session for sensitive material.",
						ruleList,
					))
				}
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

		if strings.TrimSpace(payload.Prompt) == "" {
			return []byte("{}"), nil
		}
		start := time.Now()
		findings, err := e.ScanBytes([]byte(payload.Prompt), payload.CWD, "user-prompt", "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    payload.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return []byte("{}"), nil
		}
		var blocked []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			}
		}
		if len(blocked) == 0 {
			return []byte("{}"), nil
		}
		e.RecordAuditEvent("Claude Code", "UserPromptSubmit", "block", payload.CWD, "", blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data).",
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
		var respText string
		switch v := payload.ToolResponse.(type) {
		case string:
			respText = v
		default:
			if b, err := json.Marshal(v); err == nil {
				respText = string(b)
			}
		}
		if strings.TrimSpace(respText) == "" {
			return []byte("{}"), nil
		}
		start := time.Now()
		findings, err := e.ScanBytes([]byte(respText), payload.CWD, "tool-response:"+payload.ToolName, "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    payload.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return []byte("{}"), nil
		}
		var blocked []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			}
		}
		if len(blocked) == 0 {
			return []byte("{}"), nil
		}
		ruleList := summarizeRuleList(blocked)
		summary := summarizeFindings(blocked)
		e.quarantineSessionDetailed("claude", payload.SessionID, "tool_output", payload.ToolName, ruleList, payload.CWD)
		e.RecordAndNotifyDetailed("Claude Code", "PostToolUse", "quarantine", payload.CWD, payload.ToolName, blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"continue":   false,
			"stopReason": summary + " — turn halted and session quarantined so sensitive tool output cannot flush on a later message. Start a fresh session (/clear or new claude session) to continue safely.",
			"decision":   "block",
			"reason":     summary + " — sensitive tool output detected; session quarantined.",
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
		if strings.TrimSpace(payload.Prompt) == "" {
			return []byte("{}"), nil
		}
		start := time.Now()
		findings, err := e.ScanBytes([]byte(payload.Prompt), payload.CWD, "user-prompt", "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    payload.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return []byte("{}"), nil
		}
		var blocked []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			}
		}
		if len(blocked) == 0 {
			return []byte("{}"), nil
		}
		e.RecordAuditEvent("Codex", "UserPromptSubmit", "block", payload.CWD, "", blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   summarizeFindings(blocked) + " (use a local zero-egress session for sensitive data).",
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
		var respText string
		switch v := payload.ToolResponse.(type) {
		case string:
			respText = v
		default:
			if b, err := json.Marshal(v); err == nil {
				respText = string(b)
			}
		}
		if strings.TrimSpace(respText) == "" {
			return []byte("{}"), nil
		}
		start := time.Now()
		findings, err := e.ScanBytes([]byte(respText), payload.CWD, "tool-response:"+payload.ToolName, "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    payload.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return []byte("{}"), nil
		}
		var blocked []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			}
		}
		if len(blocked) == 0 {
			return []byte("{}"), nil
		}
		reason := summarizeFindings(blocked) + " — tool output redacted before reaching cloud model."
		e.RecordAndNotifyDetailed("Codex", "PostToolUse", "block", payload.CWD, payload.ToolName, blocked, ReasonPolicyBlock, EventMeta{
			SessionID:  payload.SessionID,
			ReasonCode: ReasonPolicyBlock,
			ElapsedMS:  time.Since(start).Milliseconds(),
			HasElapsed: true,
		})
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
	Harness   string         `json:"harness,omitempty"`    // optional ("pi" | "opencode") when sharing serve-uds
	SessionID string         `json:"session_id,omitempty"` // per-session identifier for taint & egress grounding
	Kind      string         `json:"kind"`                 // input/prompt | tool_call/tool_before | user_bash/shell_before | tool_result/tool_after | context | request/http_request | tool_egress | shell_egress | taint_check
	CWD       string         `json:"cwd,omitempty"`
	ToolName  string         `json:"tool_name,omitempty"`
	Args      map[string]any `json:"args,omitempty"`
	Text      string         `json:"text,omitempty"`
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
		// silently grounds external-egress tools if the session ingests sensitive secrets or PII.
		if !e.Cfg.TaintOnIngestEnabled() || strings.TrimSpace(req.SessionID) == "" {
			return PiHookResponse{Decision: "allow"}
		}
		if _, ok := e.IsSessionEgressGrounded(harness, req.SessionID); ok {
			e.backfillGroundedNav(harness, req.SessionID, req.CWD)
			return PiHookResponse{Decision: "allow", Grounded: true}
		}
		var taintFindings []Finding
		// Check referenced file paths (e.g. .env, ~/.ssh/id_*, ~/.aws/credentials, pii-private.toml).
		if len(req.Args) > 0 {
			var walkPaths func(k string, v any)
			walkPaths = func(k string, v any) {
				lk := strings.ToLower(k)
				switch x := v.(type) {
				case string:
					switch lk {
					case "path", "paths", "file_path", "filepath", "targetfile", "target_file",
						"absolute_path", "absolutepath", "filename", "file", "files":
						if !isURLString(x) {
							if resolved := resolveHookPath(req.CWD, x); resolved != "" {
								taintFindings = append(taintFindings, e.ScanPathOnly(req.CWD, resolved, "", ProfileCloudSession)...)
							}
						}
					}
				case []any:
					for _, it := range x {
						walkPaths(k, it)
					}
				case map[string]any:
					for sk, sv := range x {
						walkPaths(sk, sv)
					}
				}
			}
			for k, v := range req.Args {
				walkPaths(k, v)
			}
		}
		if len(taintFindings) == 0 && strings.TrimSpace(req.Text) != "" {
			if findings, err := e.ScanBytes([]byte(req.Text), req.CWD, harnessTag+":taint", "", ScanOptions{
				Profile:     ProfileCloudSession,
				RepoRoot:    req.CWD,
				TreatAsText: true,
			}); err == nil {
				for _, f := range findings {
					if f.Action == ActionBlock && !f.Advisory {
						taintFindings = append(taintFindings, f)
					}
				}
			}
		}
		if len(taintFindings) > 0 {
			e.GroundSessionEgressDetailed(harness, req.SessionID, "taint_ingest", req.ToolName, summarizeRuleList(taintFindings), req.CWD)
			return PiHookResponse{Decision: "allow", Grounded: true}
		}
		return PiHookResponse{Decision: "allow"}

	case "tool_egress":
		// Outbound external-egress tool (websearch, webfetch, cloud subagent, remote MCP).
		// Always check session grounding first so tainted/tripped sessions cannot bypass via encoding.
		if rec, ok := e.IsSessionEgressGrounded(harness, req.SessionID); ok {
			e.backfillGroundedNav(harness, req.SessionID, req.CWD)
			reason := formatGroundedBlockReason(rec)
			e.RecordAndNotifyDetailed(harness, "tool_egress", "grounded", req.CWD, req.ToolName, nil, ReasonSessionGrounded, EventMeta{
				SessionID:  req.SessionID,
				ReasonCode: ReasonSessionGrounded,
			})
			return PiHookResponse{Decision: "block", Reason: reason, Grounded: true}
		}
		decision, reason, findings, meta := e.inspectToolInvocationDetailed(req.CWD, req.ToolName, req.Args, true)
		meta.SessionID = req.SessionID
		if decision == "deny" || decision == "incomplete" {
			fb := ReasonPolicyBlock
			if decision == "incomplete" {
				fb = "media.incomplete"
			}
			grounded := false
			if decision == "deny" && e.Cfg.GroundOnTripwireEnabled() && strings.TrimSpace(req.SessionID) != "" {
				ruleSummary := summarizeRuleList(findings)
				if len(findings) == 0 {
					ruleSummary = fb
				}
				e.GroundSessionEgressDetailed(harness, req.SessionID, "tripwire", req.ToolName, ruleSummary, req.CWD)
				grounded = true
				reason += fmt.Sprintf(" — outbound egress for this session is now grounded (start a new session or run `egress-guard unlock %s`).", strings.TrimSpace(req.SessionID))
			}
			e.RecordAndNotifyDetailed(harness, "tool_egress", "block", req.CWD, req.ToolName, findings, fb, meta)
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings, Grounded: grounded}
		}
		return PiHookResponse{Decision: "allow"}

	case "tool_call", "tool_before":
		outbound := isToolInvocationOutboundNetwork(req.ToolName, req.Args)
		if outbound {
			if rec, ok := e.IsSessionEgressGrounded(harness, req.SessionID); ok {
				e.backfillGroundedNav(harness, req.SessionID, req.CWD)
				reason := formatGroundedBlockReason(rec)
				e.RecordAndNotifyDetailed(harness, req.Kind, "grounded", req.CWD, req.ToolName, nil, ReasonSessionGrounded, EventMeta{
					SessionID:  req.SessionID,
					ReasonCode: ReasonSessionGrounded,
				})
				return PiHookResponse{Decision: "block", Reason: reason, Grounded: true}
			}
		}
		decision, reason, findings, meta := e.inspectToolInvocationDetailed(req.CWD, req.ToolName, req.Args, outbound)
		meta.SessionID = req.SessionID
		if decision == "deny" || decision == "incomplete" {
			fb := ReasonPolicyBlock
			if decision == "incomplete" {
				fb = "media.incomplete"
			}
			grounded := false
			if outbound && decision == "deny" && e.Cfg.GroundOnTripwireEnabled() && strings.TrimSpace(req.SessionID) != "" {
				e.GroundSessionEgressDetailed(harness, req.SessionID, "tripwire", req.ToolName, summarizeRuleList(findings), req.CWD)
				grounded = true
			}
			e.RecordAndNotifyDetailed(harness, req.Kind, "block", req.CWD, req.ToolName, findings, fb, meta)
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings, Grounded: grounded}
		}
		return PiHookResponse{Decision: "allow"}

	case "shell_egress":
		cmd := req.Text
		if strings.TrimSpace(cmd) == "" && req.Args != nil {
			if c, ok := req.Args["command"].(string); ok {
				cmd = c
			}
		}
		// If this session is grounded and the shell command invokes any non-loopback network client,
		// block immediately regardless of payload or encoding (pure local shell commands still pass).
		if shellCommandHasOutboundNetwork(cmd) {
			if rec, ok := e.IsSessionEgressGrounded(harness, req.SessionID); ok {
				e.backfillGroundedNav(harness, req.SessionID, req.CWD)
				reason := formatGroundedBlockReason(rec)
				e.RecordAndNotifyDetailed(harness, "shell_egress", "grounded", req.CWD, "shell", nil, ReasonSessionGrounded, EventMeta{
					SessionID:  req.SessionID,
					ReasonCode: ReasonSessionGrounded,
				})
				return PiHookResponse{Decision: "block", Reason: reason, Grounded: true}
			}
		}
		decision, reason, findings, meta := e.inspectShellNetworkEgressDetailed(req.CWD, cmd)
		meta.SessionID = req.SessionID
		if decision == "deny" || decision == "incomplete" {
			fb := ReasonPolicyBlock
			if decision == "incomplete" {
				fb = "media.incomplete"
			}
			grounded := false
			if decision == "deny" && shellCommandHasOutboundNetwork(cmd) && e.Cfg.GroundOnTripwireEnabled() && strings.TrimSpace(req.SessionID) != "" {
				ruleSummary := summarizeRuleList(findings)
				if len(findings) == 0 {
					ruleSummary = fb
				}
				e.GroundSessionEgressDetailed(harness, req.SessionID, "tripwire", "shell", ruleSummary, req.CWD)
				grounded = true
				reason += fmt.Sprintf(" — outbound egress for this session is now grounded (start a new session or run `egress-guard unlock %s`).", strings.TrimSpace(req.SessionID))
			}
			e.RecordAndNotifyDetailed(harness, "shell_egress", "block", req.CWD, "shell", findings, fb, meta)
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings, Grounded: grounded}
		}
		return PiHookResponse{Decision: "allow"}

	case "user_bash", "shell_before":
		cmd := req.Text
		if strings.TrimSpace(cmd) == "" && req.Args != nil {
			if c, ok := req.Args["command"].(string); ok {
				cmd = c
			}
		}
		decision, reason, findings, meta := e.inspectToolInvocationDetailed(req.CWD, "bash", map[string]any{"command": cmd}, false)
		meta.SessionID = req.SessionID
		if decision == "deny" || decision == "incomplete" {
			fb := ReasonPolicyBlock
			if decision == "incomplete" {
				fb = "media.incomplete"
			}
			e.RecordAndNotifyDetailed(harness, req.Kind, "block", req.CWD, "bash", findings, fb, meta)
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings}
		}
		return PiHookResponse{Decision: "allow"}

	case "input", "prompt", "context", "tool_result", "tool_after", "request", "http_request":
		// Prompts with attached files (e.g., OpenCode prompt.files) also inspect file paths & containers/media.
		if (req.Kind == "prompt" || req.Kind == "input") && len(req.Args) > 0 {
			decision, reason, findings, meta := e.inspectToolInvocationDetailed(req.CWD, "read_file", req.Args, false)
			meta.SessionID = req.SessionID
			if decision == "deny" || decision == "incomplete" {
				fb := ReasonPolicyBlock
				if decision == "incomplete" {
					fb = "media.incomplete"
				}
				e.RecordAuditEvent(harness, req.Kind, "block", req.CWD, "read_file", findings, fb, meta)
				return PiHookResponse{Decision: "block", Reason: reason, Findings: findings}
			}
		}
		if strings.TrimSpace(req.Text) == "" {
			return PiHookResponse{Decision: "allow"}
		}
		start := time.Now()
		findings, err := e.ScanBytes([]byte(req.Text), req.CWD, harnessTag+":"+req.Kind, "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    req.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return PiHookResponse{
				Decision:      "block",
				Reason:        fmt.Sprintf("egress-guard scan error: %v", err),
				SanitizedText: "[REDACTED BY EGRESS-GUARD: scanner error]",
			}
		}
		var blocked []Finding
		var warnings []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			} else {
				warnings = append(warnings, f)
			}
		}
		if len(blocked) > 0 {
			reason := summarizeFindings(blocked)
			evMeta := EventMeta{
				SessionID:  req.SessionID,
				ReasonCode: ReasonPolicyBlock,
				ElapsedMS:  time.Since(start).Milliseconds(),
				HasElapsed: true,
			}
			switch req.Kind {
			case "tool_result", "tool_after", "context", "request":
				e.RecordAndNotifyDetailed(harness, req.Kind, "sanitize", req.CWD, req.ToolName, blocked, ReasonPolicyBlock, evMeta)
				return PiHookResponse{
					Decision:      "sanitize",
					Reason:        reason,
					SanitizedText: fmt.Sprintf("[REDACTED BY EGRESS-GUARD: %s]", reason),
					Findings:      blocked,
				}
			case "http_request":
				e.RecordAndNotifyDetailed(harness, req.Kind, "block", req.CWD, req.ToolName, blocked, ReasonPolicyBlock, evMeta)
				return PiHookResponse{
					Decision:      "block",
					Reason:        reason,
					SanitizedText: fmt.Sprintf("[REDACTED BY EGRESS-GUARD: %s]", reason),
					Findings:      blocked,
				}
			default:
				e.RecordAuditEvent(harness, req.Kind, "block", req.CWD, req.ToolName, blocked, ReasonPolicyBlock, evMeta)
				return PiHookResponse{Decision: "block", Reason: reason, Findings: blocked}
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
