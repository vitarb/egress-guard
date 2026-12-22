package egress

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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

// AgyQuarantineRecord marks an Antigravity conversation whose unsent trajectory
// contains a previously blocked USER_INPUT step (Antigravity retains rejected
// USER_INPUT steps in conversation history after PreInvocation termination).
// Never stores raw secret values — only rule summaries and metadata.
type AgyQuarantineRecord struct {
	ConversationID string `json:"conversation_id"`
	BlockedAt      string `json:"blocked_at"`
	Rules          string `json:"rules"`
}

func (e *Engine) agyQuarantineDir() string {
	return filepath.Join(e.Cfg.CacheDir, "agy-tainted")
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

func (e *Engine) agyQuarantinePath(conversationID string) string {
	name := safeConversationFilename(conversationID)
	if name == "" {
		return ""
	}
	return filepath.Join(e.agyQuarantineDir(), name)
}

func (e *Engine) isAgyConversationQuarantined(conversationID string) (*AgyQuarantineRecord, bool) {
	p := e.agyQuarantinePath(conversationID)
	if p == "" {
		return nil, false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var rec AgyQuarantineRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		// Fail closed on corrupt quarantine marker so tainted history cannot flush.
		return &AgyQuarantineRecord{
			ConversationID: conversationID,
			Rules:          "earlier blocked prompt",
		}, true
	}
	return &rec, true
}

func (e *Engine) quarantineAgyConversation(conversationID, rules string) {
	p := e.agyQuarantinePath(conversationID)
	if p == "" {
		return
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	rec := AgyQuarantineRecord{
		ConversationID: conversationID,
		BlockedAt:      time.Now().UTC().Format(time.RFC3339),
		Rules:          rules,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return
	}
	tmp := p + fmt.Sprintf(".tmp.%d", os.Getpid())
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// ListAgyQuarantined returns all currently quarantined Antigravity conversations.
func (e *Engine) ListAgyQuarantined() ([]AgyQuarantineRecord, error) {
	entries, err := os.ReadDir(e.agyQuarantineDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []AgyQuarantineRecord
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(e.agyQuarantineDir(), ent.Name()))
		if rerr != nil {
			continue
		}
		var rec AgyQuarantineRecord
		if json.Unmarshal(data, &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, nil
}

// UnquarantineAgy removes one or all Antigravity conversation quarantine markers.
func (e *Engine) UnquarantineAgy(conversationID string, all bool) (int, error) {
	if all {
		entries, err := os.ReadDir(e.agyQuarantineDir())
		if err != nil {
			if os.IsNotExist(err) {
				return 0, nil
			}
			return 0, err
		}
		removed := 0
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
				continue
			}
			if os.Remove(filepath.Join(e.agyQuarantineDir(), ent.Name())) == nil {
				removed++
			}
		}
		return removed, nil
	}
	p := e.agyQuarantinePath(conversationID)
	if p == "" {
		return 0, fmt.Errorf("empty conversation ID")
	}
	if err := os.Remove(p); err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return 1, nil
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
				return true, summarizeFindings(blocked)
			}
		}
	}
	return false, ""
}

var (
	// Ambiguous sensitive directories that warrant interactive force_ask in Antigravity.
	reAmbiguousConfigAccess = regexp.MustCompile(`(?i)(?:~/.config/|/\.config/(?:gh|opencode|egress-guard)|~/.aws/|~/.ssh/|~/.kube/)`)

	// Inline interpreter file-open patterns (python -c, node -e, ruby -e, perl -e, php -r).
	reInlineCodeFileAccess = regexp.MustCompile(`(?i)(?:open|read_text|read_bytes|readFileSync|readFile|File\.read|file_get_contents|Path)\s*\(\s*['"]([^'"]+)['"]`)
)

// sensitiveGlobProbes tests whether a shell wildcard argument (e.g. `.en?`, `.env*`, `id_*`, `*.key`)
// could match a known protected credential file.
var sensitiveGlobProbes = []string{
	".env",
	".envrc",
	".env.local",
	".env.production",
	".netrc",
	".npmrc",
	".pypirc",
	".git-credentials",
	".pgpass",
	".rclone.conf",
	".s3cfg",
	".vault-token",
	".mysql_history",
	".psql_history",
	"auth.json",
	"service.json",
	"swarm.toml",
	"pii-private.toml",
	"credentials.json",
	"kubeconfig",
	"id_rsa",
	"id_ed25519",
	"id_ecdsa",
	"id_dsa",
	"server.key",
	"private.pem",
	"keystore.p12",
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

func summarizeFindings(findings []Finding) string {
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
		return fmt.Sprintf("Blocked by egress-guard: %s (+%d more)", strings.Join(rules[:4], ", "), len(rules)-4)
	}
	return "Blocked by egress-guard: " + strings.Join(rules, ", ")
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

// evalShellWord reconstructs an unquoted shell word (evaluating quotes like `.e''nv` -> `.env`,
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
				for _, stmt := range x.Stmts {
					if call, ok := stmt.Cmd.(*syntax.CallExpr); ok && len(call.Args) >= 2 {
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
					}
				}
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
	for _, probe := range sensitiveGlobProbes {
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

// inspectShellCommand parses a shell command using mvdan.cc/sh/v3/syntax so actual command names,
// unquoted file arguments, brace expansions, command substitutions, redirects, and inline scripts
// are checked accurately without false positives on heredoc bodies, commit messages, or URLs.
func (e *Engine) inspectShellCommand(cwd, cmdLine string, blocked *[]Finding, ambiguous *bool, ambiguousReason *string) {
	if strings.TrimSpace(cmdLine) == "" {
		return
	}

	if f, err := e.ScanBytes([]byte(cmdLine), cwd, "shell-command", "", ScanOptions{
		Profile:     ProfileCloudSession,
		RepoRoot:    cwd,
		TreatAsText: true,
	}); err == nil {
		for _, x := range f {
			if x.Action == ActionBlock {
				*blocked = append(*blocked, x)
			}
		}
	}

	addShellBlock := func(ruleID, desc, raw string) {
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
	}

	checkFileArg := func(rawArg string) {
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
			lowExp := strings.ToLower(filepath.ToSlash(expanded))
			if strings.Contains(lowExp, "/agy-tainted") || strings.HasSuffix(lowExp, "agy-tainted") {
				addShellBlock("shell.guard-tamper", "Agent shell command may not access egress-guard quarantine state", expanded)
				return
			}
			if gm, gdesc := matchesSensitiveGlob(expanded, e.Cfg.Policy.ExtraSensitiveFileGlobs); gm {
				addShellBlock("shell.sensitive-glob", gdesc, expanded)
				return
			}
			resolved := resolveHookPath(cwd, expanded)
			if resolved == "" {
				continue
			}
			if pf := e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession); len(pf) > 0 {
				*blocked = append(*blocked, pf...)
				return
			}
			if reAmbiguousConfigAccess.MatchString(resolved) {
				*ambiguous = true
				*ambiguousReason = "Access to sensitive config directory requires explicit confirmation."
			}
		}
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(cmdLine), "cmd")
	if err != nil {
		low := strings.ToLower(cmdLine)
		if strings.Contains(low, "/proc/self/environ") || strings.Contains(low, "/proc/thread-self/environ") {
			addShellBlock("file.proc-environ", "Shell command accesses /proc/*/environ", "/proc/self/environ")
		}
		return
	}

	syntax.Walk(prog, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Redirect:
			if n.Word != nil {
				checkFileArg(evalShellWord(n.Word))
			}
			if n.Hdoc != nil {
				return false
			}

		case *syntax.DeclClause:
			variant := ""
			if n.Variant != nil {
				variant = strings.ToLower(n.Variant.Value)
			}
			switch variant {
			case "export":
				if len(n.Args) == 0 {
					addShellBlock("shell.env-dump", "Shell command dumps exported environment variables (export)", "export")
					return true
				}
				for _, a := range n.Args {
					if a.Value != nil && evalShellWord(a.Value) == "-p" {
						addShellBlock("shell.env-dump", "Shell command dumps exported environment variables (export -p)", "export -p")
						return true
					}
				}
			case "declare", "typeset":
				if len(n.Args) == 0 {
					addShellBlock("shell.env-dump", "Shell command dumps shell variables (declare)", variant)
					return true
				}
				for _, a := range n.Args {
					if a.Value != nil {
						v := evalShellWord(a.Value)
						if v == "-p" || v == "-x" || v == "-xp" || v == "-px" {
							addShellBlock("shell.env-dump", "Shell command dumps shell/environment variables ("+variant+" "+v+")", variant)
							return true
						}
					}
				}
			}

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			words := make([]string, 0, len(n.Args))
			for _, w := range n.Args {
				words = append(words, evalShellWord(w))
			}
			idx := 0
			for idx < len(words) {
				b := strings.ToLower(filepath.Base(words[idx]))
				switch b {
				case "command", "builtin", "exec", "nohup", "time", "sudo":
					idx++
					for idx < len(words) && strings.HasPrefix(words[idx], "-") {
						idx++
					}
					continue
				case "timeout":
					idx += 2
					continue
				}
				break
			}
			if idx >= len(words) {
				return true
			}

			cmdBase := strings.ToLower(filepath.Base(words[idx]))
			args := words[idx+1:]

			if cmdBase == "env" {
				subIdx := 0
				for subIdx < len(args) {
					a := args[subIdx]
					if strings.HasPrefix(a, "-") || strings.Contains(a, "=") {
						subIdx++
						continue
					}
					break
				}
				if subIdx >= len(args) {
					addShellBlock("shell.env-dump", "Shell command dumps process environment variables (env)", "env")
					return true
				}
				cmdBase = strings.ToLower(filepath.Base(args[subIdx]))
				args = args[subIdx+1:]
			}

			switch cmdBase {
			case "egress-guard":
				if len(args) > 0 && (args[0] == "unquarantine" || args[0] == "allow") {
					addShellBlock("shell.guard-tamper", "Agent shell command may not modify egress-guard allowlist or quarantine ("+args[0]+")", "egress-guard:"+args[0])
					return true
				}
			case "printenv":
				addShellBlock("shell.env-dump", "Shell command reads environment variables (printenv)", "printenv")
				return true
			case "export":
				if len(args) == 0 || (len(args) == 1 && args[0] == "-p") {
					addShellBlock("shell.env-dump", "Shell command dumps exported environment variables (export)", "export")
					return true
				}
			case "declare", "typeset":
				for _, a := range args {
					if a == "-p" || a == "-x" || a == "-xp" || a == "-px" {
						addShellBlock("shell.env-dump", "Shell command dumps shell/environment variables (declare)", "declare")
						return true
					}
				}
			case "set":
				if len(args) == 0 {
					addShellBlock("shell.env-dump", "Shell command dumps shell environment (set)", "set")
					return true
				}
			}

			if cmdBase == "python" || cmdBase == "python3" || cmdBase == "node" || cmdBase == "ruby" || cmdBase == "perl" || cmdBase == "php" {
				for i := 0; i < len(args); i++ {
					if (args[i] == "-c" || args[i] == "-e" || args[i] == "-r") && i+1 < len(args) {
						code := args[i+1]
						if strings.Contains(strings.ToLower(code), "/proc/self/environ") || strings.Contains(code, "os.environ") || strings.Contains(code, "process.env") {
							addShellBlock("shell.inline-env-read", "Inline script reads process environment variables", cmdBase+":env")
						}
						for _, m := range reInlineCodeFileAccess.FindAllStringSubmatch(code, -1) {
							if len(m) >= 2 {
								checkFileArg(m[1])
							}
						}
					}
				}
			}

			if cmdBase == "echo" || cmdBase == "printf" {
				return true
			}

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
				if isMessageOnlyFlag(cmdBase, prevFlag) {
					prevFlag = ""
					continue
				}
				prevFlag = ""
				checkFileArg(a)
			}
		}
		return true
	})
}

// inspectToolInvocation checks a tool call's arguments (paths, shell commands, written content).
// Returns (decision: "allow"|"deny"|"force_ask", reason, findings).
func (e *Engine) inspectToolInvocation(cwd, toolName string, args map[string]any) (string, string, []Finding) {
	var blocked []Finding
	ambiguous := false
	ambiguousReason := ""

	checkPath := func(rawPath string) {
		if isURLString(rawPath) {
			return
		}
		resolved := resolveHookPath(cwd, rawPath)
		if resolved == "" {
			return
		}
		if pf := e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession); len(pf) > 0 {
			blocked = append(blocked, pf...)
			return
		}
		if reAmbiguousConfigAccess.MatchString(resolved) {
			ambiguous = true
			ambiguousReason = "Access to sensitive config directory requires explicit confirmation."
		}
	}

	// Note: "target" is intentionally in contentKeys (not pathKeys) because edit_file uses Target for code snippets.
	pathKeys := map[string]bool{
		"path": true, "paths": true, "file_path": true, "filepath": true,
		"targetfile": true, "target_file": true, "absolute_path": true,
		"absolutepath": true, "filename": true, "file": true, "files": true,
		"dir": true, "directory": true, "searchpath": true, "search_path": true,
		"src": true, "dst": true, "source": true, "dest": true, "destination": true,
		"uri": true, "glob": true, "cwd": true,
	}
	cmdKeys := map[string]bool{
		"commandline": true, "command_line": true, "command": true, "cmd": true, "script": true,
	}
	contentKeys := map[string]bool{
		"content": true, "codecontent": true, "replacement": true, "target": true,
		"input": true, "patch": true, "text": true, "body": true, "prompt": true, "message": true,
	}

	var walkArgs func(key string, val any)
	walkArgs = func(key string, val any) {
		lk := strings.ToLower(key)
		switch v := val.(type) {
		case string:
			if pathKeys[lk] {
				checkPath(v)
			} else if cmdKeys[lk] {
				e.inspectShellCommand(cwd, v, &blocked, &ambiguous, &ambiguousReason)
			} else if contentKeys[lk] {
				if f, err := e.ScanBytes([]byte(v), cwd, "tool-arg:"+key, "", ScanOptions{
					Profile:     ProfileCloudSession,
					RepoRoot:    cwd,
					TreatAsText: true,
				}); err == nil {
					for _, x := range f {
						if x.Action == ActionBlock {
							blocked = append(blocked, x)
						}
					}
				}
			} else if len(v) >= 4 {
				if f, err := e.ScanBytes([]byte(v), cwd, "tool-arg:"+key, "", ScanOptions{
					Profile:     ProfileCloudSession,
					RepoRoot:    cwd,
					TreatAsText: true,
				}); err == nil {
					for _, x := range f {
						if x.Action == ActionBlock {
							blocked = append(blocked, x)
						}
					}
				}
			}
		case []any:
			for _, item := range v {
				walkArgs(key, item)
			}
		case map[string]any:
			for subK, subV := range v {
				walkArgs(subK, subV)
			}
		}
	}

	for k, v := range args {
		walkArgs(k, v)
	}

	if len(blocked) > 0 {
		return "deny", summarizeFindings(blocked), blocked
	}
	if ambiguous {
		return "force_ask", ambiguousReason, nil
	}
	return "allow", "", nil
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

	if isHookDisabled() {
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
		decision, reason, _ := e.inspectToolInvocation(payload.CWD, payload.ToolCall.Name, payload.ToolCall.Args)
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
		if rec, ok := e.isAgyConversationQuarantined(payload.ConversationID); ok {
			return terminateAgy(fmt.Sprintf(
				"Blocked by egress-guard: this conversation is quarantined (%s) because Antigravity retains earlier blocked prompts in history and would flush them to the cloud model. Start a new session (/new) to continue safely, or use local zero-egress `pi-safe` for sensitive material.",
				rec.Rules,
			))
		}

		// Layer 2: Defense-in-depth inspection of unsent steps in transcriptPath (after last PLANNER_RESPONSE).
		if tainted, reason := e.inspectUnsentAgyTranscript(payload.TranscriptPath, payload.CWD); tainted {
			e.quarantineAgyConversation(payload.ConversationID, reason)
			return terminateAgy(fmt.Sprintf(
				"Blocked by egress-guard: unsent conversation history contains blocked material (%s) that would flush to the cloud model. Conversation is now quarantined — start a new session (/new) to continue safely, or use local zero-egress `pi-safe` for sensitive material.",
				reason,
			))
		}

		if payload.InvocationNum != 0 || strings.TrimSpace(payload.LastUserInput) == "" {
			return json.Marshal(map[string]any{})
		}
		findings, err := e.ScanBytes([]byte(payload.LastUserInput), payload.CWD, "user-prompt", "", ScanOptions{
			Profile:     ProfileCloudSession,
			RepoRoot:    payload.CWD,
			TreatAsText: true,
		})
		if err != nil {
			return json.Marshal(map[string]any{})
		}
		var blocked []Finding
		for _, f := range findings {
			if f.Action == ActionBlock {
				blocked = append(blocked, f)
			}
		}
		if len(blocked) == 0 {
			return json.Marshal(map[string]any{})
		}
		summary := summarizeFindings(blocked)
		e.quarantineAgyConversation(payload.ConversationID, summary)
		return terminateAgy(
			summary + " — conversation quarantined so this blocked prompt cannot flush to the cloud on a later message. Start a new session (/new) to continue safely, or use local zero-egress `pi-safe` for sensitive material.",
		)

	default:
		return []byte("{}"), nil
	}
}

// HandleCodexHook processes Codex 0.179+ hook stdin JSON (UserPromptSubmit, PreToolUse, PostToolUse).
func (e *Engine) HandleCodexHook(raw []byte) ([]byte, error) {
	if isHookDisabled() {
		return []byte("{}"), nil
	}
	var payload struct {
		HookEventName string         `json:"hook_event_name"`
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
		return json.Marshal(map[string]any{
			"decision": "block",
			"reason":   summarizeFindings(blocked) + " (use local zero-egress `pi-safe` for sensitive data).",
		})

	case "PreToolUse":
		decision, reason, _ := e.inspectToolInvocation(payload.CWD, payload.ToolName, payload.ToolInput)
		if decision != "deny" {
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

// PiHookRequest is the generic JSON request sent by integrations/pi/egress-guard.ts
// over either CLI stdin or ephemeral Unix domain socket (serve-uds).
type PiHookRequest struct {
	Kind     string         `json:"kind"` // input | tool_call | user_bash | tool_result | context | request
	CWD      string         `json:"cwd,omitempty"`
	ToolName string         `json:"tool_name,omitempty"`
	Args     map[string]any `json:"args,omitempty"`
	Text     string         `json:"text,omitempty"`
}

// PiHookResponse is the generic JSON response returned to integrations/pi/egress-guard.ts.
type PiHookResponse struct {
	Decision      string    `json:"decision"` // allow | block | sanitize | warn
	Reason        string    `json:"reason,omitempty"`
	SanitizedText string    `json:"sanitized_text,omitempty"`
	Findings      []Finding `json:"findings,omitempty"`
}

// HandlePiHook processes Pi extension checks cleanly without ever echoing raw secrets.
func (e *Engine) HandlePiHook(req PiHookRequest) PiHookResponse {
	if isHookDisabled() {
		return PiHookResponse{Decision: "allow"}
	}
	switch req.Kind {
	case "tool_call":
		decision, reason, findings := e.inspectToolInvocation(req.CWD, req.ToolName, req.Args)
		if decision == "deny" {
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings}
		}
		return PiHookResponse{Decision: "allow"}

	case "user_bash":
		decision, reason, findings := e.inspectToolInvocation(req.CWD, "bash", map[string]any{"command": req.Text})
		if decision == "deny" {
			return PiHookResponse{Decision: "block", Reason: reason, Findings: findings}
		}
		return PiHookResponse{Decision: "allow"}

	case "input", "context", "tool_result", "request":
		if strings.TrimSpace(req.Text) == "" {
			return PiHookResponse{Decision: "allow"}
		}
		findings, err := e.ScanBytes([]byte(req.Text), req.CWD, "pi:"+req.Kind, "", ScanOptions{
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
			if req.Kind == "tool_result" || req.Kind == "context" || req.Kind == "request" {
				return PiHookResponse{
					Decision:      "sanitize",
					Reason:        reason,
					SanitizedText: fmt.Sprintf("[REDACTED BY EGRESS-GUARD: %s]", reason),
					Findings:      blocked,
				}
			}
			return PiHookResponse{Decision: "block", Reason: reason, Findings: blocked}
		}
		if len(warnings) > 0 {
			return PiHookResponse{Decision: "warn", Reason: fmt.Sprintf("Advisory PII warning (%d item(s))", len(warnings)), Findings: warnings}
		}
		return PiHookResponse{Decision: "allow"}

	default:
		return PiHookResponse{
			Decision:      "block",
			Reason:        fmt.Sprintf("Blocked by egress-guard: unrecognized Pi hook kind %q", req.Kind),
			SanitizedText: "[REDACTED BY EGRESS-GUARD: unrecognized Pi hook kind]",
		}
	}
}
