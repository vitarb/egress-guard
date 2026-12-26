package egress

import (
	"context"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const maxNetworkInspectDepth = 2

var (
	reLoopbackURL      = regexp.MustCompile(`(?i)^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$|\?)`)
	reInlineNetworkAPI = regexp.MustCompile(`(?i)\b(?:urllib|requests|httpx|aiohttp|http\.client|socket\.create_connection|socket\.socket|fetch\s*\(|http\.request|https\.request|net::http|curl_exec|lwp::|got\s*\(|axios\.)`)
	reInlineAnyHTTP    = regexp.MustCompile(`(?i)https?://[^\s'"]+`)
	pyNetMods          = map[string]bool{
		"requests": true, "httpx": true, "aiohttp": true,
		"urllib": true, "urllib.request": true, "urllib.parse": true, "urllib.error": true,
		"urllib3": true, "http": true, "http.client": true, "socket": true, "ssl": true,
	}
	rePyImportItem = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?$`)
	rePyFromImport = regexp.MustCompile(`^from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\s+(.+)$`)
	rePyPrintVer   = regexp.MustCompile(`^print\(\s*([^()]+?)\s*\)$`)
)

func isLoopbackURLString(s string) bool {
	return reLoopbackURL.MatchString(strings.TrimSpace(s))
}

// scanStringWithURLDecode scans raw text (and, when percent-encoding is present, its
// URL-query-decoded form) so secrets/PII exfiltrated in query strings cannot bypass via %2D/%3A.
func (e *Engine) scanStringWithURLDecode(cwd, location, raw string, blocked *[]Finding) {
	e.scanStringWithURLDecodeOpts(cwd, location, raw, false, blocked)
}

func (e *Engine) scanStringWithURLDecodeOpts(cwd, location, raw string, strictPAN bool, blocked *[]Finding) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	scanOne := func(s string) {
		f, err := e.ScanBytes([]byte(s), cwd, location, "", ScanOptions{
			Profile:            ProfileCloudSession,
			RepoRoot:           cwd,
			TreatAsText:        true,
			StrictUngroupedPAN: strictPAN,
		})
		if err != nil {
			return
		}
		for _, x := range f {
			if x.Action == ActionBlock && !x.Advisory {
				*blocked = append(*blocked, x)
			}
		}
	}
	scanOne(raw)
	if strings.Contains(raw, "%") {
		if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
			scanOne(dec)
		}
	}
}

// inspectUploadFile performs a bounded content & path check on any local file being
// uploaded or piped to an outbound network command (plain text, .env, PDF, Office, archive, or image).
func (e *Engine) inspectUploadFile(ctx context.Context, cwd, cmdBase, rawArg string, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	rawArg = strings.TrimSpace(rawArg)
	if rawArg == "" || rawArg == "-" || isURLString(rawArg) {
		return
	}
	resolved := resolveHookPath(cwd, rawArg)
	if resolved == "" {
		return
	}
	ext := sanitizeTargetExt(resolved)
	if pf := e.ScanPathOnly(cwd, resolved, "", ProfileCloudSession); len(pf) > 0 {
		*blocked = append(*blocked, pf...)
		diag.recordBlock(cmdBase, ext, 0, false)
		return
	}

	diskPath := expandUserPath(resolved)
	canonicalPath := diskPath
	if evalPath, err := filepath.EvalSymlinks(diskPath); err == nil {
		canonicalPath = evalPath
	}
	if canonicalPath != diskPath {
		if pf := e.ScanPathOnly(cwd, canonicalPath, "", ProfileCloudSession); len(pf) > 0 {
			*blocked = append(*blocked, pf...)
			diag.recordBlock(cmdBase, sanitizeTargetExt(canonicalPath), 0, false)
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
	fileSize := info.Size()
	if fileSize > maxContainerExpandedSize {
		*incomplete = true
		*incompleteReason = "Blocked by egress-guard: upload file exceeds 16 MiB pre-egress inspection cap."
		diag.recordIncomplete(ReasonUploadSizeCap, cmdBase, ext, fileSize, true)
		return
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxContainerExpandedSize+1))
	if rerr != nil || int64(len(data)) > maxContainerExpandedSize {
		*incomplete = true
		*incompleteReason = "Blocked by egress-guard: unreadable or oversized upload file."
		diag.recordIncomplete(ReasonUploadReadError, cmdBase, ext, fileSize, true)
		return
	}
	if ctx.Err() != nil {
		*incomplete = true
		*incompleteReason = "Incomplete upload inspection: hook deadline exceeded."
		diag.recordIncomplete(ReasonUploadDeadline, cmdBase, ext, fileSize, true)
		return
	}

	inSensitiveDir := e.isCanonicalInSensitiveMediaDir(canonicalPath)
	cres, serr := e.ScanContent(ctx, data, cwd, resolved, "", ScanOptions{
		Profile:       ProfileCloudSession,
		RepoRoot:      cwd,
		ScanMedia:     true,
		RequireMedia:  inSensitiveDir,
		MediaImageCap: 6,
		MediaDedup:    dedup,
	})
	if serr != nil {
		*incomplete = true
		*incompleteReason = "Blocked by egress-guard: upload file inspection failed."
		diag.recordIncomplete(ReasonUploadExtractFailed, cmdBase, ext, fileSize, true)
		return
	}
	for _, x := range cres.Findings {
		if x.Action == ActionBlock && !x.Advisory {
			*blocked = append(*blocked, x)
			diag.recordBlock(cmdBase, ext, fileSize, true)
		}
	}
	if cres.Incomplete {
		*incomplete = true
		rc := cres.ReasonCode
		if rc == "" {
			rc = ReasonUploadExtractFailed
		}
		diag.recordIncomplete(rc, cmdBase, ext, fileSize, true)
		if len(cres.Warnings) > 0 {
			*incompleteReason = "Incomplete upload inspection: " + cres.Warnings[0]
		} else {
			*incompleteReason = "Incomplete upload inspection."
		}
	}
}

func unwrapShellCommandWords(args []*syntax.Word) (string, []string) {
	cmd, rest, _ := unwrapShellPrefixesWithWords(args)
	return cmd, rest
}

func unwrapShellPrefixesWithWords(args []*syntax.Word) (string, []string, []*syntax.Word) {
	words := make([]string, 0, len(args))
	for _, w := range args {
		words = append(words, evalShellWord(w))
	}
	idx := 0
	for idx < len(words) {
		b := strings.ToLower(filepath.Base(words[idx]))
		switch b {
		case "command", "builtin", "exec", "nohup", "time":
			idx++
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				idx++
			}
			continue
		case "sudo":
			idx++
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				flag := words[idx]
				idx++
				switch flag {
				case "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U":
					if idx < len(words) {
						idx++
					}
				}
			}
			continue
		case "timeout":
			idx++
			for idx < len(words) && strings.HasPrefix(words[idx], "-") {
				flag := words[idx]
				idx++
				if flag == "-s" || flag == "--signal" || flag == "-k" || flag == "--kill-after" {
					if idx < len(words) {
						idx++
					}
				}
			}
			if idx < len(words) {
				idx++
			}
			continue
		case "env":
			idx++
			for idx < len(words) && (strings.HasPrefix(words[idx], "-") || strings.Contains(words[idx], "=")) {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(words) {
		return "", nil, nil
	}
	return strings.ToLower(filepath.Base(words[idx])), words[idx+1:], args[idx+1:]
}

func isHTTPClientCmd(cmdBase string) bool {
	switch cmdBase {
	case "curl", "wget", "http", "https", "xh", "httpie":
		return true
	}
	return false
}

func isStandaloneVersionOrHelpCmd(cmdBase string, args []string) bool {
	if len(args) != 1 {
		return false
	}
	a := args[0]
	switch cmdBase {
	case "gh", "glab", "gcloud", "az", "rclone":
		return a == "--version" || a == "version" || a == "--help" || a == "-h" || a == "help"
	case "aws":
		return a == "--version" || a == "--help" || a == "help"
	case "curl", "wget", "rsync":
		return a == "--version" || a == "-V" || a == "--help" || a == "-h"
	case "ssh":
		return a == "-V"
	}
	return false
}

// directNetworkCommand is shared by grounded-session decisions, pipeline
// source inspection, and the actual payload scanner.
func directNetworkCommand(cmdBase string, args []string) bool {
	if isStandaloneVersionOrHelpCmd(cmdBase, args) {
		return false
	}
	if isHTTPClientCmd(cmdBase) {
		return !isStrictlyLoopbackHTTPCommand(cmdBase, args)
	}
	if cmdBase == "scp" || cmdBase == "rsync" {
		return !isStrictlyLoopbackRemoteTransfer(args)
	}
	switch cmdBase {
	case "sftp", "ftp", "nc", "ncat", "netcat", "socat", "telnet",
		"gh", "glab", "aws", "gcloud", "az", "rclone", "s3cmd", "gsutil",
		"sendmail", "msmtp", "mail", "mailx", "ssh", "fly", "vercel", "netlify", "wrangler", "twine":
		return true
	case "npm", "pnpm", "yarn", "cargo", "docker", "podman":
		if len(args) == 2 && (args[0] == "publish" || args[0] == "push") && (args[1] == "--help" || args[1] == "-h") {
			return false
		}
		for _, a := range args {
			if a == "publish" || a == "push" {
				return true
			}
		}
	}
	return false
}

func isStrictlyLoopbackHTTPCommand(cmdBase string, args []string) bool {
	foundURL := false
	endFlags := false
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if !endFlags && a == "--" {
			endFlags = true
			continue
		}
		if !endFlags {
			flagName, flagVal, hasEq := strings.Cut(a, "=")
			switch flagName {
			case "-K", "--config", "--resolve", "--connect-to", "--doh-url", "--preproxy",
				"--socks4", "--socks4a", "--http-proxy", "--https-proxy", "--ftp-proxy":
				return false
			case "-x", "--proxy", "--socks5", "--socks5-hostname", "--url":
				if !hasEq {
					if i+1 >= len(args) {
						return false
					}
					i++
					flagVal = args[i]
				}
				if !isLoopbackURLString(flagVal) {
					return false
				}
				foundURL = foundURL || flagName == "--url"
				continue
			}
			if strings.HasPrefix(a, "-K") && len(a) > 2 {
				return false
			}
			if strings.HasPrefix(a, "-x") && len(a) > 2 {
				if !isLoopbackURLString(a[2:]) {
					return false
				}
				continue
			}
			if strings.HasPrefix(a, "-") {
				// Skip value of flags that take an argument (not a target URL).
				switch a {
				case "-X", "--request", "-H", "--header", "-d", "--data", "--data-binary", "--data-raw",
					"--data-urlencode", "-F", "--form", "--form-string", "-T", "--upload-file",
					"-o", "--output", "-u", "--user", "-A", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar",
					"--max-time", "-m", "--connect-timeout", "--post-data", "--post-file":
					i++
				case "-O":
					if cmdBase == "wget" {
						i++
					}
				}
				continue
			}
		}
		// Positional target: must be an explicit loopback HTTP(S) URL (not a variable or bare external host).
		if !isLoopbackURLString(a) {
			return false
		}
		foundURL = true
	}
	return foundURL
}

func isStrictlyLoopbackRemoteTransfer(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if a == "-i" || a == "-P" || a == "-F" || a == "-o" || a == "-e" {
				i++
			}
			continue
		}
		if colon := strings.IndexByte(a, ':'); colon > 0 && !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, ".") {
			host := a[:colon]
			if at := strings.LastIndexByte(host, '@'); at >= 0 {
				host = host[at+1:]
			}
			host = strings.Trim(strings.ToLower(host), "[]")
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				return false
			}
		}
	}
	return true
}

func extractCurlAndWgetUploadPaths(cmdBase string, args []string) []string {
	var paths []string
	if cmdBase == "curl" {
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch a {
			case "-T", "--upload-file":
				if i+1 < len(args) {
					paths = append(paths, args[i+1])
					i++
				}
			case "-F", "--form", "--form-string", "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode":
				if i+1 < len(args) {
					val := args[i+1]
					if idx := strings.Index(val, "=@"); idx >= 0 {
						fpart := val[idx+2:]
						if semi := strings.IndexByte(fpart, ';'); semi >= 0 {
							fpart = fpart[:semi]
						}
						paths = append(paths, fpart)
					} else if strings.HasPrefix(val, "@") && len(val) > 1 {
						paths = append(paths, val[1:])
					}
					i++
				}
			default:
				if strings.HasPrefix(a, "-F") && strings.Contains(a, "=@") {
					fpart := a[strings.Index(a, "=@")+2:]
					if semi := strings.IndexByte(fpart, ';'); semi >= 0 {
						fpart = fpart[:semi]
					}
					paths = append(paths, fpart)
				} else if strings.HasPrefix(a, "-d@") && len(a) > 3 {
					paths = append(paths, a[3:])
				} else if strings.HasPrefix(a, "-T") && len(a) > 2 {
					paths = append(paths, a[2:])
				}
			}
		}
	} else if cmdBase == "wget" {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--post-file" || a == "--body-file" {
				if i+1 < len(args) {
					paths = append(paths, args[i+1])
					i++
				}
			} else if strings.HasPrefix(a, "--post-file=") {
				paths = append(paths, strings.TrimPrefix(a, "--post-file="))
			} else if strings.HasPrefix(a, "--body-file=") {
				paths = append(paths, strings.TrimPrefix(a, "--body-file="))
			}
		}
	} else if cmdBase == "gh" || cmdBase == "glab" {
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-F" || a == "--body-file" || a == "--input" {
				if i+1 < len(args) {
					val := args[i+1]
					if idx := strings.Index(val, "=@"); idx >= 0 {
						paths = append(paths, val[idx+2:])
					} else if val != "-" {
						paths = append(paths, val)
					}
					i++
				}
			}
		}
	}
	return paths
}

type transferSourceEntry struct {
	raw  string
	word *syntax.Word
}

func extractTransferSourceEntries(args []string, words []*syntax.Word) []transferSourceEntry {
	var posArgs []transferSourceEntry
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if a == "-i" || a == "-P" || a == "-F" || a == "-o" || a == "-e" {
				i++
			}
			continue
		}
		posArgs = append(posArgs, transferSourceEntry{raw: a, word: words[i]})
	}
	if len(posArgs) < 2 {
		return nil
	}
	var srcs []transferSourceEntry
	for _, src := range posArgs[:len(posArgs)-1] {
		if !strings.Contains(src.raw, ":") {
			srcs = append(srcs, src)
		}
	}
	return srcs
}

// isPurePythonNetworkIntrospection matches only bounded pure Python network
// library import/from-import statements with optional print(<mod>.__version__)
// (including import aliases). Any other call, attribute, or module returns false.
func isPurePythonNetworkIntrospection(code string) bool {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 512 {
		return false
	}
	mods := map[string]bool{}
	vers := map[string]bool{}
	sawImport := false
	for _, raw := range strings.FieldsFunc(code, func(r rune) bool { return r == ';' || r == '\n' || r == '\r' }) {
		stmt := strings.TrimSpace(raw)
		if stmt == "" {
			continue
		}
		switch {
		case strings.HasPrefix(stmt, "import "):
			for _, part := range strings.Split(stmt[len("import "):], ",") {
				m := rePyImportItem.FindStringSubmatch(strings.TrimSpace(part))
				if m == nil || !pyNetMods[m[1]] {
					return false
				}
				sawImport = true
				if m[2] != "" {
					mods[m[2]] = true
				} else {
					mods[m[1]] = true
					if top, _, ok := strings.Cut(m[1], "."); ok {
						mods[top] = true
					}
				}
			}
		case strings.HasPrefix(stmt, "from "):
			fm := rePyFromImport.FindStringSubmatch(stmt)
			if fm == nil || !pyNetMods[fm[1]] {
				return false
			}
			for _, part := range strings.Split(fm[2], ",") {
				m := rePyImportItem.FindStringSubmatch(strings.TrimSpace(part))
				if m == nil || strings.Contains(m[1], ".") {
					return false
				}
				alias := m[1]
				if m[2] != "" {
					alias = m[2]
				}
				if m[1] == "__version__" {
					vers[alias] = true
				} else if pyNetMods[fm[1]+"."+m[1]] {
					mods[alias] = true
				} else {
					return false
				}
				sawImport = true
			}
		default:
			pm := rePyPrintVer.FindStringSubmatch(stmt)
			if pm == nil {
				return false
			}
			for _, arg := range strings.Split(pm[1], ",") {
				a := strings.TrimSpace(arg)
				if vers[a] {
					continue
				}
				if mod, ok := strings.CutSuffix(a, ".__version__"); ok && mods[mod] {
					continue
				}
				return false
			}
		}
	}
	return sawImport
}

func isInlineCodeLoopbackOnly(code string) bool {
	urls := reInlineAnyHTTP.FindAllString(code, -1)
	if len(urls) == 0 {
		return false
	}
	for _, u := range urls {
		if !isLoopbackURLString(u) {
			return false
		}
	}
	return true
}

func inlineCodeArgs(cmdBase string, args []string) []string {
	switch cmdBase {
	case "python", "python3", "node", "ruby", "perl", "php":
	default:
		return nil
	}
	isPython := cmdBase == "python" || cmdBase == "python3"
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if isPython && a == "-m" {
			break
		}
		if (a == "-c" || a == "-e" || a == "-r") && i+1 < len(args) {
			out = append(out, args[i+1])
			if isPython && a == "-c" {
				break
			}
			i++
			continue
		}
		if isPython && strings.HasPrefix(a, "-c") && len(a) > 2 {
			out = append(out, a[2:])
			break
		}
		if (cmdBase == "node" || cmdBase == "ruby" || cmdBase == "perl") && strings.HasPrefix(a, "-e") && len(a) > 2 {
			out = append(out, a[2:])
		}
		if cmdBase == "php" && strings.HasPrefix(a, "-r") && len(a) > 2 {
			out = append(out, a[2:])
		}
	}
	return out
}

func inlineCodeHasOutboundNetwork(cmdBase, code string) bool {
	if !reInlineNetworkAPI.MatchString(code) {
		return false
	}
	if (cmdBase == "python" || cmdBase == "python3") && isPurePythonNetworkIntrospection(code) {
		return false
	}
	return !isInlineCodeLoopbackOnly(code)
}

func unparseableOutboundToken(cmdLine string) string {
	low := strings.ToLower(cmdLine)
	for _, tok := range []string{"curl ", "wget ", "scp ", "rsync ", "gh ", "nc ", "ncat ", "http://", "https://"} {
		if strings.Contains(low, tok) {
			return tok
		}
	}
	return ""
}

func callHasOutboundNetworkDepth(cmdBase string, args []string, depth int) bool {
	if directNetworkCommand(cmdBase, args) {
		return true
	}
	if depth < maxNetworkInspectDepth {
		if cmdBase == "eval" && len(args) > 0 {
			if shellCommandHasOutboundNetworkDepth(strings.Join(args, " "), depth+1) {
				return true
			}
		}
		if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
			for i := 0; i < len(args); i++ {
				if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
					if shellCommandHasOutboundNetworkDepth(args[i+1], depth+1) {
						return true
					}
				}
			}
		}
	}
	for _, code := range inlineCodeArgs(cmdBase, args) {
		if inlineCodeHasOutboundNetwork(cmdBase, code) {
			return true
		}
	}
	return false
}

func nodeHasOutboundNetworkDepth(node syntax.Node, depth int) bool {
	if depth > maxNetworkInspectDepth {
		return false
	}
	found := false
	syntax.Walk(node, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		cmdBase, args := unwrapShellCommandWords(ce.Args)
		if callHasOutboundNetworkDepth(cmdBase, args, depth) {
			found = true
			return false
		}
		return true
	})
	return found
}

// shellCommandHasOutboundNetwork reports whether cmdLine invokes any non-loopback network
// client (curl/wget/scp/rsync/gh/nc/ssh or inline python/node HTTP client).
func shellCommandHasOutboundNetwork(cmdLine string) bool {
	return shellCommandHasOutboundNetworkDepth(cmdLine, 0)
}

func shellCommandHasOutboundNetworkDepth(cmdLine string, depth int) bool {
	if strings.TrimSpace(cmdLine) == "" || depth > maxNetworkInspectDepth {
		return false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(cmdLine), "cmd")
	if err != nil {
		return unparseableOutboundToken(cmdLine) != ""
	}
	return nodeHasOutboundNetworkDepth(prog, depth)
}

// inspectShellNetworkEgress inspects a shell command for outbound network exfiltration
// and egress-guard anti-tampering ONLY. Pure local commands run with zero friction.
func (e *Engine) inspectShellNetworkEgress(cwd, cmdLine string) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectShellNetworkEgressDetailed(cwd, cmdLine)
	return dec, reason, findings
}

func (e *Engine) inspectShellNetworkEgressDetailed(cwd, cmdLine string) (string, string, []Finding, EventMeta) {
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	return e.inspectShellNetworkEgressWithContextDetailed(ctx, cwd, cmdLine, newMediaDedupCache())
}

func (e *Engine) inspectShellNetworkEgressWithContextDetailed(ctx context.Context, cwd, cmdLine string, dedup *mediaDedupCache) (string, string, []Finding, EventMeta) {
	start := time.Now()
	var blocked []Finding
	incomplete := false
	incompleteReason := ""
	var diag inspectDiag
	e.inspectShellNetworkEgressDepth(ctx, cwd, cmdLine, 0, dedup, &blocked, &incomplete, &incompleteReason, &diag)
	elapsed := time.Since(start).Milliseconds()
	blocked = dedupeFindings(blocked)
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

func (e *Engine) inspectShellNetworkEgressDepth(ctx context.Context, cwd, cmdLine string, depth int, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	if strings.TrimSpace(cmdLine) == "" || depth > maxNetworkInspectDepth {
		return
	}
	addTamperBlock := func(cmdBase, desc, raw string) {
		*blocked = append(*blocked, Finding{
			RuleID:      "shell.guard-tamper",
			Category:    "secret",
			Description: desc,
			Action:      ActionBlock,
			Profile:     ProfileCloudSession,
			Location:    "shell-egress",
			Fingerprint: FingerprintValue("shell.guard-tamper", raw),
			Redacted:    "<REDACTED:CMD>",
			Source:      "hook",
		})
		diag.recordBlock(cmdBase, "", 0, false)
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(cmdLine), "cmd")
	if err != nil {
		// Unparseable shell command: still guard tamper & obvious network clients.
		low := strings.ToLower(cmdLine)
		tamperPath := false
		for _, f := range strings.Fields(cmdLine) {
			tok := strings.Trim(f, `"'`+"`"+`;()<>|&`)
			if e.isGuardStatePath(cwd, tok) {
				tamperPath = true
				break
			}
		}
		if tamperPath || strings.Contains(low, "egress-guard unlock") || strings.Contains(low, "egress-guard allow") || strings.Contains(low, "egress-guard pause") {
			addTamperBlock("egress-guard", "Agent shell command may not tamper with egress-guard state", "egress-guard-state")
			return
		}
		if tok := unparseableOutboundToken(cmdLine); tok != "" {
			before := len(*blocked)
			e.scanStringWithURLDecodeOpts(cwd, "shell-egress", cmdLine, true, blocked)
			if len(*blocked) > before {
				diag.recordBlock(strings.TrimSpace(tok), "", 0, false)
			}
		}
		return
	}

	hasGlobChars := strings.ContainsAny(cmdLine, "*?[")
	forEachSequentialUnit(prog, cwd, depth == 0, func(unit syntax.Node, unitCWD string, dirKnown bool) {
		resolveRelativeGlobs := depth == 0 && hasGlobChars && dirKnown
		inspectSourceNode := func(src syntax.Node) {
			// Scan literal command text in upstream pipe stage and inspect any local files it reads.
			var sb strings.Builder
			_ = syntax.NewPrinter().Print(&sb, src)
			e.scanStringWithURLDecodeOpts(unitCWD, "shell-egress-pipe", sb.String(), true, blocked)
			xargsUpstream := collectXargsUpstreamNodes(src)
			syntax.Walk(src, func(sub syntax.Node) bool {
				switch sn := sub.(type) {
				case *syntax.Redirect:
					if sn.Word != nil && (sn.Op == syntax.RdrIn || sn.Op == syntax.RdrInOut) {
						e.checkShellFileArg(ctx, unitCWD, "", evalShellWord(sn.Word), "shell-egress", shellReadUpload, false, nil, dedup, blocked, incomplete, incompleteReason, diag)
					}
				case *syntax.CallExpr:
					if len(sn.Args) == 0 {
						return true
					}
					cb, cargs, tailWords := unwrapShellPrefixesWithWords(sn.Args)
					if cb == "" {
						return true
					}
					pipedToXargs := xargsUpstream[sn]
					archiveSkip, archiveIdx, archiveMembers := parseArchiveCmd(cb, cargs)
					metadataOnly := isMetadataOnlyShellCmd(cb, cargs, pipedToXargs) || archiveSkip
					for _, item := range shellOperands(cb, cargs, tailWords, pipedToXargs) {
						if item.keyGenOutput != keyGenNone {
							if item.keyGenOutput == keyGenPrivateOutput && isStdoutPseudoPath(item.raw) {
								*blocked = append(*blocked, Finding{
									RuleID:      "file.key-material",
									Category:    "secret",
									Description: "Key-generation command writes private key directly to stdout",
									Action:      ActionBlock,
									Profile:     ProfileCloudSession,
									Location:    "shell-egress",
									Fingerprint: FingerprintValue("file.key-material", cb+":keyout:"+item.raw),
									Redacted:    "<REDACTED:CMD>",
									Source:      "hook",
								})
								diag.recordBlock(cb, "", 0, false)
								continue
							}
							if e.canSkipKeyGenOutput(unitCWD, cb, item.raw) {
								continue
							}
						}
						mode := shellReadUpload
						if metadataOnly || item.pathOnly {
							mode = shellReadPathOnly
						}
						if mode == shellReadUpload && archiveIdx >= 0 && len(archiveMembers) > 0 && item.argIndex != archiveIdx {
							// Member operands of unzip/tar name archive entries rather than disk files.
							mode = shellReadPathOnly
						}
						knownDir := (resolveRelativeGlobs && len(sn.Args) == len(cargs)+1) || filepath.IsAbs(item.raw) || strings.HasPrefix(item.raw, "~/")
						expand := knownDir && item.expand
						e.checkShellFileArg(ctx, unitCWD, cb, item.raw, "shell-egress", mode, expand, archiveMembers, dedup, blocked, incomplete, incompleteReason, diag)
					}
				}
				return true
			})
		}

		syntax.Walk(unit, func(node syntax.Node) bool {
			switch n := node.(type) {
			case *syntax.BinaryCmd:
				if (n.Op == syntax.Pipe || n.Op == syntax.PipeAll) && nodeHasOutboundNetworkDepth(n.Y, depth) {
					inspectSourceNode(n.X)
				}

			case *syntax.Stmt:
				for _, r := range n.Redirs {
					if r.Word == nil {
						continue
					}
					target := evalShellWord(r.Word)
					if e.isGuardStatePath(unitCWD, target) {
						addTamperBlock("", "Agent shell command may not access egress-guard state", target)
					}
				}
				// Check input redirects directly attached to a non-loopback network command (e.g. `curl -d @- https://... < secret.txt`).
				if len(n.Redirs) > 0 && n.Cmd != nil && nodeHasOutboundNetworkDepth(n.Cmd, depth) {
					for _, r := range n.Redirs {
						if r.Word != nil && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) {
							e.inspectUploadFile(ctx, unitCWD, "", evalShellWord(r.Word), dedup, blocked, incomplete, incompleteReason, diag)
						}
					}
				}

			case *syntax.CallExpr:
				if len(n.Args) == 0 {
					return true
				}
				cmdBase, args, tailWords := unwrapShellPrefixesWithWords(n.Args)
				if cmdBase == "" {
					return true
				}
				// Anti-tamper: local models may not clear egress-guard grounding/quarantine/allowlist state.
				if isGuardTamperSubcmd(cmdBase, args, n.Args) {
					addTamperBlock(cmdBase, "Agent shell command may not modify egress-guard state ("+args[0]+")", "egress-guard:"+args[0])
					return true
				}
				for _, a := range args {
					if e.isGuardStatePath(unitCWD, a) {
						addTamperBlock(cmdBase, "Agent shell command may not access egress-guard state directory", a)
						return true
					}
					if _, rhs, ok := strings.Cut(a, "="); ok && e.isGuardStatePath(unitCWD, rhs) {
						addTamperBlock(cmdBase, "Agent shell command may not access egress-guard state directory", rhs)
						return true
					}
				}
				// Recurse into nested `sh -c` / `bash -c` / `eval`.
				if cmdBase == "eval" && len(args) > 0 {
					e.inspectShellNetworkEgressDepth(ctx, unitCWD, strings.Join(args, " "), depth+1, dedup, blocked, incomplete, incompleteReason, diag)
					return true
				}
				if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
					for i := 0; i < len(args); i++ {
						if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
							e.inspectShellNetworkEgressDepth(ctx, unitCWD, args[i+1], depth+1, dedup, blocked, incomplete, incompleteReason, diag)
						}
					}
					return true
				}

				// Inline interpreter network exfiltration (python3 -c / node -e / etc.).
				if codes := inlineCodeArgs(cmdBase, args); len(codes) > 0 {

					for _, code := range codes {
						if e.inlineCodeTargetsGuardState(unitCWD, code) {
							addTamperBlock(cmdBase, "Inline script may not access egress-guard state", cmdBase+":tamper")
							continue
						}
						if !inlineCodeHasOutboundNetwork(cmdBase, code) {
							continue
						}
						before := len(*blocked)
						e.scanStringWithURLDecodeOpts(unitCWD, "shell-egress:"+cmdBase, code, true, blocked)
						if len(*blocked) > before {
							diag.recordBlock(cmdBase, "", 0, false)
						}
						for _, p := range e.inlineReadPaths(unitCWD, code) {
							e.inspectUploadFile(ctx, unitCWD, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
						}
					}
					return true
				}

				if !directNetworkCommand(cmdBase, args) {
					return true
				}

				scanNetworkCall := func(ce *syntax.CallExpr, cb string, cargs []string) {
					before := len(*blocked)
					var sb strings.Builder
					_ = syntax.NewPrinter().Print(&sb, ce)
					printed := sb.String()
					e.scanStringWithURLDecodeOpts(unitCWD, "shell-egress:"+cb, printed, true, blocked)
					joined := cb + " " + strings.Join(cargs, " ")
					if joined != printed {
						e.scanStringWithURLDecodeOpts(unitCWD, "shell-egress:"+cb, joined, true, blocked)
					}
					if len(*blocked) > before {
						diag.recordBlock(cb, "", 0, false)
					}
					syntax.Walk(ce, func(sub syntax.Node) bool {
						if cs, ok := sub.(*syntax.CmdSubst); ok {
							inspectSourceNode(cs)
							return false
						}
						return true
					})
				}

				scanNetworkCall(n, cmdBase, args)
				if cmdBase == "scp" || cmdBase == "rsync" {
					for _, src := range extractTransferSourceEntries(args, tailWords) {
						knownDir := (resolveRelativeGlobs && len(n.Args) == len(args)+1) || filepath.IsAbs(src.raw) || strings.HasPrefix(src.raw, "~/")
						expand := knownDir && src.word != nil && src.word.Lit() == src.raw
						e.checkShellFileArg(ctx, unitCWD, cmdBase, src.raw, "shell-egress", shellReadUpload, expand, nil, dedup, blocked, incomplete, incompleteReason, diag)
					}
					return true
				}

				for _, p := range extractCurlAndWgetUploadPaths(cmdBase, args) {
					e.inspectUploadFile(ctx, unitCWD, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
				}
			}
			return true
		})
	})
}
