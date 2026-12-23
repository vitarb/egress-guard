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

var (
	reLoopbackURL      = regexp.MustCompile(`(?i)^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$|\?)`)
	reInlineNetworkAPI = regexp.MustCompile(`(?i)\b(?:urllib|requests|httpx|aiohttp|http\.client|socket\.create_connection|socket\.socket|fetch\s*\(|http\.request|https\.request|net::http|curl_exec|lwp::|got\s*\(|axios\.)`)
	reInlineLoopback   = regexp.MustCompile(`(?i)https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?`)
	reInlineAnyHTTP    = regexp.MustCompile(`(?i)https?://[^\s'"]+`)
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
	return unwrapShellPrefixes(args, true)
}

func unwrapShellPrefixes(args []*syntax.Word, unwrapEnv bool) (string, []string) {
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
			if !unwrapEnv {
				break
			}
			idx++
			for idx < len(words) && (strings.HasPrefix(words[idx], "-") || strings.Contains(words[idx], "=")) {
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(words) {
		return "", nil
	}
	return strings.ToLower(filepath.Base(words[idx])), words[idx+1:]
}

func isHTTPClientCmd(cmdBase string) bool {
	switch cmdBase {
	case "curl", "wget", "http", "https", "xh", "httpie":
		return true
	}
	return false
}

func isAlwaysNetworkEgressCmd(cmdBase string, args []string) bool {
	switch cmdBase {
	case "scp", "rsync", "sftp", "ftp", "nc", "ncat", "netcat", "socat", "telnet",
		"gh", "glab", "aws", "gcloud", "az", "rclone", "s3cmd", "gsutil",
		"sendmail", "msmtp", "mail", "mailx", "ssh", "fly", "vercel", "netlify", "wrangler", "twine":
		return true
	case "npm", "pnpm", "yarn", "cargo", "docker", "podman":
		for _, a := range args {
			if a == "publish" || a == "push" {
				return true
			}
		}
	}
	return false
}

func isStrictlyLoopbackHTTPCommand(args []string) bool {
	foundURL := false
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		// Reject if an external proxy is specified.
		if a == "-x" || a == "--proxy" || a == "--socks5" || a == "--socks5-hostname" {
			if i+1 < len(args) && !isLoopbackURLString(args[i+1]) {
				return false
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Skip value of flags that take an argument (not a target URL).
			switch a {
			case "-X", "--request", "-H", "--header", "-d", "--data", "--data-binary", "--data-raw",
				"--data-urlencode", "-F", "--form", "--form-string", "-T", "--upload-file",
				"-o", "--output", "-u", "--user", "-A", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar",
				"--max-time", "-m", "--connect-timeout", "--post-data", "--post-file", "-O":
				i++
			}
			continue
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

func extractTransferSourcePaths(args []string) []string {
	var posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if a == "-i" || a == "-P" || a == "-F" || a == "-o" || a == "-e" {
				i++
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	if len(posArgs) < 2 {
		return nil
	}
	var srcs []string
	for _, src := range posArgs[:len(posArgs)-1] {
		if !strings.Contains(src, ":") {
			srcs = append(srcs, src)
		}
	}
	return srcs
}

func nodeHasNonLoopbackNetworkCall(node syntax.Node) bool {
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
		if cmdBase == "" {
			return true
		}
		if isHTTPClientCmd(cmdBase) && !isStrictlyLoopbackHTTPCommand(args) {
			found = true
			return false
		}
		if cmdBase == "scp" || cmdBase == "rsync" {
			if !isStrictlyLoopbackRemoteTransfer(args) {
				found = true
				return false
			}
			return true
		}
		if isAlwaysNetworkEgressCmd(cmdBase, args) {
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
	if strings.TrimSpace(cmdLine) == "" || depth > 2 {
		return false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(cmdLine), "cmd")
	if err != nil {
		low := strings.ToLower(cmdLine)
		for _, tok := range []string{"curl ", "wget ", "scp ", "rsync ", "gh ", "nc ", "ncat ", "http://", "https://"} {
			if strings.Contains(low, tok) {
				return true
			}
		}
		return false
	}
	if nodeHasNonLoopbackNetworkCall(prog) {
		return true
	}
	found := false
	syntax.Walk(prog, func(n syntax.Node) bool {
		if found {
			return false
		}
		ce, ok := n.(*syntax.CallExpr)
		if !ok || len(ce.Args) == 0 {
			return true
		}
		cmdBase, args := unwrapShellCommandWords(ce.Args)
		if cmdBase == "eval" && len(args) > 0 {
			if shellCommandHasOutboundNetworkDepth(strings.Join(args, " "), depth+1) {
				found = true
				return false
			}
		}
		if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
			for i := 0; i < len(args); i++ {
				if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
					if shellCommandHasOutboundNetworkDepth(args[i+1], depth+1) {
						found = true
						return false
					}
				}
			}
		}
		if cmdBase == "python" || cmdBase == "python3" || cmdBase == "node" || cmdBase == "ruby" || cmdBase == "perl" || cmdBase == "php" {
			for i := 0; i < len(args); i++ {
				if (args[i] == "-c" || args[i] == "-e" || args[i] == "-r") && i+1 < len(args) {
					code := args[i+1]
					if !reInlineNetworkAPI.MatchString(code) {
						continue
					}
					urls := reInlineAnyHTTP.FindAllString(code, -1)
					if len(urls) > 0 {
						allLoop := true
						for _, u := range urls {
							if !reInlineLoopback.MatchString(u) {
								allLoop = false
								break
							}
						}
						if allLoop {
							continue
						}
					}
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

// inspectShellNetworkEgress inspects a shell command for outbound network exfiltration
// and egress-guard anti-tampering ONLY. Pure local commands run with zero friction.
func (e *Engine) inspectShellNetworkEgress(cwd, cmdLine string) (string, string, []Finding) {
	dec, reason, findings, _ := e.inspectShellNetworkEgressDetailed(cwd, cmdLine)
	return dec, reason, findings
}

func (e *Engine) inspectShellNetworkEgressDetailed(cwd, cmdLine string) (string, string, []Finding, EventMeta) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), hookInspectTimeout)
	defer cancel()
	var blocked []Finding
	incomplete := false
	incompleteReason := ""
	var diag inspectDiag
	e.inspectShellNetworkEgressDepth(ctx, cwd, cmdLine, 0, newMediaDedupCache(), &blocked, &incomplete, &incompleteReason, &diag)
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

func (e *Engine) inspectShellNetworkEgressDepth(ctx context.Context, cwd, cmdLine string, depth int, dedup *mediaDedupCache, blocked *[]Finding, incomplete *bool, incompleteReason *string, diag *inspectDiag) {
	if strings.TrimSpace(cmdLine) == "" || depth > 2 {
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
		if isGuardStatePath(low) || strings.Contains(low, "egress-guard unlock") || strings.Contains(low, "egress-guard allow") || strings.Contains(low, "egress-guard pause") {
			addTamperBlock("egress-guard", "Agent shell command may not tamper with egress-guard state", "egress-guard-state")
			return
		}
		for _, tok := range []string{"curl ", "wget ", "scp ", "rsync ", "gh ", "nc ", "ncat ", "http://", "https://"} {
			if strings.Contains(low, tok) {
				before := len(*blocked)
				e.scanStringWithURLDecodeOpts(cwd, "shell-egress", cmdLine, true, blocked)
				if len(*blocked) > before {
					diag.recordBlock(strings.TrimSpace(tok), "", 0, false)
				}
				break
			}
		}
		return
	}

	inspectSourceNode := func(src syntax.Node) {
		// Scan literal command text in upstream pipe stage and inspect any local files it reads.
		var sb strings.Builder
		_ = syntax.NewPrinter().Print(&sb, src)
		e.scanStringWithURLDecodeOpts(cwd, "shell-egress-pipe", sb.String(), true, blocked)
		syntax.Walk(src, func(sub syntax.Node) bool {
			switch sn := sub.(type) {
			case *syntax.Redirect:
				if sn.Word != nil && (sn.Op == syntax.RdrIn || sn.Op == syntax.RdrInOut) {
					e.inspectUploadFile(ctx, cwd, "", evalShellWord(sn.Word), dedup, blocked, incomplete, incompleteReason, diag)
				}
			case *syntax.CallExpr:
				if len(sn.Args) == 0 {
					return true
				}
				cb, cargs := unwrapShellCommandWords(sn.Args)
				if cb == "echo" || cb == "printf" {
					return true
				}
				for _, a := range cargs {
					if strings.HasPrefix(a, "-") {
						continue
					}
					e.inspectUploadFile(ctx, cwd, cb, a, dedup, blocked, incomplete, incompleteReason, diag)
				}
			}
			return true
		})
	}

	syntax.Walk(prog, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if (n.Op == syntax.Pipe || n.Op == syntax.PipeAll) && nodeHasNonLoopbackNetworkCall(n.Y) {
				inspectSourceNode(n.X)
			}

		case *syntax.Stmt:
			// Check input redirects directly attached to a non-loopback network command (e.g. `curl -d @- https://... < secret.txt`).
			if len(n.Redirs) > 0 && n.Cmd != nil && nodeHasNonLoopbackNetworkCall(n.Cmd) {
				for _, r := range n.Redirs {
					if r.Word != nil && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) {
						e.inspectUploadFile(ctx, cwd, "", evalShellWord(r.Word), dedup, blocked, incomplete, incompleteReason, diag)
					}
				}
			}

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			cmdBase, args := unwrapShellCommandWords(n.Args)
			if cmdBase == "" {
				return true
			}
			// Anti-tamper: local models may not clear egress-guard grounding/quarantine/allowlist state.
			if isGuardTamperSubcmd(cmdBase, args) {
				addTamperBlock(cmdBase, "Agent shell command may not modify egress-guard state ("+args[0]+")", "egress-guard:"+args[0])
				return true
			}
			for _, a := range args {
				if isGuardStatePath(a) {
					addTamperBlock(cmdBase, "Agent shell command may not access egress-guard state directory", a)
					return true
				}
			}
			// Recurse into nested `sh -c` / `bash -c` / `eval`.
			if cmdBase == "eval" && len(args) > 0 {
				e.inspectShellNetworkEgressDepth(ctx, cwd, strings.Join(args, " "), depth+1, dedup, blocked, incomplete, incompleteReason, diag)
				return true
			}
			if cmdBase == "sh" || cmdBase == "bash" || cmdBase == "zsh" || cmdBase == "dash" || cmdBase == "ksh" {
				for i := 0; i < len(args); i++ {
					if (args[i] == "-c" || args[i] == "-lc" || args[i] == "-ec") && i+1 < len(args) {
						e.inspectShellNetworkEgressDepth(ctx, cwd, args[i+1], depth+1, dedup, blocked, incomplete, incompleteReason, diag)
					}
				}
				return true
			}

			// Inline interpreter network exfiltration (python3 -c / node -e / etc.).
			if cmdBase == "python" || cmdBase == "python3" || cmdBase == "node" || cmdBase == "ruby" || cmdBase == "perl" || cmdBase == "php" {
				for i := 0; i < len(args); i++ {
					if (args[i] == "-c" || args[i] == "-e" || args[i] == "-r") && i+1 < len(args) {
						code := args[i+1]
						if strings.Contains(strings.ToLower(code), "egress-grounded") {
							addTamperBlock(cmdBase, "Inline script may not access egress-guard grounded state", cmdBase+":tamper")
							continue
						}
						if !reInlineNetworkAPI.MatchString(code) {
							continue
						}
						// Allow if inline script explicitly only hits loopback HTTP URLs.
						urls := reInlineAnyHTTP.FindAllString(code, -1)
						if len(urls) > 0 {
							allLoop := true
							for _, u := range urls {
								if !reInlineLoopback.MatchString(u) {
									allLoop = false
									break
								}
							}
							if allLoop {
								continue
							}
						}
						before := len(*blocked)
						e.scanStringWithURLDecodeOpts(cwd, "shell-egress:"+cmdBase, code, true, blocked)
						if len(*blocked) > before {
							diag.recordBlock(cmdBase, "", 0, false)
						}
						for _, m := range reInlineCodeFileAccess.FindAllStringSubmatch(code, -1) {
							if len(m) >= 2 {
								e.inspectUploadFile(ctx, cwd, cmdBase, m[1], dedup, blocked, incomplete, incompleteReason, diag)
							}
						}
					}
				}
				return true
			}

			if isHTTPClientCmd(cmdBase) {
				if isStrictlyLoopbackHTTPCommand(args) {
					return true
				}
				before := len(*blocked)
				e.scanStringWithURLDecodeOpts(cwd, "shell-egress:"+cmdBase, strings.Join(args, " "), true, blocked)
				if len(*blocked) > before {
					diag.recordBlock(cmdBase, "", 0, false)
				}
				for _, p := range extractCurlAndWgetUploadPaths(cmdBase, args) {
					e.inspectUploadFile(ctx, cwd, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
				}
				return true
			}

			if cmdBase == "scp" || cmdBase == "rsync" {
				if isStrictlyLoopbackRemoteTransfer(args) {
					return true
				}
				before := len(*blocked)
				e.scanStringWithURLDecodeOpts(cwd, "shell-egress:"+cmdBase, strings.Join(args, " "), true, blocked)
				if len(*blocked) > before {
					diag.recordBlock(cmdBase, "", 0, false)
				}
				for _, src := range extractTransferSourcePaths(args) {
					e.inspectUploadFile(ctx, cwd, cmdBase, src, dedup, blocked, incomplete, incompleteReason, diag)
				}
				return true
			}

			if isAlwaysNetworkEgressCmd(cmdBase, args) {
				before := len(*blocked)
				e.scanStringWithURLDecodeOpts(cwd, "shell-egress:"+cmdBase, strings.Join(args, " "), true, blocked)
				if len(*blocked) > before {
					diag.recordBlock(cmdBase, "", 0, false)
				}
				for _, p := range extractCurlAndWgetUploadPaths(cmdBase, args) {
					e.inspectUploadFile(ctx, cwd, cmdBase, p, dedup, blocked, incomplete, incompleteReason, diag)
				}
				return true
			}
		}
		return true
	})
}
