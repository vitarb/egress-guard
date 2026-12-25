package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/vitarb/egress-guard/internal/egress"
)

func usage() {
	fmt.Fprintf(os.Stderr, `egress-guard %s — lightweight local secret & PII egress guard

Usage:
  egress-guard scan [--profile cloud-session|git-private|public-strict] [--stdin|--stdin-json] [--location NAME] [--format text|json] [--deep] [--strict-paths] [--media|--no-media] [--ocr-pdf-pages N] [paths...]
  egress-guard git-hook pre-commit
  egress-guard git-hook commit-msg <msg-file>
  egress-guard git-hook pre-push [--profile PROFILE] [remote-name] [remote-url]
  egress-guard hook <agy|claude|codex|pi|opencode|gemini|cursor|windsurf>
  egress-guard serve-uds <socket-path>
  egress-guard allow --repo PATH --path RELPATH --rule RULE_ID --fingerprint FP [--reason TEXT]
  egress-guard unlock [--list | --json | --all | [--harness NAME] [--mode quarantined|grounded] <session-id>]
  egress-guard pause [--for DURATION] [--status] [--json]
  egress-guard resume
  egress-guard events [-n N] [--json] [--verbose] [--clear]
  egress-guard investigate [--latest | --event-id ID | --session-id ID [--source-harness NAME]] [--harness NAME] [--model MODEL] [--print-argv | --print-prompt | --probe] [--json]
  egress-guard setup-media [--venv DIR] [--model-dir DIR] [--model-bundle PATH] [--threads N] [--no-config]
  egress-guard doctor-check
  egress-guard version
`, egress.Version)
}

func printResultText(w io.Writer, res *egress.ScanResult) {
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "[egress-guard] WARN: %s\n", warn)
	}
	if len(res.Findings) == 0 && !res.Incomplete {
		return
	}
	for _, f := range res.Findings {
		loc := f.Location
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		if f.Commit != "" && !strings.HasPrefix(loc, "commit:") && !strings.HasPrefix(loc, "tag:") {
			loc = fmt.Sprintf("%s (%s)", loc, f.Commit)
		}
		tag := strings.ToUpper(string(f.Action))
		if f.Advisory {
			tag = "ADVISORY"
		}
		fmt.Fprintf(w, "[egress-guard] %s %s  loc=%s  fp=%s  val=%s  (%s)\n",
			tag, f.RuleID, loc, f.Fingerprint, f.Redacted, f.Description)
	}
	if res.Blocked {
		fmt.Fprintf(w, "[egress-guard] BLOCKED (profile=%s, findings=%d). To allow a verified false positive, run `egress-guard allow --repo ... --path ... --rule ... --fingerprint ...`.\n",
			res.Profile, len(res.Findings))
	} else if res.Incomplete {
		fmt.Fprintf(w, "[egress-guard] INCOMPLETE SCAN (profile=%s). Review warnings above.\n", res.Profile)
	}
}

func emitResult(res *egress.ScanResult, format string) int {
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		if res.Blocked || res.Incomplete || len(res.Findings) > 0 || len(res.Warnings) > 0 {
			printResultText(os.Stderr, res)
		}
	}
	return res.ExitCode()
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	profileStr := fs.String("profile", string(egress.ProfilePublicStrict), "Enforcement profile: cloud-session|git-private|public-strict")
	useStdin := fs.Bool("stdin", false, "Read content from stdin")
	useStdinJSON := fs.Bool("stdin-json", false, "Read {items:[{location,text}]} JSON batch from stdin")
	location := fs.String("location", "stdin", "Logical location name when using --stdin")
	format := fs.String("format", "text", "Output format: text|json")
	deep := fs.Bool("deep", false, "Run optional CPU-only GLiNER2 advisory prose reviewer (public-strict only)")
	strictPaths := fs.Bool("strict-paths", false, "Also flag configured allowed_infra_paths (for public social copy)")
	scanMedia := fs.Bool("media", false, "Also run optional image OCR/barcode scanning during directory walks")
	noMedia := fs.Bool("no-media", false, "Disable optional media OCR/barcode scanning even on direct image targets")
	ocrPDFPages := fs.Int("ocr-pdf-pages", 0, "Rasterize and OCR up to N pages per PDF (even pages with existing text)")
	repoRoot := fs.String("repo", "", "Optional repository root for allowlist matching")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}

	profile := egress.Profile(*profileStr)
	if !egress.ValidProfile(profile) {
		fmt.Fprintf(os.Stderr, "invalid profile: %q\n", *profileStr)
		return egress.ExitIncomplete
	}

	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	ctx := context.Background()

	opts := egress.ScanOptions{
		Profile:     profile,
		RepoRoot:    *repoRoot,
		Deep:        *deep,
		StrictPaths: *strictPaths,
		ScanMedia:   *scanMedia && !*noMedia,
		NoMedia:     *noMedia,
		OCRPDFPages: *ocrPDFPages,
	}

	if *useStdinJSON {
		data, rerr := io.ReadAll(os.Stdin)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] read stdin: %v\n", rerr)
			return egress.ExitIncomplete
		}
		var batch struct {
			Items []egress.BatchItem `json:"items"`
		}
		if jerr := json.Unmarshal(data, &batch); jerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] parse --stdin-json: %v\n", jerr)
			return egress.ExitIncomplete
		}
		res, _ := eng.ScanBatchWithAdvisory(ctx, batch.Items, opts)
		return emitResult(res, *format)
	}

	if *useStdin {
		data, rerr := io.ReadAll(os.Stdin)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] read stdin: %v\n", rerr)
			return egress.ExitIncomplete
		}
		res, _ := eng.ScanTextWithAdvisory(ctx, string(data), *repoRoot, *location, opts)
		return emitResult(res, *format)
	}

	targets := fs.Args()
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "specify paths to scan, --stdin, or --stdin-json")
		return egress.ExitIncomplete
	}
	res, _ := eng.ScanPaths(ctx, targets, opts)
	return emitResult(res, *format)
}

func cmdGitHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard git-hook <pre-commit|commit-msg|pre-push>")
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	ctx := context.Background()

	switch args[0] {
	case "pre-commit":
		res, _ := eng.RunGitPreCommit(ctx)
		if res != nil && res.Blocked {
			cwd, _ := os.Getwd()
			eng.RecordAndNotify("Git", "pre-commit", "block", cwd, "", res.Findings, "git.block")
		}
		return emitResult(res, "text")
	case "commit-msg":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: egress-guard git-hook commit-msg <msg-file>")
			return egress.ExitIncomplete
		}
		res, _ := eng.RunGitCommitMsg(ctx, args[1])
		return emitResult(res, "text")
	case "pre-push":
		fs := flag.NewFlagSet("pre-push", flag.ContinueOnError)
		prof := fs.String("profile", "", "Optional profile override (default: resolve remote visibility)")
		if err := fs.Parse(args[1:]); err != nil {
			return egress.ExitIncomplete
		}
		rem := fs.Args()
		remoteName, remoteURL := "", ""
		if len(rem) >= 1 {
			remoteName = rem[0]
		}
		if len(rem) >= 2 {
			remoteURL = rem[1]
		}
		res, _ := eng.RunGitPrePush(ctx, remoteName, remoteURL, os.Stdin, egress.Profile(*prof))
		if res != nil && res.Blocked {
			cwd, _ := os.Getwd()
			eng.RecordAndNotify("Git", "pre-push", "block", cwd, "", res.Findings, "git.block")
		}
		return emitResult(res, "text")
	default:
		fmt.Fprintf(os.Stderr, "unknown git-hook: %s\n", args[0])
		return egress.ExitIncomplete
	}
}

func cmdHook(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard hook <agy|claude|codex|pi|opencode|gemini|cursor|windsurf>")
		return egress.ExitIncomplete
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		if args[0] != "windsurf" {
			fmt.Fprint(os.Stdout, "{}")
		}
		return 0
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		if args[0] != "windsurf" {
			fmt.Fprint(os.Stdout, "{}")
		}
		return 0
	}
	eng := egress.NewEngine(cfg)

	switch args[0] {
	case "agy":
		out, err := eng.HandleAgyHook(raw)
		if err != nil || len(out) == 0 {
			fmt.Fprint(os.Stdout, "{}")
			return 0
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "claude":
		out, err := eng.HandleClaudeHook(raw)
		if err != nil || len(out) == 0 {
			fmt.Fprint(os.Stdout, "{}")
			return 0
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "codex":
		out, err := eng.HandleCodexHook(raw)
		if err != nil || len(out) == 0 {
			fmt.Fprint(os.Stdout, "{}")
			return 0
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "pi", "opencode":
		var req egress.PiHookRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(egress.PiHookResponse{
				Decision:      "block",
				Reason:        "invalid JSON request",
				SanitizedText: "[REDACTED BY EGRESS-GUARD: invalid JSON]",
			})
			return 0
		}
		var resp egress.PiHookResponse
		if args[0] == "opencode" {
			resp = eng.HandleOpenCodeHook(req)
		} else {
			resp = eng.HandlePiHook(req)
		}
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return 0
	case "gemini":
		out, err := eng.HandleGeminiHook(raw)
		if err != nil || len(out) == 0 {
			fmt.Fprint(os.Stdout, `{"decision":"allow"}`)
			return 0
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "cursor":
		out, err := eng.HandleCursorHook(raw)
		if err != nil || len(out) == 0 {
			fmt.Fprint(os.Stdout, `{"continue":true,"permission":"allow"}`)
			return 0
		}
		_, _ = os.Stdout.Write(out)
		return 0
	case "windsurf":
		code, msg := eng.HandleWindsurfHook(raw)
		if msg != "" {
			fmt.Fprintln(os.Stderr, msg)
		}
		return code
	default:
		fmt.Fprintf(os.Stderr, "unknown hook harness: %s\n", args[0])
		return egress.ExitIncomplete
	}
}

func cmdServeUDS(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard serve-uds <socket-path>")
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := eng.ServePiUDS(ctx, args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] serve-uds error: %v\n", err)
		return egress.ExitIncomplete
	}
	return 0
}

func cmdAllow(args []string) int {
	fs := flag.NewFlagSet("allow", flag.ContinueOnError)
	repo := fs.String("repo", "", "Repository root path (or '*')")
	relPath := fs.String("path", "", "Relative file path within repo (or '*')")
	ruleID := fs.String("rule", "", "Exact rule_id to allow")
	fp := fs.String("fingerprint", "", "Exact finding fingerprint")
	reason := fs.String("reason", "", "Short human justification")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	if *ruleID == "" || *fp == "" || (*repo == "" && *relPath == "") {
		fmt.Fprintln(os.Stderr, "required flags: --repo, --path, --rule, --fingerprint")
		return egress.ExitIncomplete
	}
	if *repo != "" && *repo != "*" {
		if abs, err := filepath.Abs(*repo); err == nil {
			*repo = abs
		}
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	if err := cfg.AddAllowEntry(egress.AllowEntry{
		Repo:        *repo,
		RelPath:     *relPath,
		RuleID:      *ruleID,
		Fingerprint: *fp,
		Reason:      *reason,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] save allowlist failed: %v\n", err)
		return egress.ExitIncomplete
	}
	fmt.Printf("Added allowlist exception (%s %s %s) to %s\n", *ruleID, *fp, *relPath, cfg.AllowPath)
	return 0
}

func cmdUnlock(args []string) int {
	fs := flag.NewFlagSet("unlock", flag.ContinueOnError)
	list := fs.Bool("list", false, "List all quarantined and egress-grounded sessions (default when no session ID is given)")
	asJSON := fs.Bool("json", false, "Emit locked sessions as a JSON array")
	all := fs.Bool("all", false, "Unlock all quarantined and egress-grounded sessions")
	harness := fs.String("harness", "", "Optional harness filter (e.g. opencode, agy, pi, claude)")
	mode := fs.String("mode", "", "Optional lock mode filter (quarantined | grounded)")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)

	rem := fs.Args()
	if *list || *asJSON || (!*all && len(rem) == 0) {
		recs, lerr := eng.ListLockedSessions()
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] list locked sessions failed: %v\n", lerr)
			return egress.ExitIncomplete
		}
		if *asJSON {
			if recs == nil {
				recs = []egress.LockedSession{}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(recs)
			return 0
		}
		if len(recs) == 0 {
			fmt.Println("No locked sessions.")
			return 0
		}
		for _, r := range recs {
			ws := r.Workspace
			if ws == "" {
				ws = "-"
			}
			fmt.Printf("%-11s  %-11s  %-14s  %s  (%s)  [%s]\n",
				r.Mode, r.HarnessDisplay, ws, r.Summary, r.LockedAt, r.SessionID)
		}
		return 0
	}

	if *all {
		q, g, uerr := eng.UnlockSessionScoped("", *harness, *mode, true)
		if uerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] unlock failed: %v\n", uerr)
			return egress.ExitIncomplete
		}
		fmt.Printf("Unlocked %d session(s) (%d quarantined, %d egress-grounded).\n", q+g, q, g)
		if q > 0 {
			fmt.Println("Note: for Antigravity/Claude conversations with unsent blocked transcript history, starting /new or /clear is still recommended.")
		}
		return 0
	}

	sid := rem[0]
	q, g, uerr := eng.UnlockSessionScoped(sid, *harness, *mode, false)
	if uerr != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] unlock failed: %v\n", uerr)
		return egress.ExitIncomplete
	}
	if q == 0 && g == 0 {
		fmt.Printf("Session %s was not locked.\n", sid)
		return 0
	}
	var parts []string
	if g > 0 {
		parts = append(parts, "egress-grounded")
	}
	if q > 0 {
		parts = append(parts, "quarantined")
	}
	fmt.Printf("Unlocked session %s (%s).\n", sid, strings.Join(parts, " + "))
	if q > 0 {
		fmt.Println("Note: if unsent transcript history still contains blocked content, start /new or /clear to avoid re-quarantine.")
	}
	return 0
}

func cmdPause(args []string) int {
	fs := flag.NewFlagSet("pause", flag.ContinueOnError)
	durStr := fs.String("for", "", "Optional auto-resume duration (e.g. 15m, 1h); omit to pause until resumed")
	statusOnly := fs.Bool("status", false, "Print current pause state without changing it")
	asJSON := fs.Bool("json", false, "Emit pause state as JSON")
	reason := fs.String("reason", "", "Optional operator note")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)

	emit := func(st egress.PauseState) int {
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		if !st.Paused {
			fmt.Println("Egress Guard agent hooks are active.")
			return 0
		}
		if st.ExpiresAt != "" {
			fmt.Printf("Egress Guard agent hooks paused until %s (Git hooks remain active).\n", st.ExpiresAt)
		} else {
			fmt.Println("Egress Guard agent hooks disabled until resumed (Git hooks remain active).")
		}
		return 0
	}

	if *statusOnly {
		return emit(eng.GetPauseState())
	}

	var dur time.Duration
	if strings.TrimSpace(*durStr) != "" {
		parsed, perr := time.ParseDuration(strings.TrimSpace(*durStr))
		if perr != nil || parsed <= 0 {
			fmt.Fprintf(os.Stderr, "[egress-guard] invalid --for duration %q (use e.g. 15m, 1h)\n", *durStr)
			return egress.ExitIncomplete
		}
		dur = parsed
	}
	st, serr := eng.SetPaused(dur, *reason)
	if serr != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] pause failed: %v\n", serr)
		return egress.ExitIncomplete
	}
	return emit(st)
}

func cmdResume(args []string) int {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit pause state as JSON")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	if err := eng.ClearPaused(); err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] resume failed: %v\n", err)
		return egress.ExitIncomplete
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(egress.PauseState{Paused: false})
		return 0
	}
	fmt.Println("Egress Guard agent hooks resumed.")
	return 0
}

func cmdDoctorCheck() int {
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: config load error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	fakeDB := "postgres://" + "appuser:SuperSecretPass9912@db.internal.local:5432/prod"
	sample := "token=" + fakeGH + "\ndb=" + fakeDB + "\n"

	res, err := eng.ScanTextWithAdvisory(context.Background(), sample, "", "synthetic-check", egress.ScanOptions{
		Profile: egress.ProfilePublicStrict,
	})
	if err != nil || !res.Blocked {
		fmt.Fprintln(os.Stderr, "FAIL: synthetic secret check did not block")
		return egress.ExitIncomplete
	}
	b, _ := json.Marshal(res)
	s := string(b)
	if strings.Contains(s, fakeGH) || strings.Contains(s, "SuperSecretPass9912") {
		fmt.Fprintln(os.Stderr, "FAIL: raw secret value leaked into JSON diagnostic output")
		return egress.ExitIncomplete
	}
	fmt.Printf("OK: egress-guard %s blocked %d synthetic finding(s) with zero raw secret echo\n", egress.Version, len(res.Findings))

	// Environment & hook wiring status summary (strictly read-only, never prints secret values).
	home, _ := os.UserHomeDir()
	pdfStatus := "missing (install poppler-utils for PDF inspection)"
	if p := egress.ResolvePDFToText(); p != "" {
		pdfStatus = "ready (" + p + ")"
	}
	fmt.Printf("  pdftotext:     %s\n", pdfStatus)

	ppmStatus := "missing (install poppler-utils for scanned-PDF OCR)"
	ppmBin := egress.ResolvePDFToPPM()
	if ppmBin != "" {
		ppmStatus = "ready (" + ppmBin + ")"
	}
	fmt.Printf("  pdftoppm:      %s\n", ppmStatus)

	mediaCtx, mediaCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer mediaCancel()
	mh := eng.CheckMediaHealth(mediaCtx)
	fmt.Printf("  media OCR/QR:  %s\n", mh.Detail)

	mediaFailed := false
	if mh.Configured {
		if !mh.Ready {
			fmt.Fprintln(os.Stderr, "FAIL: media OCR/barcode helper is configured in policy.toml but unavailable")
			mediaFailed = true
		} else {
			tSelf := time.Now()
			if err := runDoctorMediaSelfTests(mediaCtx, eng, ppmBin != ""); err != nil {
				fmt.Fprintf(os.Stderr, "FAIL: media self-test failed: %v\n", err)
				mediaFailed = true
			} else {
				dtMS := time.Since(tSelf).Milliseconds()
				extra := ""
				if ppmBin != "" {
					extra = ", scanned-PDF"
				}
				if dtMS > 3000 {
					fmt.Printf("  media verify:  PASS (independent OCR, QR, clean-image%s fixtures; %dms — SLOW: check cgroup CPU/RAM throttling; zero raw echo)\n", extra, dtMS)
				} else {
					fmt.Printf("  media verify:  PASS (independent OCR, QR, clean-image%s fixtures; %dms; zero raw echo)\n", extra, dtMS)
				}
			}
		}
	}

	privStatus := "not configured (optional)"
	if info, err := os.Stat(cfg.PrivatePath); err == nil {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			privStatus = fmt.Sprintf("WARN loose permissions %04o (run chmod 600)", perm)
		} else {
			privStatus = fmt.Sprintf("configured (mode %04o)", perm)
		}
	}
	fmt.Printf("  pii-private:   %s\n", privStatus)

	gitHooks := []string{}
	if out, err := exec.Command("git", "config", "--global", "--get-regexp", `^hook\.egress-guard`).Output(); err == nil {
		for _, ln := range strings.Split(string(out), "\n") {
			if strings.Contains(ln, ".event ") {
				fields := strings.Fields(ln)
				if len(fields) >= 2 {
					gitHooks = append(gitHooks, fields[1])
				}
			}
		}
	}
	if len(gitHooks) > 0 {
		fmt.Printf("  git hooks:     %s\n", strings.Join(gitHooks, ", "))
	} else {
		fmt.Printf("  git hooks:     none configured in ~/.gitconfig\n")
	}

	checkWired := func(label, p, needle string) {
		if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), needle) {
			fmt.Printf("  %-14s wired (%s)\n", label+":", filepath.Base(p))
		} else {
			fmt.Printf("  %-14s not wired\n", label+":")
		}
	}
	if home != "" {
		xdgCfg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
		if xdgCfg == "" {
			xdgCfg = filepath.Join(home, ".config")
		}
		checkWired("Antigravity", filepath.Join(home, ".gemini", "config", "hooks.json"), "egress-guard")
		checkWired("Claude Code", filepath.Join(home, ".claude", "settings.json"), "egress-guard")
		checkWired("Codex", filepath.Join(home, ".codex", "hooks.json"), "egress-guard")
		checkWired("OpenCode", filepath.Join(xdgCfg, "opencode", "opencode.json"), "egress-guard")
		checkWired("Gemini CLI", filepath.Join(home, ".gemini", "settings.json"), "egress-guard")
		checkWired("Cursor", filepath.Join(home, ".cursor", "hooks.json"), "egress-guard")
		checkWired("Windsurf", filepath.Join(home, ".codeium", "windsurf", "hooks.json"), "egress-guard")
		if _, err := os.Stat(filepath.Join(home, ".pi", "agent", "extensions", "egress-guard.ts")); err == nil {
			fmt.Printf("  %-14s wired (egress-guard.ts)\n", "Pi:")
		} else {
			fmt.Printf("  %-14s not wired\n", "Pi:")
		}
	}
	if locked, err := eng.ListLockedSessions(); err == nil && len(locked) > 0 {
		qCount, gCount := 0, 0
		for _, r := range locked {
			if r.Mode == "quarantined" {
				qCount++
			} else {
				gCount++
			}
		}
		fmt.Printf("  locked:        %d session(s) (%d quarantined, %d grounded — run `egress-guard unlock`)\n", len(locked), qCount, gCount)
	}
	fmt.Printf("  notifications: %s\n", eng.CheckNotifyStatus())
	if mediaFailed {
		return egress.ExitIncomplete
	}
	return 0
}

func cmdEvents(args []string) int {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	limit := fs.Int("n", 20, "Maximum number of recent block events to show")
	asJSON := fs.Bool("json", false, "Emit JSON array")
	verbose := fs.Bool("verbose", false, "Show plain-English explanation and investigate hint for each event")
	clearAll := fs.Bool("clear", false, "Clear local sanitized events log and cooldown state")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadPolicyOnly()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	if *clearAll {
		if err := eng.ClearRecentEvents(); err != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] clear events: %v\n", err)
			return egress.ExitIncomplete
		}
		fmt.Println("Cleared egress-guard events log and notification state.")
		return 0
	}
	events, err := eng.ReadRecentEvents(*limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] read events: %v\n", err)
		return egress.ExitIncomplete
	}
	if *asJSON {
		if events == nil {
			events = []egress.NotifyEvent{}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(events)
		return 0
	}
	if len(events) == 0 {
		fmt.Println("No recent egress-guard block events recorded.")
		return 0
	}
	for _, ev := range events {
		urg := ""
		if ev.AuditOnly {
			urg = " [audit]"
		} else if ev.Urgency == "critical" {
			urg = fmt.Sprintf(" [CRITICAL %dx/5m]", ev.RepeatCount)
		}
		tool := ""
		if ev.Tool != "" {
			tool = "/" + ev.Tool
		}
		idTag := "-"
		if len(ev.ID) >= 8 {
			idTag = ev.ID[:8]
		} else if ev.ID != "" {
			idTag = ev.ID
		}
		extra := ""
		if ev.ReasonCode != "" && ev.ReasonCode != egress.ReasonPolicyBlock {
			extra += " cause=" + ev.ReasonCode
		}
		if ev.ElapsedMS != nil {
			extra += fmt.Sprintf(" %dms", *ev.ElapsedMS)
		}
		fmt.Printf("%s  %-8s  %-11s  %-18s  %-16s  %s%s%s\n",
			ev.Timestamp, idTag, ev.Harness, ev.Event+tool, ev.Workspace, strings.Join(ev.Rules, ","), extra, urg)
		if *verbose {
			fmt.Printf("    %s\n", egress.ExplainEvent(ev))
			if ev.ID != "" {
				fmt.Printf("    investigate: egress-guard investigate --event-id %s\n", idTag)
			}
		}
	}
	return 0
}

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func cmdInvestigate(args []string) int {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	latest := fs.Bool("latest", false, "Investigate the most recent recorded incident")
	eventID := fs.String("event-id", "", "Investigate a specific event ID (exact or unique prefix)")
	sessionID := fs.String("session-id", "", "Investigate a locked session or session's latest event")
	sourceHarness := fs.String("source-harness", "", "Disambiguate originating harness when using --session-id")
	harness := fs.String("harness", "", "Override investigator CLI harness (agy|codex|claude|opencode|pi|gemini)")
	model := fs.String("model", "", "Override investigator model")
	printArgv := fs.Bool("print-argv", false, "Emit resolved launch plan JSON without executing")
	printPrompt := fs.Bool("print-prompt", false, "Print strictly sanitized diagnostic prompt and exit")
	printDiagnostic := fs.Bool("print-diagnostic", false, "Print strictly shareable fixed-vocabulary diagnostic JSON and exit")
	probeOnly := fs.Bool("probe", false, "Report installed investigator harnesses and exit")
	asJSON := fs.Bool("json", false, "Emit JSON output (for --probe or --print-argv)")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadPolicyOnly()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)

	if *probeOnly {
		probe := eng.ProbeInvestigators()
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(probe)
			return 0
		}
		if probe.DefaultHarness == "" {
			fmt.Println("No supported interactive agent CLI found in PATH.")
		} else {
			fmt.Printf("Default investigator: %s (%s)\n", probe.DefaultDisplay, probe.DefaultHarness)
		}
		if len(probe.Available) > 0 {
			fmt.Printf("Available CLIs: %s\n", strings.Join(probe.Available, ", "))
		}
		return 0
	}

	target := egress.InvestigateTarget{
		EventID:       *eventID,
		SessionID:     *sessionID,
		SourceHarness: *sourceHarness,
		Latest:        *latest,
	}
	if !target.Latest && target.EventID == "" && target.SessionID == "" {
		target.Latest = true
	}

	requireHarness := !*printPrompt && !*printDiagnostic
	plan, err := eng.ResolveInvestigatePlan(target, *harness, *model, requireHarness)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] investigate: %v\n", err)
		return egress.ExitIncomplete
	}

	if *printDiagnostic {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(plan.Diagnostic)
		return 0
	}
	if *printPrompt {
		fmt.Print(plan.Prompt)
		return 0
	}
	if *printArgv || *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(plan)
		return 0
	}
	if !isTerminalFile(os.Stdin) || !isTerminalFile(os.Stdout) {
		fmt.Fprintln(os.Stderr, "[egress-guard] investigate requires an interactive terminal (use --print-prompt or --print-argv in non-interactive environments)")
		return egress.ExitIncomplete
	}
	if len(plan.Argv) == 0 {
		fmt.Fprintln(os.Stderr, "[egress-guard] investigate: empty launcher argv")
		return egress.ExitIncomplete
	}
	cmd := exec.Command(plan.Argv[0], plan.Argv[1:]...)
	cmd.Dir = plan.Workdir
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "[egress-guard] failed to launch %s: %v\n", plan.HarnessDisplay, err)
		return egress.ExitIncomplete
	}
	return 0
}

// runDoctorMediaSelfTests proves OCR, barcode, clean-image, and scanned-PDF inspection
// independently with zero raw secret echo.
func runDoctorMediaSelfTests(ctx context.Context, eng *egress.Engine, hasPDFToPPM bool) error {
	// 1. OCR-only PNG fixture (synthetic GitHub PAT; zero raw echo check).
	fakePat := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	ocrPNG := egress.RenderSyntheticTextPNG([]string{"TOKEN=" + fakePat})
	r1, err := eng.ScanContent(ctx, ocrPNG, "", "doctor-ocr.png", "", egress.ScanOptions{
		Profile:      egress.ProfileCloudSession,
		ScanMedia:    true,
		RequireMedia: true,
	})
	if err != nil || r1.Incomplete {
		return fmt.Errorf("OCR-only PNG incomplete/error: err=%v warnings=%v", err, r1.Warnings)
	}
	foundOCR := false
	for _, f := range r1.Findings {
		if f.Action == egress.ActionBlock && strings.HasPrefix(f.RuleID, "secret.") {
			foundOCR = true
		}
	}
	if !foundOCR {
		return fmt.Errorf("OCR-only PNG did not trigger expected secret.* block (findings=%d)", len(r1.Findings))
	}
	if b, _ := json.Marshal(r1); strings.Contains(string(b), fakePat) {
		return fmt.Errorf("OCR-only PNG leaked raw token into diagnostics")
	}

	// 2. Barcode-only QR PNG fixture (synthetic 2FA otpauth URI).
	qrPNG := egress.RenderSyntheticQRPNG()
	r2, err := eng.ScanContent(ctx, qrPNG, "", "doctor-qr.png", "", egress.ScanOptions{
		Profile:      egress.ProfileCloudSession,
		ScanMedia:    true,
		RequireMedia: true,
	})
	if err != nil || r2.Incomplete {
		return fmt.Errorf("QR-only PNG incomplete/error: err=%v warnings=%v", err, r2.Warnings)
	}
	foundQR := false
	for _, f := range r2.Findings {
		if f.RuleID == "secret.otpauth-uri" && f.Action == egress.ActionBlock {
			foundQR = true
		}
	}
	if !foundQR {
		return fmt.Errorf("QR-only PNG did not trigger secret.otpauth-uri block (findings=%v)", r2.Findings)
	}
	if b, _ := json.Marshal(r2); strings.Contains(string(b), "JBSWY3DPEHPK3PXP") {
		return fmt.Errorf("QR-only PNG leaked raw TOTP secret into diagnostics")
	}

	// 3. Clean PNG fixture (must pass cleanly with 0 findings and complete coverage).
	cleanPNG := egress.RenderSyntheticTextPNG([]string{"func health() { return 200 }"})
	r3, err := eng.ScanContent(ctx, cleanPNG, "", "doctor-clean.png", "", egress.ScanOptions{
		Profile:      egress.ProfileCloudSession,
		ScanMedia:    true,
		RequireMedia: true,
	})
	if err != nil || r3.Incomplete || len(r3.Findings) > 0 {
		return fmt.Errorf("clean PNG fixture failed: err=%v incomplete=%v findings=%v", err, r3.Incomplete, r3.Findings)
	}

	// 4. Real rendered scanned-PDF fixture (zero text layer; pdftoppm + OCR).
	if hasPDFToPPM && egress.ResolvePDFToText() != "" {
		fakeSSN := "123" + "-" + "45" + "-" + "6789"
		scannedPDF := egress.BuildScannedImagePDF([]string{"Taxpayer SSN " + fakeSSN})
		r4, err := eng.ScanContent(ctx, scannedPDF, "", "doctor-scanned.pdf", "", egress.ScanOptions{
			Profile:      egress.ProfileCloudSession,
			ScanMedia:    true,
			RequireMedia: true,
		})
		if err != nil || r4.Incomplete {
			return fmt.Errorf("scanned-PDF fixture incomplete/error: err=%v warnings=%v", err, r4.Warnings)
		}
		foundSSN := false
		for _, f := range r4.Findings {
			if f.RuleID == "pii.ssn-contextual" && f.Action == egress.ActionBlock {
				foundSSN = true
			}
		}
		if !foundSSN {
			return fmt.Errorf("scanned-PDF fixture did not trigger pii.ssn-contextual block (findings=%v)", r4.Findings)
		}
		if b, _ := json.Marshal(r4); strings.Contains(string(b), fakeSSN) {
			return fmt.Errorf("scanned-PDF fixture leaked raw SSN into diagnostics")
		}
	}
	return nil
}

func cmdSetupMedia(args []string) int {
	home, _ := os.UserHomeDir()
	dataHome := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if dataHome == "" && home != "" {
		dataHome = filepath.Join(home, ".local", "share")
	}
	cacheHome := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME"))
	if cacheHome == "" && home != "" {
		cacheHome = filepath.Join(home, ".cache")
	}
	defaultAssets := filepath.Join(dataHome, "egress-guard", "media")
	defaultVenv := filepath.Join(dataHome, "egress-guard", "media-venv")
	defaultModels := filepath.Join(cacheHome, "egress-guard", "models", "ppocrv6-tiny")

	fs := flag.NewFlagSet("setup-media", flag.ContinueOnError)
	venvDir := fs.String("venv", defaultVenv, "Path to dedicated CPU-only Python virtualenv")
	modelDir := fs.String("model-dir", defaultModels, "Directory to store SHA-256 verified ONNX models and dictionary")
	modelBundle := fs.String("model-bundle", "", "Optional local dir or tarball containing ONNX models + dictionary (offline install)")
	pythonBin := fs.String("python", "python3", "Base Python 3.10-3.13 executable to create venv")
	threads := fs.Int("threads", 4, "ONNX Runtime intra-op CPU threads")
	noConfig := fs.Bool("no-config", false, "Do not update ~/.config/egress-guard/policy.toml")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}

	scriptPath, reqPath, err := egress.WriteEmbeddedMediaAssets(defaultAssets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] %v\n", err)
		return egress.ExitIncomplete
	}
	fmt.Printf("Materialized helper: %s\n", scriptPath)

	venvPython := filepath.Join(*venvDir, "bin", "python")
	if _, err := os.Stat(venvPython); os.IsNotExist(err) {
		fmt.Printf("Creating venv at %s ...\n", *venvDir)
		cmd := exec.Command(*pythonBin, "-m", "venv", *venvDir)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] venv creation failed: %v\n", err)
			return egress.ExitIncomplete
		}
	}

	fmt.Printf("Installing binary-wheel CPU dependencies from %s ...\n", reqPath)
	pipCmd := exec.Command(venvPython, "-m", "pip", "install", "--upgrade", "--only-binary=:all:", "-r", reqPath)
	pipCmd.Stdout = os.Stdout
	pipCmd.Stderr = os.Stderr
	if err := pipCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] pip install failed (ensure Python 3.10-3.13 on Linux x86_64/arm64 or macOS arm64 14+): %v\n", err)
		return egress.ExitIncomplete
	}

	prefetchArgs := []string{scriptPath, "--prefetch", "--model-dir", *modelDir, "--threads", fmt.Sprintf("%d", *threads)}
	if strings.TrimSpace(*modelBundle) != "" {
		prefetchArgs = append(prefetchArgs, "--model-bundle", *modelBundle)
	}
	preCmd := exec.Command(venvPython, prefetchArgs...)
	preCmd.Stdout = os.Stdout
	preCmd.Stderr = os.Stderr
	if err := preCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] model prefetch failed: %v\n", err)
		return egress.ExitIncomplete
	}

	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] load config: %v\n", err)
		return egress.ExitIncomplete
	}
	if !*noConfig {
		updated, merr := egress.MergePolicyMediaKeys(cfg.PolicyPath, map[string]string{
			"media_python":    venvPython,
			"media_script":    scriptPath,
			"media_model_dir": *modelDir,
		})
		if merr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] update policy %s: %v\n", cfg.PolicyPath, merr)
			return egress.ExitIncomplete
		}
		if updated {
			fmt.Printf("Updated %s with media helper settings.\n", cfg.PolicyPath)
		} else {
			fmt.Printf("Policy %s already has media helper keys configured.\n", cfg.PolicyPath)
		}
	}

	fmt.Printf("\nOptional: for ~150ms warm latency instead of ~624ms one-shot cold starts, run the persistent UDS daemon:\n")
	fmt.Printf("  %s %s --model-dir %s --threads %d --serve-uds \"${XDG_RUNTIME_DIR:-/tmp}/egress-guard/media.sock\"\n", venvPython, scriptPath, *modelDir, *threads)
	fmt.Printf("  (then set media_socket in %s)\n\n", cfg.PolicyPath)
	fmt.Println("Running `egress-guard doctor-check` to verify end-to-end...")
	return cmdDoctorCheck()
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(egress.ExitIncomplete)
	}
	var code int
	switch os.Args[1] {
	case "scan":
		code = cmdScan(os.Args[2:])
	case "git-hook":
		code = cmdGitHook(os.Args[2:])
	case "hook":
		code = cmdHook(os.Args[2:])
	case "serve-uds":
		code = cmdServeUDS(os.Args[2:])
	case "allow":
		code = cmdAllow(os.Args[2:])
	case "unlock":
		code = cmdUnlock(os.Args[2:])
	case "pause":
		code = cmdPause(os.Args[2:])
	case "resume":
		code = cmdResume(os.Args[2:])
	case "events":
		code = cmdEvents(os.Args[2:])
	case "investigate":
		code = cmdInvestigate(os.Args[2:])
	case "setup-media":
		code = cmdSetupMedia(os.Args[2:])
	case "doctor-check":
		code = cmdDoctorCheck()
	case "version", "--version", "-v":
		fmt.Println("egress-guard", egress.Version)
		code = 0
	case "-h", "--help", "help":
		usage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		usage()
		code = egress.ExitIncomplete
	}
	os.Exit(code)
}
