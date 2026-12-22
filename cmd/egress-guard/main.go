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

	"github.com/vitarb/egress-guard/internal/egress"
)

func usage() {
	fmt.Fprintf(os.Stderr, `egress-guard %s — lightweight local secret & PII egress guard

Usage:
  egress-guard scan [--profile cloud-session|git-private|public-strict] [--stdin|--stdin-json] [--location NAME] [--format text|json] [--deep] [--strict-paths] [paths...]
  egress-guard git-hook pre-commit
  egress-guard git-hook commit-msg <msg-file>
  egress-guard git-hook pre-push [--profile PROFILE] [remote-name] [remote-url]
  egress-guard hook <agy|claude|codex|pi>
  egress-guard serve-uds <socket-path>
  egress-guard allow --repo PATH --path RELPATH --rule RULE_ID --fingerprint FP [--reason TEXT]
  egress-guard unquarantine [--list | --all | <conversation-id>]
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
		return emitResult(res, "text")
	default:
		fmt.Fprintf(os.Stderr, "unknown git-hook: %s\n", args[0])
		return egress.ExitIncomplete
	}
}

func cmdHook(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard hook <agy|claude|codex|pi>")
		return egress.ExitIncomplete
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprint(os.Stdout, "{}")
		return 0
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		fmt.Fprint(os.Stdout, "{}")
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
	case "pi":
		var req egress.PiHookRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(egress.PiHookResponse{
				Decision:      "block",
				Reason:        "invalid JSON request",
				SanitizedText: "[REDACTED BY EGRESS-GUARD: invalid JSON]",
			})
			return 0
		}
		resp := eng.HandlePiHook(req)
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return 0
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

func cmdUnquarantine(args []string) int {
	fs := flag.NewFlagSet("unquarantine", flag.ContinueOnError)
	list := fs.Bool("list", false, "List currently quarantined Antigravity/Claude sessions")
	all := fs.Bool("all", false, "Clear all quarantined Antigravity/Claude sessions")
	if err := fs.Parse(args); err != nil {
		return egress.ExitIncomplete
	}
	cfg, err := egress.LoadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] config error: %v\n", err)
		return egress.ExitIncomplete
	}
	eng := egress.NewEngine(cfg)
	if *list {
		recs, lerr := eng.ListQuarantinedSessions()
		if lerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] list quarantine failed: %v\n", lerr)
			return egress.ExitIncomplete
		}
		if len(recs) == 0 {
			fmt.Println("No quarantined sessions.")
			return 0
		}
		for _, r := range recs {
			fmt.Printf("[%s] %s  blocked_at=%s  rules=%s\n", r.Harness, r.SessionID, r.BlockedAt, r.Rules)
		}
		return 0
	}
	if *all {
		n, uerr := eng.UnquarantineSession("", true)
		if uerr != nil {
			fmt.Fprintf(os.Stderr, "[egress-guard] unquarantine failed: %v\n", uerr)
			return egress.ExitIncomplete
		}
		fmt.Printf("Cleared %d quarantined session(s).\n", n)
		return 0
	}
	rem := fs.Args()
	if len(rem) < 1 {
		fmt.Fprintln(os.Stderr, "usage: egress-guard unquarantine [--list | --all | <session-id>]")
		return egress.ExitIncomplete
	}
	n, uerr := eng.UnquarantineSession(rem[0], false)
	if uerr != nil {
		fmt.Fprintf(os.Stderr, "[egress-guard] unquarantine failed: %v\n", uerr)
		return egress.ExitIncomplete
	}
	if n == 0 {
		fmt.Printf("Session %s was not quarantined.\n", rem[0])
	} else {
		fmt.Printf("Cleared quarantine for session %s.\n", rem[0])
	}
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
	if p, err := exec.LookPath("pdftotext"); err == nil {
		pdfStatus = "ready (" + p + ")"
	}
	fmt.Printf("  pdftotext:     %s\n", pdfStatus)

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
		checkWired("Antigravity", filepath.Join(home, ".gemini", "config", "hooks.json"), "egress-guard")
		checkWired("Claude Code", filepath.Join(home, ".claude", "settings.json"), "egress-guard")
		checkWired("Codex", filepath.Join(home, ".codex", "hooks.json"), "egress-guard")
		if _, err := os.Stat(filepath.Join(home, ".pi", "agent", "extensions", "egress-guard.ts")); err == nil {
			fmt.Printf("  %-14s wired (egress-guard.ts)\n", "Pi:")
		} else {
			fmt.Printf("  %-14s not wired\n", "Pi:")
		}
	}
	if recs, err := eng.ListQuarantinedSessions(); err == nil && len(recs) > 0 {
		fmt.Printf("  quarantined:   %d session(s) (run `egress-guard unquarantine --list`)\n", len(recs))
	}
	return 0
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
	case "unquarantine":
		code = cmdUnquarantine(os.Args[2:])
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
