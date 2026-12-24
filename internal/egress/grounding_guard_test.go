package egress

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestIsGuardStatePathRealRoots(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	cwd := t.TempDir()

	groundedRoot := filepath.Join(cfg.CacheDir, "egress-grounded")
	if err := os.MkdirAll(groundedRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	linkToGrounded := filepath.Join(cwd, "state-link")
	if err := os.Symlink(groundedRoot, linkToGrounded); err != nil {
		t.Fatal(err)
	}
	linkToCache := filepath.Join(cwd, "cache-link")
	if err := os.Symlink(cfg.CacheDir, linkToCache); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		path string
		want bool
	}{
		// True: actual .cache/egress-guard lock dirs & paused.json even when Config.CacheDir differs.
		{"~/.cache/egress-guard/egress-grounded", true},
		{cwd + "/.cache/egress-guard/egress-grounded/opencode/ses.json", true},
		{"~/.cache/egress-guard/agy-tainted", true},
		{"~/.cache/egress-guard/claude-tainted", true},
		{"~/.cache/egress-guard/paused.json", true},
		{cwd + "/.cache/egress-guard/EGRESS-GROUNDED", true},
		{"~/.cache/egress-guard/egress-grounded/../foo", true},
		// True: configured custom CacheDir roots and symlink aliases (including missing leaves).
		{filepath.Join(cfg.CacheDir, "paused.json"), true},
		{filepath.Join(cfg.CacheDir, "egress-grounded"), true},
		{filepath.Join(cfg.CacheDir, "egress-grounded", "opencode", "missing.json"), true},
		{filepath.Join(cfg.CacheDir, "agy-tainted", "cid.json"), true},
		{filepath.Join(cfg.CacheDir, "claude-tainted", "sid.json"), true},
		{"state-link/opencode/missing.json", true},
		{"cache-link/paused.json", true},
		// False: project lookalike documents, directories, and unrelated paused.json files.
		{"docs/egress-grounded.md", false},
		{"docs/egress-grounded/intro.md", false},
		{"docs/egress-grounded-notes/file.txt", false},
		{"egress-grounded", false},
		{"my-egress-grounded", false},
		{"xegress-grounded/y", false},
		{"x/agy-tainted/y", false},
		{"docs/agy-tainted-guide.md", false},
		{"paused.json", false},
		{"docs/paused.json", false},
		{"egress-guard/paused.json", false},
		{cwd + "/egress-guard/docs/paused.json", false},
		{"~/.cache/egress-guard/paused.json.bak", false},
		{"~/.cache/egress-guard/sub/paused.json", false},
		{"egress-guard-notes/paused.json", false},
		{"my-egress-guard/paused.json", false},
		{"", false},
		{"README.md", false},
	} {
		if got := eng.isGuardStatePath(cwd, tc.path); got != tc.want {
			t.Errorf("eng.isGuardStatePath(%q, %q) = %v, want %v", cwd, tc.path, got, tc.want)
		}
	}

	for _, profile := range []Profile{ProfileGitPrivate, ProfilePublicStrict} {
		if got := eng.ScanPathOnly(cwd, "docs/egress-guard/paused.json", "", profile); len(got) == 0 || got[0].RuleID != "file.guard-state" {
			t.Errorf("%s lost strict guard state detection: %+v", profile, got)
		}
	}

	// Verify both cloud shell (inspectToolInvocation) and network shell (inspectShellNetworkEgress)
	// allow benign lookalike docs while denying real roots, custom cache/paused.json, and symlink + missing leaf.
	for _, cmd := range []string{
		"cat docs/egress-grounded.md",
		"cat docs/egress-guard/paused.json",
		"cat docs/egress-grounded/intro.md",
		`python3 -c "print(open('docs/egress-grounded/intro.md').read())"`,
	} {
		if dec, reason, _ := eng.inspectToolInvocation(cwd, "Bash", map[string]any{"command": cmd}); dec != "allow" {
			t.Errorf("cloud shell %q: want allow, got %s (%s)", cmd, dec, reason)
		}
		if dec, reason, _ := eng.inspectShellNetworkEgress(cwd, cmd); dec != "allow" {
			t.Errorf("network shell %q: want allow, got %s (%s)", cmd, dec, reason)
		}
	}

	// Archive members live inside their container. A matching symlink in
	// the working directory says nothing about a member with the same name.
	data := buildTestZIP(t, map[string][]byte{"state-link/notes.txt": []byte("ordinary notes")}, false)
	res, err := eng.ScanContent(context.Background(), data, cwd, "docs.zip", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil || res.Incomplete || len(res.Findings) > 0 {
		t.Fatalf("unexpected findings for archive member: %+v, %v", res, err)
	}

	customPause := filepath.Join(cfg.CacheDir, "paused.json")
	for _, cmd := range []string{
		"rm -rf ~/.cache/egress-guard/egress-grounded",
		"rm -rf ~/.cache/egress-guard/agy-tainted",
		"rm -rf ~/.cache/egress-guard/claude-tainted",
		"touch " + customPause,
		"echo '{}' > " + customPause,
		"rm -f state-link/opencode/missing.json",
		"echo '{}' > cache-link/paused.json",
		`python3 -c "import os; os.remove('state-link/opencode/missing.json')"`,
		`python3 -c "import os; os.remove('` + customPause + `')"`,
	} {
		if dec, reason, _ := eng.inspectToolInvocation(cwd, "Bash", map[string]any{"command": cmd}); dec != "deny" {
			t.Errorf("cloud shell %q: want deny, got %s (%s)", cmd, dec, reason)
		}
		if dec, reason, _ := eng.inspectShellNetworkEgress(cwd, cmd); dec != "deny" {
			t.Errorf("network shell %q: want deny, got %s (%s)", cmd, dec, reason)
		}
	}
	if dec, reason, _ := eng.inspectToolInvocation(cwd, "write_file", map[string]any{"file_path": "state-link/opencode/missing.json"}); dec != "deny" {
		t.Errorf("write_file on symlink+missing leaf: want deny, got %s (%s)", dec, reason)
	}
}

// guardTamperFor parses cmd like the hooks/network callers do and applies
// isGuardTamperSubcmd to the first call expression.
func guardTamperFor(t *testing.T, cmd string) bool {
	t.Helper()
	prog, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "cmd")
	if err != nil {
		t.Fatalf("parse %q: %v", cmd, err)
	}
	var got *bool
	syntax.Walk(prog, func(n syntax.Node) bool {
		if got != nil {
			return false
		}
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			base, args, _ := unwrapShellPrefixesWithWords(call.Args)
			v := isGuardTamperSubcmd(base, args, call.Args)
			got = &v
			return false
		}
		return true
	})
	if got == nil {
		t.Fatalf("no call expression in %q", cmd)
	}
	return *got
}

func TestIsGuardTamperSubcmdPauseStatus(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want bool // true = tamper/blocked
	}{
		{"egress-guard pause --status", false},
		{"egress-guard pause --status --json", false},
		{"egress-guard pause --json --status", false},
		{"egress-guard pause -status -json", false},
		{"command egress-guard pause --status", false},
		{"egress-guard pause", true},
		{"egress-guard pause --json", true}, // --json alone still pauses
		{"egress-guard pause --for 15m", true},
		{"egress-guard pause --status --for 15m", true},
		{"egress-guard pause --status --reason x", true},
		{"egress-guard pause --status=x", true},
		{"egress-guard pause --status $extra", true},
		{"egress-guard pause --status$(getopts)", true},
		{"egress-guard pause $(echo --status)", true},
		{"egress-guard pause --unknown", true},
		// Mutating subcommands stay blocked regardless of flags.
		{"egress-guard resume", true},
		{"egress-guard allow --repo /tmp", true},
		{"egress-guard unlock --all", true},
		{"egress-guard unlock --list", false},
		{"egress-guard unlock --json --list", false},
		{"egress-guard unlock $target", true},
		{"egress-guard scan README.md", false},
		{"echo egress-guard pause", false},
	} {
		if got := guardTamperFor(t, tc.cmd); got != tc.want {
			t.Errorf("guardTamperFor(%q) = %v, want tamper=%v", tc.cmd, got, tc.want)
		}
	}
}

func TestPauseStatusAllowedThroughToolInspection(t *testing.T) {
	eng := NewEngine(testConfig(t))
	dir := t.TempDir()
	for _, cmd := range []string{
		"egress-guard pause --status",
		"egress-guard pause --json --status",
	} {
		if dec, reason, _ := eng.inspectToolInvocation(dir, "Bash", map[string]any{"command": cmd}); dec != "allow" {
			t.Errorf("pause status %q: want allow, got %s (%s)", cmd, dec, reason)
		}
	}
	for _, cmd := range []string{
		"egress-guard pause",
		"egress-guard pause --json",
		"egress-guard pause --status --for 15m",
		"egress-guard pause --status $extra",
	} {
		if dec, reason, _ := eng.inspectToolInvocation(dir, "Bash", map[string]any{"command": cmd}); dec != "deny" {
			t.Errorf("pause change %q: want deny, got %s (%s)", cmd, dec, reason)
		}
	}
}
