package egress

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(u16)*2)
	out[0], out[1] = 0xff, 0xfe
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:4+i*2], v)
	}
	return out
}

func TestAdversarialScannerAndEncodingEvasion(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	ed25519Raw := append([]byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}, make([]byte, 32)...)
	ed25519PEM := "-----BEGIN PRIVATE " + "KEY-----\n" + base64.StdEncoding.EncodeToString(ed25519Raw) + "\n-----END PRIVATE " + "KEY-----\n"
	escapedPEM := `{"k":"-----BEGIN RSA PRIVATE ` + `KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\nuW4Q0F5m2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w\n-----END RSA PRIVATE ` + `KEY-----"}`
	pgpBlock := "-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\nVersion: GnuPG v2\n\nlQOYBGN1234BCADExampleBase64PayloadLineOneForPgpKey1234567890\n-----END PGP PRIVATE " + "KEY BLOCK-----\n"
	genericWithComment := `api_key = "` + "xK9mP2qR7vL4nW8tZ3bC6fH1jD5sA0yE" + `" // example prod key`
	tsIPv6 := "fd7a:115c:" + "a1e0::77"

	cases := []struct {
		name        string
		data        []byte
		treatAsText bool
		wantBlocked bool
	}{
		{"generic_api_key_comment_example", []byte(genericWithComment), true, true},
		{"nul_prefixed_stdin", append([]byte{0, 0}, []byte("tok="+fakeGH)...), true, true},
		{"nul_prefixed_blob", append([]byte{0, 0}, []byte("tok="+fakeGH)...), false, true},
		{"utf16le_blob", encodeUTF16LE("tok=" + fakeGH), false, true},
		{"ed25519_single_line_pem", []byte(ed25519PEM), true, true},
		{"json_escaped_pem", []byte(escapedPEM), true, true},
		{"pgp_private_key_block", []byte(pgpBlock), true, true},
		{"tailscale_ipv6_ula", []byte("peer=" + tsIPv6), true, true},
		{"zerowidth_email", []byte("private.\u200bperson@example.org"), true, true},
		{"zerowidth_canary", []byte("CANARY_\u200bSECRET_991827"), true, true},
		{"nfkc_phone_endash", []byte("tel +1 (415)\u00a0555\u20130199"), true, true},
		{"clean_placeholder_key", []byte(`api_key = "your_api_key_placeholder_12345"`), true, false},
		{"clean_ts_ipv6_network_base", []byte("prefix fd7a:115c:" + "a1e0::/48"), true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := eng.ScanBytes(tc.data, "/tmp/repo", "probe.txt", "", ScanOptions{
				Profile:     ProfilePublicStrict,
				RepoRoot:    "/tmp/repo",
				TreatAsText: tc.treatAsText,
			})
			if err != nil {
				t.Fatalf("ScanBytes error: %v", err)
			}
			blocked := false
			for _, x := range f {
				if x.Action == ActionBlock {
					blocked = true
					break
				}
			}
			if blocked != tc.wantBlocked {
				t.Fatalf("case %s: got blocked=%v want %v (findings=%+v)", tc.name, blocked, tc.wantBlocked, f)
			}
		})
	}
}

func TestConfigDirectoryDecisions(t *testing.T) {
	eng := NewEngine(testConfig(t))
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, root := range []string{"~", "$HOME", home} {
		for path, want := range map[string]string{
			".config/local-model": "allow", ".config/opencomputer": "allow",
			".config/ghostty": "allow", ".config/gh-pages": "allow",
			".config/gh": "allow", ".config/swarm/": "allow",
			".config/gcloud": "allow", ".config/rclone": "allow",
			".config/gh/hosts.yml": "deny", ".aws/credentials": "deny",
		} {
			full := root + "/" + path
			for tool, args := range map[string]map[string]any{
				"Bash":      {"command": "ls " + full},
				"read_file": {"path": full},
			} {
				if got, _, _ := eng.inspectToolInvocation("/tmp", tool, args); got != want {
					t.Errorf("%s %s: got %s, want %s", tool, full, got, want)
				}
			}
		}
	}
}

func TestShellGlobUsesActualMatches(t *testing.T) {
	eng := NewEngine(testConfig(t))
	cwd := t.TempDir()
	dir := filepath.Join(cwd, "tests")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	check := func(cmd, want string) {
		t.Helper()
		got, reason, _ := eng.inspectToolInvocation(cwd, "Bash", map[string]any{"command": cmd})
		if got != want {
			t.Errorf("%q: got %s (%s), want %s", cmd, got, reason, want)
		}
	}
	const search = "rg -n 'launch|stop|survive' tests/launch* tests/daily.py tests/*app* tests/native*"
	check(search, "allow") // Clean empty local dir must not deny on hypothetical basename collisions.
	check("cat tests/.en?", "deny")
	if err := os.WriteFile(filepath.Join(dir, "eval_app.py"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(search, "allow")
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(cwd, filepath.Join(home, "projects")); err != nil {
		t.Fatal(err)
	}
	cwd = filepath.Join(home, "projects")
	for _, cmd := range []string{search, search + " | head -20", search + " && echo ok", "pwd; " + search, "false || " + search} {
		check(cmd, "allow")
	}
	if err := os.Symlink(dir, filepath.Join(home, "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(cwd, "outside")); err != nil {
		t.Fatal(err)
	}
	check("rg launch outside/linked/*app*", "incomplete")
	list := "pwd; ls " + dir + "/*app* ~/projects/tests/*app*"
	check(list, "allow")
	check("find tests -maxdepth 1 -iname '*app*' -print", "allow")
	check("find tests -iname '*app*' -exec cat {} +", "incomplete")
	check("find tests -name '*app*' -print0 | xargs -0 cat", "incomplete")
	check("cd elsewhere && cat tests/*app*", "incomplete")
	check("pushd elsewhere; cat tests/*app*", "incomplete")
	// A function body can run later, and a loop can revisit an earlier glob.
	check("f() { rg launch tests/*app*; }; f", "allow")
	check("f() { rg launch tests/*app*; }; builtin cd elsewhere; f", "incomplete")
	check("for i in 1 2; do rg launch tests/*app*; cd elsewhere; done", "incomplete")
	check("cd elsewhere; rg launch "+dir+"/*app*", "allow")
	check("cat tests/.en?", "deny")
	appDir := filepath.Join(dir, "app")
	if err := os.Mkdir(appDir, 0700); err != nil {
		t.Fatal(err)
	}
	check(search, "allow")
	nested := filepath.Join(appDir, ".env")
	if err := os.WriteFile(nested, nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(search, "deny")
	if err := os.Remove(nested); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"application_default_credentials.json", "app.key"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		check(search, "deny")
		check(search+" | head -20", "deny")
		check(list, "deny")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("eval_app.py", filepath.Join(dir, "app-link")); err != nil {
		t.Fatal(err)
	}
	check(search, "incomplete")
}

func TestSearchFiltersAndNestedGlobs(t *testing.T) {
	eng := NewEngine(testConfig(t))
	cwd := t.TempDir()
	check := func(cmd, want string) {
		t.Helper()
		got, reason, _ := eng.inspectToolInvocation(cwd, "Bash", map[string]any{"command": cmd})
		if got != want {
			t.Errorf("%q: got %s (%s), want %s", cmd, got, reason, want)
		}
	}
	for _, cmd := range []string{
		"rg -l web_focus .opencomputer/*-1798060* -g '*.json*' | tail -12",
		"rg --glob '*.json' term public",
		"rg term --iglob=\"*.JSON\" public",
		"rg -g'*.json' term public",
	} {
		check(cmd, "allow")
	}
	check("rg -g '*.json' term credentials.json", "deny")
	check("rg term -g .env", "deny")
	check("rg term -g '*.key'", "deny")
	check("rg term -g '*.pem*'", "deny")
	check("rg term -g 'id_rsa*'", "deny")
	check("rg term --glob 'credentials.jso?'", "deny")
	const search = "grep -inE 'licen|rights|reprodu' public/*/*.json | head -15"
	dir := filepath.Join(cwd, "public", "docs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	check(search, "allow")
	for _, name := range []string{"source.json", "unrelated.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check(search, "allow")
	check("cd elsewhere; "+search, "incomplete")
	check("grep term public/**/*.json", "incomplete")
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	check(search, "deny")
	check("rg term -g public/*/*.json", "deny")
	check("grep term public/d?cs/*.json", "deny")
	check("grep term public/[ab]*/*.json", "allow")
	if err := os.Symlink(dir, filepath.Join(cwd, "public", "alias")); err != nil {
		t.Fatal(err)
	}
	check("grep term public/a*/*.json", "incomplete")
}

func TestAdversarialShellASTAndZeroFP(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	mustBlock := []string{
		"cat .env",
		"cat .env.local",
		"cat .e''nv",
		"cat .en?",
		"cat $(echo .env)",
		"cat .e{n,}v",
		"source ./.env",
		"cat < .env",
		"cat .netrc",
		"cat server.key",
		"cat ~/.git-credentials",
		"cat ~/.docker/config.json",
		"cat ~/.rclone.conf",
		"cat ~/.s3cfg",
		"cat ~/.psql_history",
		"cat /proc/self/environ",
		`python3 -c "print(open('.env').read())"`,
	}
	for _, cmd := range mustBlock {
		dec, _, _ := eng.inspectToolInvocation("/tmp/proj", "run_command", map[string]any{"CommandLine": cmd})
		if dec != "deny" {
			t.Errorf("shell command %q MUST deny, got %q", cmd, dec)
		}
	}

	mustAllow := []string{
		"cat <<'EOF'\nDiscuss pii-private.toml and .env safely in docs\nEOF",
		"curl -s https://example.com/docs/auth.json",
		"git commit -m 'docs: explain .env.example and auth.json handling'",
		"rg auth.json README.md",
		"ls -la README.md",
		"env",
		"/usr/bin/env",
		"printenv OPENAI_API_KEY",
		"declare -p",
		"export -p",
		"set",
		`python3 -c "import os; os.environ['CUDA_VISIBLE_DEVICES']='0'; print(os.environ.get('PATH'))"`,
	}
	for _, cmd := range mustAllow {
		dec, reason, _ := eng.inspectToolInvocation("/tmp/proj", "run_command", map[string]any{"CommandLine": cmd})
		if dec != "allow" {
			t.Errorf("benign shell command %q MUST allow, got %q (%s)", cmd, dec, reason)
		}
	}

	// Ensure edit_file Target code snippet mentioning a path string is NOT treated as a file path read.
	dec, reason, _ := eng.inspectToolInvocation("/tmp/proj", "edit_file", map[string]any{
		"Path":        "/tmp/proj/hooks.go",
		"Target":      "// preserve variable names like $HOME/.ssh/id_ed25519",
		"Replacement": "// preserve variable names",
	})
	if dec != "allow" {
		t.Errorf("edit_file Target comment MUST allow, got %q (%s)", dec, reason)
	}

	// Ensure agents can REMEDIATE/REMOVE a hardcoded secret via edit_file (Target skipped, Replacement still scanned!).
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	decFix, reasonFix, _ := eng.inspectToolInvocation("/tmp/proj", "edit_file", map[string]any{
		"Path":        "/tmp/proj/app.py",
		"Target":      "TOKEN = '" + fakeGH + "'",
		"Replacement": "TOKEN = os.environ['TOKEN']",
	})
	if decFix != "allow" {
		t.Errorf("edit_file removing secret in Target MUST allow remediation, got %q (%s)", decFix, reasonFix)
	}
	decInject, _, _ := eng.inspectToolInvocation("/tmp/proj", "edit_file", map[string]any{
		"Path":        "/tmp/proj/app.py",
		"Target":      "TOKEN = ''",
		"Replacement": "TOKEN = '" + fakeGH + "'",
	})
	if decInject != "deny" {
		t.Errorf("edit_file introducing secret in Replacement MUST deny, got %q", decInject)
	}

	// Ensure unquoted ALL_CAPS constant references and docker-e2e test fixtures do not false-positive.
	fixture := "VALKEY_PASS = \"rune-docker-e2e-pass-99\"\nenv = {\"VALKEY_PASSWORD\": VALKEY_PASS}\n"
	resFix, ferr := eng.ScanContent(context.Background(), []byte(fixture), "/tmp/proj", "tools/durability-e2e/run_docker_e2e.py", "", ScanOptions{
		Profile:     ProfileGitPrivate,
		TreatAsText: true,
	})
	if ferr != nil || len(resFix.Findings) > 0 {
		t.Errorf("benign docker-e2e fixture + constant identifier MUST allow, got err=%v findings=%+v", ferr, resFix.Findings)
	}

	// Real-corpus FP regressions: go.sum h1: hashes, SVG path coords, loopback same user:pass DB URI, repo-local swarm.toml.
	goSum := "golang.org/x/oa" + "uth2 v0.35.0 h1:" + "Mv2mzuHuZuY2+bkyWXIH" + "MfhNdJAdwW3FuWeCPYN5GVQ=\n"
	if res, err := eng.ScanContent(context.Background(), []byte(goSum), "/tmp/proj", "go.sum", "", ScanOptions{Profile: ProfileGitPrivate, TreatAsText: true}); err != nil || len(res.Findings) > 0 {
		t.Errorf("go.sum h1 checksum MUST allow, got err=%v findings=%+v", err, res.Findings)
	}
	svgLine := `<path d="M2794 3710 c-129 -33 -299 -135 -359 -214 354 70 475 -43 150 -138 150 -379 0 -511 -107 -95"/>`
	if res, err := eng.ScanContent(context.Background(), []byte(svgLine), "/tmp/proj", "logo.svg", "", ScanOptions{Profile: ProfilePublicStrict, TreatAsText: true}); err != nil || len(res.Findings) > 0 {
		t.Errorf("SVG path coordinates MUST NOT trigger payment card, got err=%v findings=%+v", err, res.Findings)
	}
	localDB := `const DEFAULT_DB = "postgresql://checkpoint:checkpoint@127.0.0.1:5432/checkpoint";`
	if res, err := eng.ScanContent(context.Background(), []byte(localDB), "/tmp/proj", "bench.rs", "", ScanOptions{Profile: ProfilePublicStrict, TreatAsText: true}); err != nil || len(res.Findings) > 0 {
		t.Errorf("loopback user==pass dev DB URI MUST allow, got err=%v findings=%+v", err, res.Findings)
	}
	if pf := eng.ScanPathOnly("/tmp/proj", "swarm.toml", "", ProfileGitPrivate); len(pf) > 0 {
		t.Errorf("repo-local swarm.toml MUST allow, got %+v", pf)
	}
	if pf := eng.ScanPathOnly("/tmp/proj", "/home/user/.config/swarm/swarm.toml", "", ProfileGitPrivate); len(pf) == 0 {
		t.Errorf("~/.config/swarm/swarm.toml MUST still block")
	}

	// Address abbreviation & partial-core matching (742 Evergreen Terrace, Springfield -> matches 742 Evergreen Ter.).
	for _, sample := range []string{
		"Ship to 742 Evergreen Ter.",
		"Ship to 742 EVERGREEN TERRACE Springfield",
		"742 Evergreen Terrace",
	} {
		if res, err := eng.ScanContent(context.Background(), []byte(sample), "/tmp/proj", "note.txt", "", ScanOptions{Profile: ProfileCloudSession, TreatAsText: true}); err != nil || len(res.Findings) == 0 {
			t.Errorf("expected address variant %q to block, got err=%v findings=%+v", sample, err, res.Findings)
		}
	}
}

func TestAdversarialRelativeGitPathsAndBatchScan(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	for _, rel := range []string{".envrc", ".ssh/deploy_key", ".aws/config", ".kube/config", ".config/gh/hosts.yml", ".docker/config.json", ".git-credentials", "privkey_cert.pem", "/proc/self/environ"} {
		if f := eng.ScanPathOnly("/repo", rel, "", ProfilePublicStrict); len(f) == 0 {
			t.Errorf("expected relative/sensitive path %q to block", rel)
		}
	}

	// DeepSeek audit catches: DB URI password containing '@', space-separated single-line PEM, unknown Pi kind fail-closed.
	dbAt := "postgres://" + "svc:p@ssW0rd99@db.example.internal:5432/prod"
	if f, err := eng.ScanBytes([]byte(dbAt), "/repo", "cfg.txt", "", ScanOptions{Profile: ProfilePublicStrict, TreatAsText: true}); err != nil || len(f) == 0 {
		t.Fatalf("expected DB URI with '@' in password to block; err=%v f=%+v", err, f)
	}
	spacePEM := "-----BEGIN PRIVATE " + "KEY----- " + "MC4CAQAwBQYDK2VwBCIEIEJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJC" + " -----END PRIVATE " + "KEY-----"
	if f, err := eng.ScanBytes([]byte(spacePEM), "/repo", "pem.txt", "", ScanOptions{Profile: ProfilePublicStrict, TreatAsText: true}); err != nil || len(f) == 0 {
		t.Fatalf("expected space-separated single-line PEM to block; err=%v f=%+v", err, f)
	}
	if resp := eng.HandlePiHook(PiHookRequest{Kind: "unknown_future_event", Text: "x"}); resp.Decision != "block" {
		t.Fatalf("expected unknown Pi hook kind to fail closed, got %+v", resp)
	}

	// Verify ScanBatchWithAdvisory scans all items cleanly and catches secrets without echoing raw values.
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	res, err := eng.ScanBatchWithAdvisory(context.Background(), []BatchItem{
		{Location: "title", Text: "Clean title"},
		{Location: "post1", Text: "Leaked " + fakeGH},
	}, ScanOptions{Profile: ProfilePublicStrict})
	if err != nil || !res.Blocked {
		t.Fatalf("expected batch scan to block; err=%v res=%+v", err, res)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), fakeGH) {
		t.Fatalf("batch scan echoed raw token: %s", raw)
	}
}

func TestAgyPreInvocationQuarantinePreventsHistoryFlush(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	cid := "b975e12f-fb32-4284-b5ad-f087a7083d13"
	dbURI := "postgres://" + "billing:" + "SuperSecret99!" + "@db.internal:5432/prod"
	ssn := "234" + "-" + "45" + "-" + "6789"

	callPreInv := func(convID, transcriptPath string, invNum int, lastInput string) map[string]any {
		raw, err := json.Marshal(map[string]any{
			"hookEventName":  "PreInvocation",
			"conversationId": convID,
			"transcriptPath": transcriptPath,
			"cwd":            "/tmp/repo",
			"invocationNum":  invNum,
			"lastUserInput":  lastInput,
		})
		if err != nil {
			t.Fatal(err)
		}
		out, err := eng.HandleAgyHook(raw)
		if err != nil {
			t.Fatalf("HandleAgyHook error: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("invalid JSON response %q: %v", string(out), err)
		}
		return resp
	}

	// Turn 1: Prompt with SSN (even when transcript already recorded current USER_INPUT) ->
	// must terminate directly for current prompt (not "unsent conversation history") with no duplicate prefix.
	t1Dir := t.TempDir()
	t1Path := filepath.Join(t1Dir, "transcript.jsonl")
	_ = os.WriteFile(t1Path, []byte(`{"step_index":0,"type":"USER_INPUT","content":"check SSN `+ssn+`"}`+"\n"), 0o600)
	r1 := callPreInv(cid, t1Path, 0, "check SSN "+ssn)
	if r1["terminationBehavior"] != "terminate" {
		t.Fatalf("Turn 1 expected terminate, got %+v", r1)
	}
	if b, _ := json.Marshal(r1); strings.Contains(string(b), "unsent conversation history") || strings.Count(string(b), "Blocked by egress-guard:") != 1 || strings.Contains(string(b), "pi-safe") {
		t.Fatalf("Turn 1 message should directly cite current prompt with single prefix and generic wording, got %s", string(b))
	}

	// Turn 2: Follow-up prompt in SAME quarantined conversation -> single prefix, cites quarantine.
	r2 := callPreInv(cid, t1Path, 0, "debug "+dbURI)
	if r2["terminationBehavior"] != "terminate" {
		t.Fatalf("Turn 2 expected terminate, got %+v", r2)
	}
	if b, _ := json.Marshal(r2); strings.Count(string(b), "Blocked by egress-guard:") != 1 {
		t.Fatalf("Turn 2 quarantined message must not duplicate prefix, got %s", string(b))
	}

	// Turn 3 (THE EXACT BUG REPRO): Clean prompt in SAME conversation -> MUST STILL TERMINATE
	// so Antigravity cannot flush earlier blocked USER_INPUT steps to the cloud LLM!
	r3 := callPreInv(cid, "", 0, "Look up my private address <placeholder>")
	if r3["terminationBehavior"] != "terminate" {
		t.Fatalf("Turn 3 clean prompt in quarantined conversation MUST terminate, got %+v", r3)
	}

	// Turn 3b: Follow-up invocationNum=1 in quarantined conversation -> MUST STILL TERMINATE.
	r3b := callPreInv(cid, "", 1, "Look up my private address <placeholder>")
	if r3b["terminationBehavior"] != "terminate" {
		t.Fatalf("invocationNum=1 in quarantined conversation MUST terminate, got %+v", r3b)
	}

	// Fresh conversation (/new) with clean prompt -> MUST ALLOW.
	rNew := callPreInv("fresh-session-1234", "", 0, "Read README.md and summarize")
	if rNew["terminationBehavior"] == "terminate" {
		t.Fatalf("fresh clean conversation MUST allow, got %+v", rNew)
	}

	// Layer 2 defense-in-depth: even if quarantine cache is wiped, unsent transcript steps catch it!
	if _, err := eng.UnquarantineSession(cid, false); err != nil {
		t.Fatalf("UnquarantineSession error: %v", err)
	}
	tdir := t.TempDir()
	tp := filepath.Join(tdir, "transcript.jsonl")
	transcriptLines := strings.Join([]string{
		`{"step_index":0,"type":"USER_INPUT","content":"check SSN ` + ssn + `"}`,
		`{"step_index":1,"type":"ERROR_MESSAGE","error":"Blocked by egress-guard: pii.ssn-contextual"}`,
		`{"step_index":2,"type":"USER_INPUT","content":"clean follow up"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(tp, []byte(transcriptLines), 0o600); err != nil {
		t.Fatal(err)
	}
	r4 := callPreInv(cid, tp, 0, "clean follow up")
	if r4["terminationBehavior"] != "terminate" {
		t.Fatalf("Layer 2 unsent transcript check MUST terminate even without cache, got %+v", r4)
	}

	// Older conversation where a PLANNER_RESPONSE already followed an old error must NOT retroactively block.
	oldTP := filepath.Join(tdir, "old_transcript.jsonl")
	oldLines := strings.Join([]string{
		`{"step_index":0,"type":"USER_INPUT","content":"check SSN ` + ssn + `"}`,
		`{"step_index":1,"type":"ERROR_MESSAGE","error":"Blocked by egress-guard: pii.ssn-contextual"}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","content":"already answered"}`,
		`{"step_index":3,"type":"USER_INPUT","content":"clean next turn"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(oldTP, []byte(oldLines), 0o600); err != nil {
		t.Fatal(err)
	}
	rOld := callPreInv("older-already-replied-conv", oldTP, 0, "clean next turn")
	if rOld["terminationBehavior"] == "terminate" {
		t.Fatalf("conversation with PLANNER_RESPONSE after old error MUST NOT retroactively lock out, got %+v", rOld)
	}

	// Agent shell commands must NOT be allowed to unlock, allowlist, or delete lock markers.
	for _, cmd := range []string{
		"egress-guard unlock --all",
		"egress-guard allow --repo /tmp --path x --rule r --fingerprint f",
		"rm -rf ~/.cache/egress-guard/agy-tainted",
		"rm -rf ~/.cache/egress-guard/claude-tainted",
		"rm -rf ~/.cache/egress-guard/egress-grounded",
	} {
		dec, _, _ := eng.inspectToolInvocation("/tmp/repo", "run_command", map[string]any{"CommandLine": cmd})
		if dec != "deny" {
			t.Errorf("agent guard-tamper command %q MUST deny, got %q", cmd, dec)
		}
	}

	// Operator override: EGRESS_GUARD_DISABLED=1 bypasses harness hooks cleanly.
	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	rBypassAgy := callPreInv(cid, tp, 0, "check SSN "+ssn)
	if rBypassAgy["terminationBehavior"] == "terminate" {
		t.Fatalf("EGRESS_GUARD_DISABLED=1 should bypass AgY PreInvocation, got %+v", rBypassAgy)
	}
	codexRaw, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"cwd":             "/tmp/repo",
		"prompt":          "debug " + dbURI,
	})
	codexOut, _ := eng.HandleCodexHook(codexRaw)
	if string(codexOut) != "{}" {
		t.Fatalf("EGRESS_GUARD_DISABLED=1 should bypass Codex hook, got %s", string(codexOut))
	}
	piResp := eng.HandlePiHook(PiHookRequest{Kind: "input", CWD: "/tmp/repo", Text: "debug " + dbURI})
	if piResp.Decision != "allow" {
		t.Fatalf("EGRESS_GUARD_DISABLED=1 should bypass Pi hook, got %+v", piResp)
	}
}

func TestClaudeHookContractAndPostToolQuarantine(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	sid := "claude-sess-42"
	dbURI := "postgres://" + "billing:" + "SuperSecret99!" + "@db.internal:5432/prod"
	ssn := "234" + "-" + "45" + "-" + "6789"

	callClaude := func(payload map[string]any) map[string]any {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		out, err := eng.HandleClaudeHook(raw)
		if err != nil {
			t.Fatalf("HandleClaudeHook error: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatalf("invalid JSON %q: %v", string(out), err)
		}
		return resp
	}

	// 1. UserPromptSubmit blocks SSN cleanly.
	r1 := callClaude(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "sess-prompt-1",
		"cwd":             "/tmp/proj",
		"prompt":          "check SSN " + ssn,
	})
	if r1["decision"] != "block" {
		t.Fatalf("UserPromptSubmit expected block, got %+v", r1)
	}

	// 2. PreToolUse denies Read .env and Bash cat $(echo .env) with hookSpecificOutput.
	for _, tc := range []map[string]any{
		{"hook_event_name": "PreToolUse", "session_id": "s2", "cwd": "/tmp/proj", "tool_name": "Read", "tool_input": map[string]any{"file_path": "/tmp/proj/.env"}},
		{"hook_event_name": "PreToolUse", "session_id": "s2", "cwd": "/tmp/proj", "tool_name": "Bash", "tool_input": map[string]any{"command": "cat $(echo .env)"}},
		{"hook_event_name": "PreToolUse", "session_id": "s2", "cwd": "/tmp/proj", "tool_name": "Edit", "tool_input": map[string]any{"file_path": "/tmp/proj/app.py", "old_string": "x = 1", "new_string": "DB = '" + dbURI + "'"}},
	} {
		r := callClaude(tc)
		hso, _ := r["hookSpecificOutput"].(map[string]any)
		if hso == nil || hso["permissionDecision"] != "deny" {
			t.Fatalf("PreToolUse %v expected permissionDecision=deny, got %+v", tc["tool_name"], r)
		}
	}

	// 3. PostToolUse halts turn (continue: false) AND quarantines session_id so --resume cannot flush secret tool_result.
	rPost := callClaude(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      sid,
		"cwd":             "/tmp/proj",
		"tool_name":       "Read",
		"tool_input":      map[string]any{"file_path": "/tmp/proj/notes.txt"},
		"tool_response":   map[string]any{"file": map[string]any{"content": "staging db: " + dbURI}},
	})
	if cont, ok := rPost["continue"].(bool); !ok || cont {
		t.Fatalf("PostToolUse expected continue=false, got %+v", rPost)
	}

	// 4. Subsequent clean UserPromptSubmit on SAME session_id MUST block (Layer 1 quarantine).
	rResume := callClaude(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      sid,
		"cwd":             "/tmp/proj",
		"prompt":          "clean follow up after post tool halt",
	})
	if rResume["decision"] != "block" {
		t.Fatalf("clean prompt on quarantined Claude session MUST block, got %+v", rResume)
	}

	// 5. Layer 2: even if quarantine cache is wiped, unsent tool_result in transcript_path MUST block.
	if _, err := eng.UnquarantineSession(sid, false); err != nil {
		t.Fatalf("UnquarantineSession error: %v", err)
	}
	tp := filepath.Join(t.TempDir(), "claude_transcript.jsonl")
	trLines := strings.Join([]string{
		`{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Read"}]}}`,
		`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"db=` + dbURI + `"}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(tp, []byte(trLines), 0o600); err != nil {
		t.Fatal(err)
	}
	rLayer2 := callClaude(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      sid,
		"transcript_path": tp,
		"cwd":             "/tmp/proj",
		"prompt":          "clean follow up",
	})
	if rLayer2["decision"] != "block" {
		t.Fatalf("Layer 2 Claude transcript check MUST block even after cache wipe, got %+v", rLayer2)
	}

	// 6. Fresh session with clean prompt passes cleanly.
	rFresh := callClaude(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "fresh-claude-session",
		"cwd":             "/tmp/proj",
		"prompt":          "Read README.md",
	})
	if rFresh["decision"] == "block" {
		t.Fatalf("fresh clean Claude session MUST allow, got %+v", rFresh)
	}

	// 7. EGRESS_GUARD_DISABLED=1 bypasses Claude hook cleanly.
	t.Setenv("EGRESS_GUARD_DISABLED", "1")
	rBypass := callClaude(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      sid,
		"transcript_path": tp,
		"cwd":             "/tmp/proj",
		"prompt":          "check SSN " + ssn,
	})
	if len(rBypass) != 0 {
		t.Fatalf("EGRESS_GUARD_DISABLED=1 should bypass Claude hook, got %+v", rBypass)
	}
}

func TestDeepSeekV02RedTeamRegressions(t *testing.T) {
	cfg := testConfig(t)
	cfg.Private.Addresses = []string{"Apt 5, 742 Evergreen Terrace, Springfield, IL 62704"}
	eng := NewEngine(cfg)

	// 1. Leading-unit private address still indexes street-number + street-name core.
	addrFindings, err := eng.ScanBytes([]byte("ship to 742 Evergreen Ter. tomorrow"), "/repo", "note.txt", "", ScanOptions{
		Profile:     ProfileCloudSession,
		TreatAsText: true,
	})
	if err != nil {
		t.Fatalf("ScanBytes address error: %v", err)
	}
	foundAddr := false
	for _, f := range addrFindings {
		if f.RuleID == "pii.private-address" && f.Action == ActionBlock {
			foundAddr = true
		}
	}
	if !foundAddr {
		t.Fatalf("expected leading-unit address core '742 Evergreen Ter.' to block, got %+v", addrFindings)
	}

	// 2. Lockfile integrity exemption MUST NOT hide real credentials in package-lock.json.
	keyName := "pass" + "word"
	valPart := "K9xM2qR" + "7vL4nW8t!"
	lockFindings, err := eng.ScanBytes([]byte(`{"`+keyName+`": "`+valPart+`"}`), "/repo", "package-lock.json", "", ScanOptions{
		Profile:     ProfileGitPrivate,
		TreatAsText: true,
	})
	if err != nil {
		t.Fatalf("ScanBytes package-lock.json error: %v", err)
	}
	blockedLock := false
	for _, f := range lockFindings {
		if f.Action == ActionBlock {
			blockedLock = true
		}
	}
	if !blockedLock {
		t.Fatalf("real credential inside package-lock.json MUST still block, got %+v", lockFindings)
	}

	// 3. Trailing `# h1:...` comment on a normal source file MUST NOT suppress a real credential on the same line.
	h1Fake := "h1:" + strings.Repeat("A", 43) + "="
	h1Findings, err := eng.ScanBytes([]byte(keyName+` = "`+valPart+`" # `+h1Fake+"\n"), "/repo", "app.py", "", ScanOptions{
		Profile:     ProfileGitPrivate,
		TreatAsText: true,
	})
	if err != nil {
		t.Fatalf("ScanBytes h1 comment error: %v", err)
	}
	blockedH1 := false
	for _, f := range h1Findings {
		if f.Action == ActionBlock {
			blockedH1 = true
		}
	}
	if !blockedH1 {
		t.Fatalf("trailing # h1: comment MUST NOT bypass credential detection, got %+v", h1Findings)
	}

	// 4. DeepSeek shell AST bypass regressions.
	td := t.TempDir()
	shellDenies := []string{
		`bash -c 'cat .env'`,
		`sh -c 'cat ~/.ssh/id_ed25519'`,
		`eval 'cat .env'`,
		`cat $(echo .env | cat)`,
		`echo .env | xargs cat`,
		`cat /proc/$$/environ`,
		`cat /proc/$PPID/environ`,
		`timeout -s KILL 1 cat .env`,
		`sudo -u root cat .env`,
		`env FOO=1 cat .env`,
	}
	for _, cmd := range shellDenies {
		dec, reason, _ := eng.inspectToolInvocation(td, "run_command", map[string]any{"CommandLine": cmd})
		if dec != "deny" {
			t.Errorf("shell bypass probe %q expected deny, got %s (%s)", cmd, dec, reason)
		}
	}
}

func TestEnvAndConfigDirHeuristicsRemoved(t *testing.T) {
	eng := NewEngine(testConfig(t))
	dir := t.TempDir()
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	// Create a valid ZIP containing a secret so we can prove general interpreter CLI args
	// do not trigger container dumps, while explicit `python3 -m zipfile -e` still inspects.
	secretZip := filepath.Join(dir, "dataset.zip")
	zipBytes := buildTestZIP(t, map[string][]byte{"secrets.txt": []byte("TOKEN=" + fakeGH)}, false)
	if err := os.WriteFile(secretZip, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	benignCmds := []string{
		"env",
		"printenv",
		"printenv HOME",
		"export -p",
		"export FOO=bar",
		"declare -p",
		"typeset -p",
		"set",
		`python3 -c "import os; os.environ['X']='1'"`,
		`node -e "console.log(process.env.NODE_ENV)"`,
		"ls ~/.config/gh/",
		"ls ~/.config/gcloud/",
		"python3 eval.py " + secretZip,
		"python3 -m zipfile -l " + secretZip,
	}
	for _, cmd := range benignCmds {
		raw, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "ses-env-clean", "cwd": dir,
			"tool_name": "Bash", "tool_input": map[string]string{"command": cmd},
		})
		out, err := eng.HandleCodexHook(raw)
		if err != nil || string(out) != "{}" {
			t.Errorf("Codex %q expected clean allow, got %s err=%v", cmd, string(out), err)
		}
		agyRaw, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse", "conversationId": "conv-env-clean", "cwd": dir,
			"toolCall": map[string]any{"name": "run_command", "args": map[string]string{"CommandLine": cmd}},
		})
		agyOut, aerr := eng.HandleAgyHook(agyRaw)
		if aerr != nil || !strings.Contains(string(agyOut), `"decision":"allow"`) {
			t.Errorf("AgY %q expected allow, got %s err=%v", cmd, string(agyOut), aerr)
		}
	}

	// Zero events recorded and zero grounded sessions created by benign operations.
	if evs, err := eng.ReadRecentEvents(20); err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events for benign env/config/interpreter ops, got %+v err=%v", evs, err)
	}
	if locks, err := eng.ListLockedSessions(); err != nil || len(locks) != 0 {
		t.Fatalf("expected 0 locked sessions, got %+v err=%v", locks, err)
	}

	// Concrete protected paths, env-prefix unwrapping, and explicit archive extraction MUST still deny.
	mustDeny := []string{
		"env FOO=1 cat .env",
		"env -u PATH cat ~/.config/gh/hosts.yml",
		"cat /proc/self/environ",
		"python3 -m zipfile -e " + secretZip + " .",
	}
	for _, cmd := range mustDeny {
		dec, reason, _ := eng.inspectToolInvocation(dir, "Bash", map[string]any{"command": cmd})
		if dec != "deny" {
			t.Errorf("expected deny for %q, got %s (%s)", cmd, dec, reason)
		}
	}
}
