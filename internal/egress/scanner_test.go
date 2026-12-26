package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	t.Setenv("EGRESS_GUARD_DISABLED", "")
	t.Setenv("EGRESS_GUARD_NO_PRIVATE", "")
	t.Setenv("EGRESS_GUARD_NO_NOTIFY", "1")
	dir := t.TempDir()
	includeHost := false
	cfg := &Config{
		ConfigDir:   dir,
		CacheDir:    filepath.Join(dir, "cache"),
		PolicyPath:  filepath.Join(dir, "policy.toml"),
		PrivatePath: filepath.Join(dir, "pii-private.toml"),
		AllowPath:   filepath.Join(dir, "allow.toml"),
		Policy: PolicyConfig{
			InternalHostnames:           []string{"workstation-box", "build-node"},
			IncludeCurrentHostname:      &includeHost,
			AllowedInfraPaths:           []string{"/srv/data/"},
			PublicVisibilityTTLSeconds:  86400,
			PrivateVisibilityTTLSeconds: 900,
		},
		Private: PrivateConfig{
			Emails:        []string{"private.person@example.org"},
			Phones:        []string{"+1 (415) 555-0199"},
			Addresses:     []string{"742 Evergreen Terrace, Springfield"},
			Names:         []string{"Jane Q. Sample"},
			CustomSecrets: []string{"CANARY_SECRET_991827"},
		},
	}
	cfg.PolicyHash = computePolicyHash(cfg)
	return cfg
}

func TestHardRulesAndZeroRawEcho(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	fakeDB := "postgres://" + "dbadmin:TopSecretPass42!@prod-db.internal:5432/app"
	// Synthesize a valid Luhn Visa test number dynamically.
	fakeCC := "4532" + "-" + "0151" + "-" + "1283" + "-" + "0366"
	fakeSSN := "123" + "-45-" + "6789"
	fakeKey := "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n" +
		"QyNTUxOQAAACB2ZXJ5c2VjcmV0dGVzdGtleW1hdGVyaWFsMTIzNDU2Nzg5MDEyMzQ1Njc4\n" +
		"-----END OPENSSH " + "PRIVATE KEY-----\n"

	fakeTSHost := "workstation-box.tail123" + ".ts.net"
	fakeTSIP := "100.64." + "12.34"

	sample := strings.Join([]string{
		"github = " + fakeGH,
		"db = " + fakeDB,
		"payment card: " + fakeCC,
		"Employee SSN: " + fakeSSN,
		"email: Private.Person@example.org",
		"call me at 415.555.0199",
		"lives at 742   Evergreen\tTerrace, Springfield",
		"token: CANARY_SECRET_991827",
		"host: " + fakeTSHost + " " + fakeTSIP,
		fakeKey,
	}, "\n")

	res, err := eng.ScanTextWithAdvisory(context.Background(), sample, "/tmp/repo", "leak.txt", ScanOptions{
		Profile: ProfilePublicStrict,
	})
	if err != nil {
		t.Fatalf("ScanTextWithAdvisory failed: %v", err)
	}
	if !res.Blocked {
		t.Fatalf("expected scan to block")
	}

	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{
		"secret.private-key-armored",
		"secret.db-uri-password",
		"pii.payment-card",
		"pii.ssn-contextual",
		"pii.private-email",
		"pii.private-phone",
		"pii.private-address",
		"pii.custom-canary",
		"infra.tailscale-dns",
		"infra.tailscale-ip",
		"infra.internal-hostname",
	} {
		if !rules[want] {
			t.Errorf("expected rule %q to fire; got rules=%v", want, rules)
		}
	}

	// Verify ZERO raw secret values leak into serialized JSON output.
	rawJSON, _ := json.Marshal(res)
	s := string(rawJSON)
	for _, forbidden := range []string{fakeGH, "TopSecretPass42!", fakeCC, fakeSSN, "private.person@example.org", "415", "Evergreen", "CANARY_SECRET_991827", "workstation-box", fakeTSIP} {
		if strings.Contains(strings.ToLower(s), strings.ToLower(forbidden)) {
			t.Errorf("raw sensitive value %q leaked in serialized output: %s", forbidden, s)
		}
	}
}

func TestFalsePositiveControls(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	safeDoc := strings.Join([]string{
		"# Pre-commit regex docs",
		`grep -qE '(BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY)' "$f"`,
		"postgres://postgres:postgres@127.0.0.1:5432/dev",
		"postgres://user:${DB_PASSWORD}@localhost:5432/app",
		"Bare invoice serial number: 123-45-6789",
		"Documented infrastructure path: /srv/data/models/aux/example",
		"Generic example path: /home/user/project",
		"SHA256 hex digest: 4532015112830366abcdef1234567890abcdef",
	}, "\n")

	res, err := eng.ScanTextWithAdvisory(context.Background(), safeDoc, "/tmp/repo", "docs/README.md", ScanOptions{
		Profile: ProfilePublicStrict,
	})
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if res.Blocked {
		t.Fatalf("expected clean doc not to block; findings=%+v", res.Findings)
	}

	// StrictPaths (social publishing) SHOULD block /srv/data/.
	resStrict, err := eng.ScanTextWithAdvisory(context.Background(), "Running from /srv/data/models/demo", "/tmp/repo", "post.md", ScanOptions{
		Profile:     ProfilePublicStrict,
		StrictPaths: true,
	})
	if err != nil {
		t.Fatalf("strict scan error: %v", err)
	}
	if !resStrict.Blocked {
		t.Fatalf("expected StrictPaths to block /srv/data/")
	}
}

func TestSensitiveFilePolicyAndTemplates(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	for _, blocked := range []string{
		".env",
		"sub/.env.local",
		"/home/user/.ssh/id_ed25519",
		"/home/user/.pi/agent/auth.json",
		"/home/user/.config/opencode/service.json",
		"/home/user/.config/swarm/swarm.toml",
		"/home/user/.local/state/swarm/token",
		"/home/user/.local/state/swarm/node-token",
		"/home/user/.local/state/swarm/server/node_tokens.json",
		"pii-private.toml",
	} {
		if f := eng.ScanPathOnly("/repo", blocked, "", ProfileCloudSession); len(f) == 0 {
			t.Errorf("expected %q to be blocked as sensitive file", blocked)
		}
	}
	for _, allowed := range []string{
		".env.example",
		".env.sample",
		".env.template",
		"/home/user/.ssh/id_ed25519.pub",
		"token",
		"node-token",
		"server/node_tokens.json",
		"/home/user/.local/state/swarm/runs/r-1/state.json",
		"README.md",
	} {
		if f := eng.ScanPathOnly("/repo", allowed, "", ProfileCloudSession); len(f) != 0 {
			t.Errorf("expected %q NOT to be blocked by filename rule, got %+v", allowed, f)
		}
	}
}

func TestAllowlistFingerprinting(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	sample := "secret=" + "CANARY_SECRET_991827"
	f1, err := eng.ScanBytes([]byte(sample), "/repo/a", "fixtures/test.txt", "", ScanOptions{Profile: ProfileGitPrivate, RepoRoot: "/repo/a"})
	if err != nil || len(f1) == 0 {
		t.Fatalf("expected initial finding, err=%v", err)
	}
	if err := cfg.AddAllowEntry(AllowEntry{
		Repo:        "/repo/a",
		RelPath:     "fixtures/test.txt",
		RuleID:      f1[0].RuleID,
		Fingerprint: f1[0].Fingerprint,
		Reason:      "unit test fixture",
	}); err != nil {
		t.Fatalf("AddAllowEntry failed: %v", err)
	}
	// Suppressed in exact repo+path:
	f2, _ := eng.ScanBytes([]byte(sample), "/repo/a", "fixtures/test.txt", "", ScanOptions{Profile: ProfileGitPrivate, RepoRoot: "/repo/a"})
	if len(f2) != 0 {
		t.Fatalf("expected exact repo+path+rule+fp to be suppressed, got %+v", f2)
	}
	// NOT suppressed in a different path:
	f3, _ := eng.ScanBytes([]byte(sample), "/repo/a", "src/prod.txt", "", ScanOptions{Profile: ProfileGitPrivate, RepoRoot: "/repo/a"})
	if len(f3) == 0 {
		t.Fatalf("expected different path NOT to be suppressed")
	}
}

func TestHarnessHookContracts(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	// 1. Antigravity PreToolUse deny on .env + force_ask on ~/.config/
	agyToolIn, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           "/tmp/proj",
		"toolCall": map[string]any{
			"name": "read_file",
			"args": map[string]any{"Path": ".env"},
		},
	})
	agyToolOut, err := eng.HandleAgyHook(agyToolIn)
	if err != nil {
		t.Fatalf("HandleAgyHook err: %v", err)
	}
	var agyTool map[string]any
	_ = json.Unmarshal(agyToolOut, &agyTool)
	if agyTool["decision"] != "deny" {
		t.Fatalf("expected AgY PreToolUse deny on .env, got %s", agyToolOut)
	}

	// 2. Antigravity PreInvocation terminate on secret at invocationNum=0, no-op on invocationNum=1
	agyInvIn, _ := json.Marshal(map[string]any{
		"hookEventName": "PreInvocation",
		"cwd":           "/tmp/proj",
		"invocationNum": 0,
		"lastUserInput": "Please debug CANARY_SECRET_991827",
	})
	agyInvOut, _ := eng.HandleAgyHook(agyInvIn)
	var agyInv map[string]any
	_ = json.Unmarshal(agyInvOut, &agyInv)
	if agyInv["terminationBehavior"] != "terminate" || agyInv["injectSteps"] == nil {
		t.Fatalf("expected AgY PreInvocation terminate + injectSteps, got %s", agyInvOut)
	}
	if strings.Contains(string(agyInvOut), "CANARY_SECRET_991827") {
		t.Fatalf("AgY output echoed raw canary: %s", agyInvOut)
	}

	// 3. Codex UserPromptSubmit + PreToolUse + PostToolUse
	codexPrompt, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"cwd":             "/tmp/proj",
		"prompt":          "Here is my key CANARY_SECRET_991827",
	})
	codexPromptOut, _ := eng.HandleCodexHook(codexPrompt)
	var cp map[string]any
	_ = json.Unmarshal(codexPromptOut, &cp)
	if cp["decision"] != "block" {
		t.Fatalf("expected Codex UserPromptSubmit block, got %s", codexPromptOut)
	}

	codexPre, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"cwd":             "/tmp/proj",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "cat ~/.ssh/id_ed25519"},
	})
	codexPreOut, _ := eng.HandleCodexHook(codexPre)
	if !strings.Contains(string(codexPreOut), `"permissionDecision":"deny"`) {
		t.Fatalf("expected Codex PreToolUse deny, got %s", codexPreOut)
	}

	codexPost, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"cwd":             "/tmp/proj",
		"tool_name":       "Bash",
		"tool_response":   "output leaked CANARY_SECRET_991827 here",
	})
	codexPostOut, _ := eng.HandleCodexHook(codexPost)
	if !strings.Contains(string(codexPostOut), `"decision":"block"`) || strings.Contains(string(codexPostOut), "CANARY_SECRET_991827") {
		t.Fatalf("expected Codex PostToolUse block without raw leak, got %s", codexPostOut)
	}

	// 4. Pi UDS round-trip
	sock := filepath.Join(t.TempDir(), "egress.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = eng.ServePiUDS(ctx, sock) }()
	for i := 0; i < 40; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix failed: %v", err)
	}
	defer conn.Close()
	reqBytes, _ := json.Marshal(PiHookRequest{Kind: "tool_result", Text: "found CANARY_SECRET_991827"})
	_, _ = conn.Write(append(reqBytes, '\n'))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read UDS response failed: %v", err)
	}
	var piResp PiHookResponse
	_ = json.Unmarshal(line, &piResp)
	if piResp.Decision != "sanitize" || strings.Contains(piResp.SanitizedText, "CANARY_SECRET_991827") {
		t.Fatalf("unexpected Pi UDS response: %+v", piResp)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test User",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test User",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestGitPreCommitPartialStagingAndPrePushHistory(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	bare := filepath.Join(t.TempDir(), "remote.git")
	runGit(t, filepath.Dir(bare), "init", "--bare", bare)

	work := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "init", "-b", "main")
	runGit(t, work, "remote", "add", "origin", bare)

	// Commit A (clean) and push to bare remote.
	if err := os.WriteFile(filepath.Join(work, "app.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", "app.txt")
	runGit(t, work, "commit", "-m", "initial clean commit")
	commitA := runGit(t, work, "rev-parse", "HEAD")
	runGit(t, work, "push", "-u", "origin", "main")

	// Partial staging test: stage clean content, then put secret ONLY in working tree.
	if err := os.WriteFile(filepath.Join(work, "app.txt"), []byte("clean staged update\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", "app.txt")
	if err := os.WriteFile(filepath.Join(work, "app.txt"), []byte("working tree only CANARY_SECRET_991827\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	origWD, _ := os.Getwd()
	defer func() { _ = os.Chdir(origWD) }()
	_ = os.Chdir(work)

	preClean, err := eng.RunGitPreCommit(context.Background())
	if err != nil {
		t.Fatalf("RunGitPreCommit err: %v", err)
	}
	if preClean.Blocked {
		t.Fatalf("partial staging failed: working-tree-only secret should NOT block staged clean blob; findings=%+v", preClean.Findings)
	}

	// Now stage the secret and overwrite working tree with clean content -> MUST block!
	runGit(t, work, "add", "app.txt")
	if err := os.WriteFile(filepath.Join(work, "app.txt"), []byte("clean working tree again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	preBlocked, err := eng.RunGitPreCommit(context.Background())
	if err != nil {
		t.Fatalf("RunGitPreCommit err: %v", err)
	}
	if !preBlocked.Blocked {
		t.Fatalf("partial staging failed: staged secret MUST block even when working tree is clean")
	}

	// Commit B (introduces secret) then Commit C (removes secret): endpoint diff A..C is clean,
	// but pre-push MUST catch commit B in reachable history!
	runGit(t, work, "commit", "--no-verify", "-m", "commit B with secret")
	runGit(t, work, "add", "app.txt")
	runGit(t, work, "commit", "--no-verify", "-m", "commit C removes secret")
	commitC := runGit(t, work, "rev-parse", "HEAD")

	refLine := "refs/heads/main " + commitC + " refs/heads/main " + commitA + "\n"
	pushRes, err := eng.RunGitPrePush(context.Background(), "origin", bare, strings.NewReader(refLine), ProfilePublicStrict)
	if err != nil {
		t.Fatalf("RunGitPrePush err: %v", err)
	}
	if !pushRes.Blocked {
		t.Fatalf("pre-push MUST catch secret introduced in commit B and deleted in commit C")
	}

	// Annotated tag message secret check on clean commit A.
	runGit(t, work, "tag", "-a", "v1.0-leak", commitA, "-m", "release note CANARY_SECRET_991827")
	tagOID := runGit(t, work, "rev-parse", "refs/tags/v1.0-leak")
	tagRefLine := "refs/tags/v1.0-leak " + tagOID + " refs/tags/v1.0-leak " + zeroOID + "\n"
	tagRes, err := eng.RunGitPrePush(context.Background(), "origin", bare, strings.NewReader(tagRefLine), ProfilePublicStrict)
	if err != nil {
		t.Fatalf("RunGitPrePush tag err: %v", err)
	}
	if !tagRes.Blocked {
		t.Fatalf("pre-push MUST catch secret in annotated tag message")
	}
}
