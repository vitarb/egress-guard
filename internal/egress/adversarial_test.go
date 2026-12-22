package egress

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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
		"printenv OPENAI_API_KEY",
		"/usr/bin/env",
		"declare -p",
		"export -p",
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
