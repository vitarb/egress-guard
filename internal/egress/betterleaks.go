package egress

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	blconfig "github.com/betterleaks/betterleaks/v2/config"
	blreport "github.com/betterleaks/betterleaks/v2/report"
	blscan "github.com/betterleaks/betterleaks/v2/scan"
)

// reUpperSnakeIdent matches ALL_CAPS_SNAKE_CASE constant/variable references like VALKEY_PASS or DB_PASSWORD.
var (
	reUpperSnakeIdent = regexp.MustCompile(`^[A-Z][A-Z0-9]*_[A-Z0-9_]+$`)
	reGoSumHash       = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{40,46}=$`)
	reLockIntegrity   = regexp.MustCompile(`^(?:sha(?:1|256|384|512)-[A-Za-z0-9+/=]{20,}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|h1:[A-Za-z0-9+/]{40,46}=)$`)
)

var lockfileBasenames = map[string]bool{
	"go.sum":            true,
	"cargo.lock":        true,
	"package-lock.json": true,
	"pnpm-lock.yaml":    true,
	"yarn.lock":         true,
	"uv.lock":           true,
	"poetry.lock":       true,
	"gemfile.lock":      true,
	"composer.lock":     true,
	"flake.lock":        true,
}

func isLockfileLocation(location string) bool {
	if location == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(location))
	return lockfileBasenames[base]
}

// betterleaksEngine wraps Betterleaks v2.0.3 in strict detection-only mode.
// No validator or analyzer is ever instantiated, so zero network calls can occur
// regardless of inherited BETTERLEAKS_VALIDATE / BETTERLEAKS_ANALYZE env vars.
type betterleaksEngine struct {
	once    sync.Once
	scanner *blscan.Scanner
	err     error
}

var sharedBetterleaks betterleaksEngine

func getBetterleaksScanner() (*blscan.Scanner, error) {
	sharedBetterleaks.once.Do(func() {
		cfg, err := blconfig.Default()
		if err != nil {
			sharedBetterleaks.err = fmt.Errorf("load betterleaks default config: %w", err)
			return
		}
		// WithAllowSignatures() with no arguments disables inline gitleaks:allow / betterleaks:allow markers.
		// Keep Match.Value unredacted strictly inside scanBetterleaks so placeholder filtering inspects the
		// actual extracted secret value (never the post-redaction "REDACTED" string or unrelated comments),
		// then discard raw values immediately and emit strictly redacted Finding structs.
		s, err := blscan.New(
			cfg,
			blscan.WithAllowSignatures(),
			blscan.WithMaxDecodeDepth(2),
		)
		if err != nil {
			sharedBetterleaks.err = fmt.Errorf("init betterleaks scanner: %w", err)
			return
		}
		sharedBetterleaks.scanner = s
	})
	return sharedBetterleaks.scanner, sharedBetterleaks.err
}

// placeholderSubstrings suppresses obvious documentation/test template secret values.
// Checked ONLY against the extracted Match.Value (never Match.Line) for generic rules.
var placeholderSubstrings = []string{
	"example",
	"placeholder",
	"your_api_key",
	"your-api-key",
	"your_token",
	"your-token",
	"changeme",
	"replace_me",
	"dummy",
	"redacted",
	"docker-e2e",
	"docker_e2e",
	"e2e-pass",
	"e2e_pass",
	"e2e-secret",
	"e2e_secret",
	"test-pass",
	"test_pass",
	"test-secret",
	"test_secret",
	"dev-pass",
	"dev_pass",
	"local-pass",
	"local_pass",
	"fake-pass",
	"fake_pass",
	"sample-pass",
	"sample_pass",
	"demo-pass",
	"demo_pass",
	"000000000000",
	"1234567890",
	"xxxxxxxxxxxx",
	"aaaaaaaaaaaa",
}

// isUnquotedConstantRef returns true when an extracted value is an unquoted ALL_CAPS_SNAKE_CASE
// code identifier (e.g. `"VALKEY_PASSWORD": VALKEY_PASS` or `password = DB_PASS`) rather than a string literal.
func isUnquotedConstantRef(val, full string) bool {
	if !reUpperSnakeIdent.MatchString(val) {
		return false
	}
	if strings.Contains(full, `"`+val+`"`) || strings.Contains(full, `'`+val+`'`) || strings.Contains(full, "`"+val+"`") {
		return false
	}
	return true
}

func isObviousPlaceholder(f blreport.Finding, location string) bool {
	val := strings.TrimSpace(f.Match.Value)
	if val == "" {
		return false
	}
	lowVal := strings.ToLower(val)

	switch f.RuleID {
	case "generic-api-key", "generic-password":
		if reGoSumHash.MatchString(val) || reGoSumHash.MatchString(strings.TrimSpace(f.Match.Full)) {
			return true
		}
		if f.RuleID == "generic-api-key" && isLockfileLocation(location) {
			if strings.EqualFold(filepath.Base(location), "go.sum") || reLockIntegrity.MatchString(val) {
				return true
			}
		}
		if strings.HasPrefix(lowVal, "${") || strings.HasPrefix(lowVal, "<") || strings.HasPrefix(lowVal, "$") {
			return true
		}
		if isUnquotedConstantRef(val, f.Match.Full) {
			return true
		}
		for _, p := range placeholderSubstrings {
			if strings.Contains(lowVal, p) {
				return true
			}
		}
	case "generic-credential-uri":
		// Extract user/password/host from Match.Value or Match.Full before deciding placeholder status.
		for _, candidate := range []string{val, strings.TrimSpace(f.Match.Full)} {
			if candidate == "" {
				continue
			}
			if u, err := url.Parse(candidate); err == nil && u.User != nil {
				user := u.User.Username()
				if pw, ok := u.User.Password(); ok {
					if isPlaceholderPassword(pw) || isLoopbackSameUserPass(u.Hostname(), user, pw) {
						return true
					}
				}
			}
		}
		if isPlaceholderPassword(val) {
			return true
		}
		lowFull := strings.ToLower(f.Match.Full)
		for _, benign := range []string{"postgres:postgres@", "user:pass@", "user:password@", "root:root@", ":${", ":<"} {
			if strings.Contains(lowFull, benign) {
				return true
			}
		}
	}
	return false
}

// scanBetterleaks runs Betterleaks detection-only scanning over text.
func scanBetterleaks(text, location, commit string, profile Profile) ([]Finding, error) {
	sc, err := getBetterleaksScanner()
	if err != nil {
		return nil, err
	}
	rawFindings := sc.ScanString(text)
	if len(rawFindings) == 0 {
		return nil, nil
	}
	out := make([]Finding, 0, len(rawFindings))
	for _, rf := range rawFindings {
		// Armored private keys are handled by our structural rule (which supports single-line Ed25519,
		// JSON \n-escaped PEMs, and PGP blocks while avoiding regex/doc header false positives).
		if rf.RuleID == "private-key" {
			continue
		}
		if isObviousPlaceholder(rf, location) {
			continue
		}
		fp := rf.Match.Fingerprint
		if len(fp) > 16 {
			fp = fp[:16]
		}
		if fp == "" {
			fp = FingerprintValue("bl:"+rf.RuleID, rf.Match.Value)
		}
		desc := rf.Description
		if desc == "" {
			desc = "Credential detected by Betterleaks"
		}
		out = append(out, Finding{
			RuleID:      "secret." + rf.RuleID,
			Category:    "secret",
			Description: desc,
			Action:      ActionBlock,
			Profile:     profile,
			Location:    location,
			Line:        rf.Location.StartLine,
			Commit:      commit,
			Fingerprint: fp,
			Redacted:    "<REDACTED:SECRET>",
			Source:      "betterleaks",
		})
	}
	return out, nil
}
