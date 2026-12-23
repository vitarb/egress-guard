package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"
)

// PolicyConfig holds non-secret workstation/user policy with sensible defaults.
type PolicyConfig struct {
	// InternalHostnames are blocked under public-strict profile.
	InternalHostnames []string `toml:"internal_hostnames"`
	// IncludeCurrentHostname automatically adds os.Hostname() to InternalHostnames when true.
	IncludeCurrentHostname *bool `toml:"include_current_hostname"`
	// AllowedInfraPaths are path prefixes explicitly permitted in public docs (e.g. ["/srv/data/"]).
	// Ignored when StrictPaths is passed (e.g. social publishing).
	AllowedInfraPaths []string `toml:"allowed_infra_paths"`
	// ExtraSensitiveFileGlobs adds additional sensitive file basenames/globs.
	ExtraSensitiveFileGlobs []string `toml:"extra_sensitive_file_globs"`
	// BannedWords blocks configured whole words/phrases in cloud-session and public-strict (allowed in git-private).
	BannedWords []string `toml:"banned_words"`
	// BlockCryptoAddresses blocks checksum-validated mainnet Bitcoin addresses in cloud-session and public-strict (default true).
	BlockCryptoAddresses *bool `toml:"block_crypto_addresses"`
	// AllowShallowGit permits shallow clones in pre-push instead of returning ExitIncomplete.
	AllowShallowGit bool `toml:"allow_shallow_git"`
	// PublicVisibilityTTLSeconds caches verified public GitHub repos (default 86400).
	PublicVisibilityTTLSeconds int `toml:"public_visibility_ttl_seconds"`
	// PrivateVisibilityTTLSeconds caches verified private GitHub repos (default 900).
	PrivateVisibilityTTLSeconds int `toml:"private_visibility_ttl_seconds"`

	// Advisory GLiNER2 CPU-only prose reviewer settings (optional).
	GLiNERPython string `toml:"gliner_python"`
	GLiNERScript string `toml:"gliner_script"`
	GLiNERModel  string `toml:"gliner_model"`

	// Optional offline CPU media OCR + barcode sidecar (images & scanned PDFs).
	MediaSocket           string   `toml:"media_socket"`
	MediaPython           string   `toml:"media_python"`
	MediaScript           string   `toml:"media_script"`
	MediaModelDir         string   `toml:"media_model_dir"`
	SensitiveMediaDirs    []string `toml:"sensitive_media_dirs"`
	BlockExifGPS          *bool    `toml:"block_exif_gps"`
	ScanMediaInPreCommit  bool     `toml:"scan_media_in_pre_commit"`
	ScanMediaInGitHistory bool     `toml:"scan_media_in_git_history"`

	// Optional desktop notification and sanitized block audit log settings.
	Notify                  string   `toml:"notify"`                    // "auto" (default) | "on" | "off"
	NotifyCommand           []string `toml:"notify_command"`            // Optional custom notifier argv receiving sanitized JSON on stdin
	NotifyCooldownSeconds   int      `toml:"notify_cooldown_seconds"`   // Per-(agent,workspace,rule) cooldown (default 30)
	NotifyEscalateThreshold int      `toml:"notify_escalate_threshold"` // Blocks in 5m to escalate to critical (default 3)

	// Session egress circuit-breaker controls (both enabled by default).
	// TaintOnIngest passively grounds external egress tools for a local-model session after it
	// reads sensitive secrets/PII (local tools keep working; prevents first-try obfuscated exfil).
	TaintOnIngest *bool `toml:"taint_on_ingest"`
	// GroundOnTripwire grounds all subsequent outbound egress tools for a session once any
	// outbound tool call trips a blocking secret/PII rule until the user clears it or starts a new session.
	GroundOnTripwire *bool `toml:"ground_on_tripwire"`

	// Optional path to Pi models.json or managed local endpoints file for Pi local-model verification.
	LocalModelsFile string `toml:"local_models_file"`

	// Optional incident investigation settings (excluded from scanner PolicyHash).
	InvestigateHarness string   `toml:"investigate_harness"` // "auto" (default) | "agy" | "codex" | "claude" | "opencode" | "pi" | "gemini"
	InvestigateModel   string   `toml:"investigate_model"`   // Optional model override passed to the investigator harness
	InvestigateWorkdir string   `toml:"investigate_workdir"` // Optional trusted working directory (defaults to neutral $HOME)
	InvestigateCommand []string `toml:"investigate_command"` // Optional custom direct argv template ({prompt}, {workdir})
}

// PrivateConfig holds owner-only personal canaries (mode 0600, never committed or snapshotted).
type PrivateConfig struct {
	Emails             []string `toml:"emails"`
	Phones             []string `toml:"phones"`
	Addresses          []string `toml:"addresses"`
	Names              []string `toml:"names"`
	CustomSecrets      []string `toml:"custom_secrets"`
	BannedWords        []string `toml:"banned_words"`
	BlockCommitEmails  []string `toml:"block_commit_emails"`
	WarnOnCommitEmails []string `toml:"warn_on_commit_emails"`
}

// AllowEntry is an operator-controlled fingerprinted exception.
type AllowEntry struct {
	Repo        string `toml:"repo"`
	RelPath     string `toml:"rel_path"`
	RuleID      string `toml:"rule_id"`
	Fingerprint string `toml:"fingerprint"`
	Reason      string `toml:"reason,omitempty"`
}

// AllowConfig holds operator-approved fingerprinted exceptions.
type AllowConfig struct {
	Exceptions []AllowEntry `toml:"exceptions"`
}

// Config bundles resolved runtime policy, private canaries, allowlist, and warnings.
type Config struct {
	ConfigDir   string
	CacheDir    string
	PolicyPath  string
	PrivatePath string
	AllowPath   string
	CurrentUser string
	Policy             PolicyConfig
	Private            PrivateConfig
	Allow              AllowConfig
	Warnings           []string
	PolicyHash         string
	PolicyBannedWords  []string
	PrivateBannedWords []string
}

func normalizeBannedList(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		normed := normalizePhrase(item)
		if utf8.RuneCountInString(normed) < 3 {
			continue
		}
		if _, dup := seen[normed]; dup {
			continue
		}
		seen[normed] = struct{}{}
		out = append(out, normed)
	}
	return out
}

// BlockCryptoAddressesEnabled returns true unless explicitly disabled in policy.toml.
func (c *Config) BlockCryptoAddressesEnabled() bool {
	if c == nil || c.Policy.BlockCryptoAddresses == nil {
		return true
	}
	return *c.Policy.BlockCryptoAddresses
}

// NotifyMode returns the normalized notification mode ("auto", "on", or "off").
func (c *Config) NotifyMode() string {
	if c == nil {
		return "auto"
	}
	switch strings.ToLower(strings.TrimSpace(c.Policy.Notify)) {
	case "off", "false", "0", "disabled", "none":
		return "off"
	case "on", "true", "1", "enabled":
		return "on"
	default:
		return "auto"
	}
}

// NotifyCooldown returns the effective per-(agent,workspace,rule) notification cooldown.
func (c *Config) NotifyCooldown() int {
	if c != nil && c.Policy.NotifyCooldownSeconds > 0 {
		return c.Policy.NotifyCooldownSeconds
	}
	return 30
}

// NotifyEscalateCount returns the 5-minute repeat-block threshold for critical escalation.
func (c *Config) NotifyEscalateCount() int {
	if c != nil && c.Policy.NotifyEscalateThreshold > 0 {
		return c.Policy.NotifyEscalateThreshold
	}
	return 3
}

// BlockExifGPSEnabled returns true unless explicitly disabled in policy.toml.
func (c *Config) BlockExifGPSEnabled() bool {
	if c == nil || c.Policy.BlockExifGPS == nil {
		return true
	}
	return *c.Policy.BlockExifGPS
}

// TaintOnIngestEnabled returns true unless explicitly disabled in policy.toml.
func (c *Config) TaintOnIngestEnabled() bool {
	if c == nil || c.Policy.TaintOnIngest == nil {
		return true
	}
	return *c.Policy.TaintOnIngest
}

// GroundOnTripwireEnabled returns true unless explicitly disabled in policy.toml.
func (c *Config) GroundOnTripwireEnabled() bool {
	if c == nil || c.Policy.GroundOnTripwire == nil {
		return true
	}
	return *c.Policy.GroundOnTripwire
}

// ResolvedSensitiveMediaDirs returns configured sensitive media directories, defaulting to
// ~/Downloads, ~/Desktop, and ~/Pictures when omitted (an explicit empty slice disables them).
func (c *Config) ResolvedSensitiveMediaDirs() []string {
	if c != nil && c.Policy.SensitiveMediaDirs != nil {
		return c.Policy.SensitiveMediaDirs
	}
	return []string{"~/Downloads", "~/Desktop", "~/Pictures"}
}

// MediaExtractorIdentity computes a stable hash of the active media helper and local model
// manifest so blob-cache.json invalidates cleanly whenever helper/models are installed,
// upgraded, or removed.
func (c *Config) MediaExtractorIdentity() string {
	if c == nil {
		return "none"
	}
	sock := strings.TrimSpace(c.Policy.MediaSocket)
	py := strings.TrimSpace(c.Policy.MediaPython)
	script := strings.TrimSpace(c.Policy.MediaScript)
	mdir := strings.TrimSpace(c.Policy.MediaModelDir)
	if sock == "" && (py == "" || script == "" || mdir == "") {
		return "none"
	}
	h := sha256.New()
	fmt.Fprintf(h, "v=%s|sock=%s|py=%s|script=%s|mdir=%s", Version, sock, py, script, mdir)
	if mdir != "" {
		expDir := expandUserPath(mdir)
		if b, err := os.ReadFile(filepath.Join(expDir, "manifest.json")); err == nil {
			h.Write(b)
		} else if ents, err := os.ReadDir(expDir); err == nil {
			for _, ent := range ents {
				if info, ierr := ent.Info(); ierr == nil {
					fmt.Fprintf(h, "|%s:%d:%d", ent.Name(), info.Size(), info.ModTime().Unix())
				}
			}
		}
	}
	if script != "" {
		if info, err := os.Stat(expandUserPath(script)); err == nil {
			fmt.Fprintf(h, "|script:%d:%d", info.Size(), info.ModTime().Unix())
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func resolveCurrentUser() string {
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return strings.ToLower(u)
	}
	if u := strings.TrimSpace(os.Getenv("LOGNAME")); u != "" {
		return strings.ToLower(u)
	}
	if cur, err := user.Current(); err == nil && cur != nil {
		return strings.ToLower(strings.TrimSpace(cur.Username))
	}
	return ""
}

func defaultConfigDir() string {
	if v := strings.TrimSpace(os.Getenv("EGRESS_GUARD_CONFIG_DIR")); v != "" {
		return v
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "egress-guard")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "egress-guard")
}

func defaultCacheDir() string {
	if v := strings.TrimSpace(os.Getenv("EGRESS_GUARD_CACHE_DIR")); v != "" {
		return v
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "egress-guard")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "egress-guard")
}

// LoadConfig loads policy.toml, pii-private.toml (if present), and allow.toml with sensible defaults.
func LoadConfig() (*Config, error) {
	cfgDir := defaultConfigDir()
	cacheDir := defaultCacheDir()

	policyPath := strings.TrimSpace(os.Getenv("EGRESS_GUARD_POLICY"))
	if policyPath == "" {
		policyPath = filepath.Join(cfgDir, "policy.toml")
	}
	privatePath := strings.TrimSpace(os.Getenv("EGRESS_GUARD_PRIVATE"))
	if privatePath == "" {
		privatePath = filepath.Join(cfgDir, "pii-private.toml")
	}
	allowPath := strings.TrimSpace(os.Getenv("EGRESS_GUARD_ALLOW"))
	if allowPath == "" {
		allowPath = filepath.Join(cfgDir, "allow.toml")
	}

	includeHost := true
	cfg := &Config{
		ConfigDir:   cfgDir,
		CacheDir:    cacheDir,
		PolicyPath:  policyPath,
		PrivatePath: privatePath,
		AllowPath:   allowPath,
		CurrentUser: resolveCurrentUser(),
		Policy: PolicyConfig{
			IncludeCurrentHostname:      &includeHost,
			PublicVisibilityTTLSeconds:  86400,
			PrivateVisibilityTTLSeconds: 900,
		},
	}

	if data, err := os.ReadFile(policyPath); err == nil {
		if _, err := toml.Decode(string(data), &cfg.Policy); err != nil {
			return nil, fmt.Errorf("parse policy %s: %w", policyPath, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read policy %s: %w", policyPath, err)
	}

	if cfg.Policy.PublicVisibilityTTLSeconds <= 0 {
		cfg.Policy.PublicVisibilityTTLSeconds = 86400
	}
	if cfg.Policy.PrivateVisibilityTTLSeconds <= 0 {
		cfg.Policy.PrivateVisibilityTTLSeconds = 900
	}
	if cfg.Policy.IncludeCurrentHostname == nil || *cfg.Policy.IncludeCurrentHostname {
		if h, err := os.Hostname(); err == nil {
			h = strings.TrimSpace(h)
			if len(h) >= 3 && !strings.EqualFold(h, "localhost") {
				found := false
				for _, existing := range cfg.Policy.InternalHostnames {
					if strings.EqualFold(existing, h) {
						found = true
						break
					}
				}
				if !found {
					cfg.Policy.InternalHostnames = append(cfg.Policy.InternalHostnames, h)
				}
			}
		}
	}

	// Private canaries (optional; enforce mode 0600 warning if group/other readable).
	if os.Getenv("EGRESS_GUARD_NO_PRIVATE") != "1" {
		if info, err := os.Stat(privatePath); err == nil {
			if info.Mode().Perm()&0o077 != 0 {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("private config %s has loose permissions (%04o); run chmod 600", privatePath, info.Mode().Perm()))
			}
			data, rerr := os.ReadFile(privatePath)
			if rerr != nil {
				return nil, fmt.Errorf("read private config %s: %w", privatePath, rerr)
			}
			if _, derr := toml.Decode(string(data), &cfg.Private); derr != nil {
				return nil, fmt.Errorf("parse private config %s: %w", privatePath, derr)
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("stat private config %s: %w", privatePath, err)
		}
	}

	// Operator-controlled allowlist (optional).
	if data, err := os.ReadFile(allowPath); err == nil {
		if _, derr := toml.Decode(string(data), &cfg.Allow); derr != nil {
			return nil, fmt.Errorf("parse allowlist %s: %w", allowPath, derr)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read allowlist %s: %w", allowPath, err)
	}

	cfg.PolicyBannedWords = normalizeBannedList(cfg.Policy.BannedWords)
	cfg.PrivateBannedWords = normalizeBannedList(cfg.Private.BannedWords)
	cfg.PolicyHash = computePolicyHash(cfg)
	return cfg, nil
}

// LoadPolicyOnly loads policy.toml and resolved config/cache directories without ever
// reading pii-private.toml or allow.toml (used by read-only diagnostic/investigate paths).
func LoadPolicyOnly() (*Config, error) {
	cfgDir := defaultConfigDir()
	cacheDir := defaultCacheDir()
	policyPath := strings.TrimSpace(os.Getenv("EGRESS_GUARD_POLICY"))
	if policyPath == "" {
		policyPath = filepath.Join(cfgDir, "policy.toml")
	}
	includeHost := true
	cfg := &Config{
		ConfigDir:   cfgDir,
		CacheDir:    cacheDir,
		PolicyPath:  policyPath,
		CurrentUser: resolveCurrentUser(),
		Policy: PolicyConfig{
			IncludeCurrentHostname:      &includeHost,
			PublicVisibilityTTLSeconds:  86400,
			PrivateVisibilityTTLSeconds: 900,
		},
	}
	if data, err := os.ReadFile(policyPath); err == nil {
		if _, err := toml.Decode(string(data), &cfg.Policy); err != nil {
			return nil, fmt.Errorf("parse policy %s: %w", policyPath, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read policy %s: %w", policyPath, err)
	}
	return cfg, nil
}

func computePolicyHash(cfg *Config) string {
	pol := cfg.Policy
	// Diagnostic/investigation launcher preferences never affect scan results.
	pol.InvestigateHarness = ""
	pol.InvestigateModel = ""
	pol.InvestigateWorkdir = ""
	pol.InvestigateCommand = nil
	h := sha256.New()
	enc, _ := json.Marshal(struct {
		Version     string
		CurrentUser string
		MediaID     string
		Policy      PolicyConfig
		Private     PrivateConfig
		Allow       AllowConfig
	}{
		Version:     Version,
		CurrentUser: cfg.CurrentUser,
		MediaID:     cfg.MediaExtractorIdentity(),
		Policy:      pol,
		Private:     cfg.Private,
		Allow:       cfg.Allow,
	})
	h.Write(enc)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// IsAllowed checks if a finding matches an operator-controlled fingerprinted exception.
func (c *Config) IsAllowed(repo, relPath, ruleID, fp string) bool {
	normRepo := filepath.Clean(strings.TrimSpace(repo))
	normRel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(relPath), "./"))
	for _, e := range c.Allow.Exceptions {
		if e.RuleID != ruleID || e.Fingerprint != fp {
			continue
		}
		if e.Repo != "" && e.Repo != "*" && filepath.Clean(e.Repo) != normRepo {
			continue
		}
		if e.RelPath != "" && e.RelPath != "*" && filepath.ToSlash(strings.TrimPrefix(e.RelPath, "./")) != normRel {
			continue
		}
		return true
	}
	return false
}

// AddAllowEntry appends an operator-controlled fingerprinted exception atomically.
func (c *Config) AddAllowEntry(entry AllowEntry) error {
	if err := os.MkdirAll(filepath.Dir(c.AllowPath), 0o700); err != nil {
		return err
	}
	for _, existing := range c.Allow.Exceptions {
		if existing.Repo == entry.Repo && existing.RelPath == entry.RelPath &&
			existing.RuleID == entry.RuleID && existing.Fingerprint == entry.Fingerprint {
			return nil
		}
	}
	c.Allow.Exceptions = append(c.Allow.Exceptions, entry)
	var b strings.Builder
	b.WriteString("# Operator-controlled fingerprinted exceptions for egress-guard.\n")
	b.WriteString("# Managed by `egress-guard allow`; never overridden by repository configs.\n\n")
	for _, e := range c.Allow.Exceptions {
		b.WriteString("[[exceptions]]\n")
		fmt.Fprintf(&b, "repo = %q\n", e.Repo)
		fmt.Fprintf(&b, "rel_path = %q\n", e.RelPath)
		fmt.Fprintf(&b, "rule_id = %q\n", e.RuleID)
		fmt.Fprintf(&b, "fingerprint = %q\n", e.Fingerprint)
		if e.Reason != "" {
			fmt.Fprintf(&b, "reason = %q\n", e.Reason)
		}
		b.WriteString("\n")
	}
	tmp := fmt.Sprintf("%s.tmp.%d", c.AllowPath, os.Getpid())
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.AllowPath)
}
