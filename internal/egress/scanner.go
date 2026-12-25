package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ScanOptions controls a single scan invocation.
type ScanOptions struct {
	Profile            Profile
	RepoRoot           string
	Deep               bool     // Run optional CPU-only GLiNER2 advisory prose reviewer
	StrictPaths        bool     // Also block AllowedInfraPaths (for social publishing)
	StrictUngroupedPAN bool     // Match bare 15/16-digit Luhn-valid PANs without card keywords (outbound queries/URLs)
	TreatAsText        bool     // True for stdin, hooks, commit/tag messages (never skip on \x00)
	ScanMedia          bool     // Enable optional CPU OCR + barcode scanning for images & scanned PDFs
	NoMedia            bool     // Explicitly disable media OCR even on direct image targets
	RequireMedia       bool     // Mark Incomplete if ScanMedia is requested but media helper is unavailable
	MediaImageCap      int      // Optional cap on images inspected per scan invocation
	OCRPDFPages        int      // Optional explicit cap of PDF pages to rasterize via OCR
	ArchiveMembers     []string // Optional exact archive member paths to inspect (ZIP/TAR targeted extraction)
	MediaDedup         *mediaDedupCache
}

// BatchItem represents one named text item in `--stdin-json` batch scans.
type BatchItem struct {
	Location string `json:"location"`
	Text     string `json:"text"`
}

// Engine holds loaded configuration and executes deterministic + optional advisory scans.
type Engine struct {
	Cfg        *Config
	guardRoots []string
}

// NewEngine creates an Engine from Config.
func NewEngine(cfg *Config) *Engine {
	return &Engine{Cfg: cfg, guardRoots: guardCacheRoots(cfg.CacheDir)}
}

// Agent hooks inspect live filesystem paths. Git and CLI scans can refer to
// historical trees, so retain their strict lexical policy without resolving
// unrelated paths against the current checkout.
func (e *Engine) protectedStatePath(root, path string, live bool) bool {
	if live {
		return e.isGuardStatePath(root, path)
	}
	clean := filepath.Clean(expandUserPath(path))
	if pause := e.pauseStatePath(); pause != "" && clean == filepath.Clean(pause) {
		return true
	}
	norm := "/" + strings.ToLower(filepath.ToSlash(clean))
	return strings.Contains(norm, "/egress-guard/") && strings.HasSuffix(norm, "/paused.json")
}

// ScanPathOnly checks sensitive filename policy for a path.
func (e *Engine) ScanPathOnly(repoRoot, relPath, commit string, profile Profile) []Finding {
	return e.scanPathName(repoRoot, relPath, commit, profile, profile == ProfileCloudSession)
}

// Archive member names are virtual even when the outer file is a live hook input.
func (e *Engine) scanPathName(repoRoot, relPath, commit string, profile Profile, live bool) []Finding {
	matched, ruleID, desc := IsSensitiveFilePath(relPath, e.Cfg.Policy.ExtraSensitiveFileGlobs)
	if !matched && relPath != "" && e.protectedStatePath(repoRoot, relPath, live) {
		matched = true
		ruleID = "file.guard-state"
		desc = "Protected egress-guard state path"
	}
	if !matched {
		return nil
	}
	fp := FingerprintValue(ruleID, filepath.ToSlash(filepath.Clean(relPath)))
	if e.Cfg.IsAllowed(repoRoot, relPath, ruleID, fp) {
		return nil
	}
	return []Finding{{
		RuleID:      ruleID,
		Category:    "sensitive-file",
		Description: desc,
		Action:      ActionBlock,
		Profile:     profile,
		Location:    relPath,
		Commit:      commit,
		Fingerprint: fp,
		Redacted:    RedactToken("sensitive-file", relPath),
		Source:      "rules",
	}}
}

// ScanContent scans a buffer (blob, file, container, prompt, tool result) with filename,
// container extraction, and deterministic rules, returning a composable ContentResult.
func (e *Engine) ScanContent(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions) (ContentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	budget := &containerBudget{}
	return e.scanContentWithBudget(ctx, data, repoRoot, relPath, commit, opts, budget, 0)
}

func (e *Engine) scanContentWithBudget(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	if depth == 0 && relPath != "" {
		res.Findings = append(res.Findings, e.ScanPathOnly(repoRoot, relPath, commit, opts.Profile)...)
	}
	if !opts.TreatAsText {
		if kind := detectContainerKind(data); kind != "" {
			cres, cerr := e.scanContainerBytes(ctx, kind, data, repoRoot, relPath, commit, opts, budget, depth)
			if cerr != nil {
				return res, cerr
			}
			res.Merge(cres)
			filtered, suppressed := e.filterAndDedupe(repoRoot, relPath, res.Findings)
			res.Findings = filtered
			if suppressed {
				res.Suppressed = true
			}
			return res, nil
		}
		if imgKind := detectImageKind(data); imgKind != "" {
			ires, ierr := e.scanImageBytes(ctx, imgKind, data, repoRoot, relPath, commit, opts, budget)
			if ierr != nil {
				return res, ierr
			}
			res.Merge(ires)
			filtered, suppressed := e.filterAndDedupe(repoRoot, relPath, res.Findings)
			res.Findings = filtered
			if suppressed {
				res.Suppressed = true
			}
			return res, nil
		}
	}
	textRes, err := e.scanTextBytes(data, repoRoot, relPath, commit, opts)
	if err != nil {
		return res, err
	}
	res.Merge(textRes)
	filtered, suppressed := e.filterAndDedupe(repoRoot, relPath, res.Findings)
	res.Findings = filtered
	if suppressed {
		res.Suppressed = true
	}
	return res, nil
}

func (e *Engine) scanTextBytes(data []byte, repoRoot, relPath, commit string, opts ScanOptions) (ContentResult, error) {
	var res ContentResult
	text, ok := PrepareScanText(data, opts.TreatAsText)
	if !ok {
		return res, nil
	}
	blFindings, err := scanBetterleaks(text, relPath, commit, opts.Profile)
	if err != nil {
		return res, err
	}
	all := make([]Finding, 0, len(blFindings)+8)
	all = append(all, blFindings...)
	all = append(all, scanHardRulesOpts(e.Cfg, text, relPath, commit, opts.Profile, opts.StrictPaths, opts.StrictUngroupedPAN)...)
	filtered, suppressed := e.filterAndDedupe(repoRoot, relPath, all)
	res.Findings = filtered
	res.Suppressed = suppressed
	return res, nil
}

// ScanBytesDetailed scans a buffer and reports whether any finding was suppressed by IsAllowed.
// Retained as a compatibility wrapper over ScanContent.
func (e *Engine) ScanBytesDetailed(data []byte, repoRoot, relPath, commit string, opts ScanOptions) ([]Finding, bool, error) {
	res, err := e.ScanContent(context.Background(), data, repoRoot, relPath, commit, opts)
	return res.Findings, res.Suppressed, err
}

// ScanBytes scans a single buffer (blob, file, prompt, tool result) with filename + deterministic rules.
func (e *Engine) ScanBytes(data []byte, repoRoot, relPath, commit string, opts ScanOptions) ([]Finding, error) {
	res, err := e.ScanContent(context.Background(), data, repoRoot, relPath, commit, opts)
	return res.Findings, err
}

func (e *Engine) filterAndDedupe(repoRoot, relPath string, in []Finding) ([]Finding, bool) {
	if len(in) == 0 {
		return nil, false
	}
	out := make([]Finding, 0, len(in))
	suppressed := false
	for _, f := range in {
		if e.Cfg.IsAllowed(repoRoot, relPath, f.RuleID, f.Fingerprint) {
			suppressed = true
			continue
		}
		out = append(out, f)
	}
	return dedupeFindings(out), suppressed
}

// Raw and decoded forms may yield the same fingerprint. Always retain
// stronger evidence even if the ambiguous match came first.
func dedupeFindings(in []Finding) []Finding {
	if len(in) < 2 {
		return in
	}
	seen := make(map[string]int, len(in))
	out := in[:0]
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%d|%s|%s", f.RuleID, f.Location, f.Line, f.Commit, f.Fingerprint)
		if idx, dup := seen[key]; dup {
			if out[idx].ambiguous && !f.ambiguous {
				out[idx].ambiguous = false
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out
}

// ScanTextWithAdvisory scans text deterministically and, if opts.Deep && profile == public-strict,
// runs the optional CPU-only GLiNER2 prose reviewer in advisory mode.
func (e *Engine) ScanTextWithAdvisory(ctx context.Context, text, repoRoot, location string, opts ScanOptions) (*ScanResult, error) {
	opts.TreatAsText = true
	res := &ScanResult{
		Profile:  opts.Profile,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
		Scanned:  1,
	}
	findings, err := e.ScanBytes([]byte(text), repoRoot, location, "", opts)
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("scanner error: %v", err))
		res.Finalize()
		return res, err
	}
	res.Findings = append(res.Findings, findings...)

	if opts.Deep && opts.Profile == ProfilePublicStrict {
		adv, ran, warn := e.runGLiNERAdvisory(ctx, text, location)
		res.AdvisoryRan = ran
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		res.Findings = append(res.Findings, adv...)
	}
	res.Finalize()
	return res, nil
}

// ScanBatchWithAdvisory scans multiple named text items in one process (and one GLiNER2 model load).
func (e *Engine) ScanBatchWithAdvisory(ctx context.Context, items []BatchItem, opts ScanOptions) (*ScanResult, error) {
	opts.TreatAsText = true
	res := &ScanResult{
		Profile:  opts.Profile,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
	}
	deepChunks := make([]struct {
		loc  string
		text string
	}, 0, len(items))

	for _, it := range items {
		res.Scanned++
		findings, err := e.ScanBytes([]byte(it.Text), opts.RepoRoot, it.Location, "", opts)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("scanner error on %s: %v", it.Location, err))
			continue
		}
		res.Findings = append(res.Findings, findings...)
		if opts.Deep && opts.Profile == ProfilePublicStrict && len(it.Text) <= 512*1024 {
			deepChunks = append(deepChunks, struct {
				loc  string
				text string
			}{loc: it.Location, text: it.Text})
		}
	}

	if opts.Deep && opts.Profile == ProfilePublicStrict && len(deepChunks) > 0 {
		adv, ran, warn := e.runGLiNERBatch(ctx, deepChunks)
		res.AdvisoryRan = ran
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		res.Findings = append(res.Findings, adv...)
	}
	res.Finalize()
	return res, nil
}

// ScanPaths walks files/directories and scans each item.
func (e *Engine) ScanPaths(ctx context.Context, targets []string, opts ScanOptions) (*ScanResult, error) {
	res := &ScanResult{
		Profile:  opts.Profile,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
	}
	var deepChunks []struct {
		loc  string
		text string
	}

	if opts.MediaDedup == nil {
		opts.MediaDedup = newMediaDedupCache()
	}
	scanFile := func(fullPath string, explicitTarget bool) {
		rel := fullPath
		if opts.RepoRoot != "" {
			if r, err := filepath.Rel(opts.RepoRoot, fullPath); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}
		}
		fileOpts := opts
		if explicitTarget && !opts.NoMedia {
			// Explicit CLI file targets inspect images & scanned PDFs when helper is available.
			fileOpts.ScanMedia = true
		}
		info, err := os.Lstat(fullPath)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("cannot stat %s: %v", rel, err))
			return
		}
		res.Scanned++
		if info.Mode()&os.ModeSymlink != 0 {
			res.Findings = append(res.Findings, e.ScanPathOnly(opts.RepoRoot, rel, "", opts.Profile)...)
			linkTarget, lerr := os.Readlink(fullPath)
			if lerr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("cannot read symlink %s: %v", rel, lerr))
				return
			}
			res.Findings = append(res.Findings, e.ScanPathOnly(opts.RepoRoot, linkTarget, "", opts.Profile)...)
			resolvedTarget, rerr := filepath.EvalSymlinks(fullPath)
			if rerr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("broken or unreadable symlink %s: %v", rel, rerr))
				return
			}
			tInfo, serr := os.Stat(resolvedTarget)
			if serr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("cannot stat symlink target %s: %v", rel, serr))
				return
			}
			if tInfo.IsDir() {
				return
			}
			if tInfo.Size() > 16*1024*1024 {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped large symlink target (>16 MiB): %s", rel))
				return
			}
			data, derr := os.ReadFile(resolvedTarget)
			if derr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("cannot read symlink target %s: %v", rel, derr))
				return
			}
			cres, ferr := e.ScanContent(ctx, data, opts.RepoRoot, rel, "", fileOpts)
			if ferr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("scan error on symlink target %s: %v", rel, ferr))
				return
			}
			if cres.Incomplete {
				res.Incomplete = true
			}
			res.Warnings = append(res.Warnings, cres.Warnings...)
			res.Findings = append(res.Findings, cres.Findings...)
			return
		}
		// Mark very large files (> 16 MiB) explicitly incomplete while still checking filename policy.
		if info.Size() > 16*1024*1024 {
			res.Findings = append(res.Findings, e.ScanPathOnly(opts.RepoRoot, rel, "", opts.Profile)...)
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped large file (>16 MiB) content scan: %s", rel))
			return
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("cannot read %s: %v", rel, err))
			return
		}
		cres, err := e.ScanContent(ctx, data, opts.RepoRoot, rel, "", fileOpts)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("scan error on %s: %v", rel, err))
			return
		}
		if cres.Incomplete {
			res.Incomplete = true
		}
		res.Warnings = append(res.Warnings, cres.Warnings...)
		res.Findings = append(res.Findings, cres.Findings...)
		if opts.Deep && opts.Profile == ProfilePublicStrict && len(data) <= 512*1024 {
			if text, ok := PrepareScanText(data, false); ok {
				deepChunks = append(deepChunks, struct {
					loc  string
					text string
				}{loc: rel, text: text})
			}
		}
	}

	for _, t := range targets {
		info, err := os.Stat(t)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("missing target %s: %v", t, err))
			continue
		}
		if !info.IsDir() {
			scanFile(t, true)
			continue
		}
		_ = filepath.WalkDir(t, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				res.Incomplete = true
				res.Warnings = append(res.Warnings, fmt.Sprintf("walk error %s: %v", p, werr))
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "__pycache__" || name == ".venv" {
					return filepath.SkipDir
				}
				return nil
			}
			scanFile(p, false)
			return nil
		})
	}

	if opts.Deep && opts.Profile == ProfilePublicStrict && len(deepChunks) > 0 {
		adv, ran, warn := e.runGLiNERBatch(ctx, deepChunks)
		res.AdvisoryRan = ran
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		res.Findings = append(res.Findings, adv...)
	}

	res.Finalize()
	return res, nil
}

type glinerRequest struct {
	Items []struct {
		Location string `json:"location"`
		Text     string `json:"text"`
	} `json:"items"`
}

type glinerResponse struct {
	Findings []struct {
		Label       string  `json:"label"`
		Score       float64 `json:"score"`
		Location    string  `json:"location"`
		Line        int     `json:"line"`
		Fingerprint string  `json:"fingerprint"`
		Length      int     `json:"length"`
	} `json:"findings"`
	Error string `json:"error,omitempty"`
}

func (e *Engine) runGLiNERAdvisory(ctx context.Context, text, location string) ([]Finding, bool, string) {
	return e.runGLiNERBatch(ctx, []struct {
		loc  string
		text string
	}{{loc: location, text: text}})
}

func (e *Engine) runGLiNERBatch(ctx context.Context, items []struct {
	loc  string
	text string
}) ([]Finding, bool, string) {
	py := strings.TrimSpace(e.Cfg.Policy.GLiNERPython)
	script := strings.TrimSpace(e.Cfg.Policy.GLiNERScript)
	model := strings.TrimSpace(e.Cfg.Policy.GLiNERModel)
	if py == "" || script == "" || model == "" {
		return nil, false, "advisory GLiNER2 reviewer not configured in policy.toml (skipped)"
	}
	if _, err := os.Stat(py); err != nil {
		return nil, false, fmt.Sprintf("advisory GLiNER2 python missing at %s (skipped)", py)
	}
	if _, err := os.Stat(script); err != nil {
		return nil, false, fmt.Sprintf("advisory GLiNER2 script missing at %s (skipped)", script)
	}
	if _, err := os.Stat(model); err != nil {
		return nil, false, fmt.Sprintf("advisory GLiNER2 model missing at %s (skipped)", model)
	}

	req := glinerRequest{}
	for _, it := range items {
		req.Items = append(req.Items, struct {
			Location string `json:"location"`
			Text     string `json:"text"`
		}{Location: it.loc, Text: it.text})
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, false, fmt.Sprintf("marshal gliner request: %v", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, py, script, "--model", model, "--stdin-json")
	cmd.Env = append(os.Environ(),
		"CUDA_VISIBLE_DEVICES=",
		"HF_HUB_OFFLINE=1",
		"TRANSFORMERS_OFFLINE=1",
		"TOKENIZERS_PARALLELISM=false",
		"OMP_NUM_THREADS=4",
		"OPENBLAS_NUM_THREADS=4",
		"MKL_NUM_THREADS=4",
		"BLIS_NUM_THREADS=4",
		"NUMEXPR_NUM_THREADS=4",
	)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, false, fmt.Sprintf("advisory GLiNER2 failed (%v): %s", err, msg)
	}

	var resp glinerResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		return nil, false, fmt.Sprintf("parse advisory GLiNER2 JSON: %v", err)
	}
	if resp.Error != "" {
		return nil, false, fmt.Sprintf("advisory GLiNER2 error: %s", resp.Error)
	}

	out := make([]Finding, 0, len(resp.Findings))
	for _, gf := range resp.Findings {
		out = append(out, Finding{
			RuleID:      "advisory.gliner2." + gf.Label,
			Category:    "pii-advisory",
			Description: fmt.Sprintf("Advisory GLiNER2 prose PII candidate (%s, score=%.2f)", gf.Label, gf.Score),
			Action:      ActionReview,
			Profile:     ProfilePublicStrict,
			Location:    gf.Location,
			Line:        gf.Line,
			Fingerprint: gf.Fingerprint,
			Redacted:    fmt.Sprintf("<ADVISORY:%s:%dB>", strings.ToUpper(gf.Label), gf.Length),
			Advisory:    true,
			Source:      "gliner2",
		})
	}
	return out, true, ""
}
