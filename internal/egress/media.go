package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	mediaProtocolVersion   = 1
	maxMediaResponseBytes  = 2 * 1024 * 1024
	maxMediaInputBytes     = 16 * 1024 * 1024
	udsConnectTimeout      = 250 * time.Millisecond
	minRemainingForOneShot = 900 * time.Millisecond
)

// MediaHealthInfo describes live health of the optional media OCR/barcode backend.
type MediaHealthInfo struct {
	Configured  bool
	Mode        string // "daemon" | "oneshot" | "none"
	Ready       bool
	ExtractorID string
	Detail      string
	LatencyMS   float64
}

type mediaExtractRequest struct {
	Protocol   int    `json:"protocol"`
	Kind       string `json:"kind"`
	ImageB64   string `json:"image_b64,omitempty"`
	DeadlineMS int64  `json:"deadline_ms,omitempty"`
}

type mediaBarcode struct {
	Format string `json:"format"`
	Text   string `json:"text"`
}

type mediaExtractResponse struct {
	Protocol        int            `json:"protocol"`
	OK              bool           `json:"ok,omitempty"`
	HelperVersion   string         `json:"helper_version,omitempty"`
	ExtractorID     string         `json:"extractor_id,omitempty"`
	Lines           []string       `json:"lines,omitempty"`
	Barcodes        []mediaBarcode `json:"barcodes,omitempty"`
	Width           int            `json:"width,omitempty"`
	Height          int            `json:"height,omitempty"`
	FramesScanned   int            `json:"frames_scanned,omitempty"`
	TruncatedFrames bool           `json:"truncated_frames,omitempty"`
	Incomplete      bool           `json:"incomplete,omitempty"`
	ElapsedMS       float64        `json:"elapsed_ms,omitempty"`
	Error           string         `json:"error,omitempty"`
}

type containerCacheEntry struct {
	blocked          []Finding
	incomplete       bool
	incompleteReason string
	reasonCode       string
	targetExt        string
	targetBytes      int64
	hasBytes         bool
}

type mediaDedupCache struct {
	mu         sync.Mutex
	items      map[string]mediaExtractResponse
	containers map[string]containerCacheEntry
}

func newMediaDedupCache() *mediaDedupCache {
	return &mediaDedupCache{
		items:      make(map[string]mediaExtractResponse),
		containers: make(map[string]containerCacheEntry),
	}
}

func (c *mediaDedupCache) getContainer(key string) (containerCacheEntry, bool) {
	if c == nil {
		return containerCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.containers[key]
	return v, ok
}

func (c *mediaDedupCache) putContainer(key string, entry containerCacheEntry) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.containers[key] = entry
}

// verifyOwnedSocket checks that socketPath is an owner-owned UNIX socket (no symlinks, mode 0600/0700).
func verifyOwnedSocket(socketPath string) error {
	linfo, err := os.Lstat(socketPath)
	if err != nil {
		return err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("media socket must not be a symlink")
	}
	if linfo.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("media socket path is not a unix socket")
	}
	if linfo.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("media socket has loose permissions (%04o)", linfo.Mode().Perm())
	}
	if st, ok := linfo.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return fmt.Errorf("media socket is not owned by current user")
		}
	}
	dirInfo, derr := os.Lstat(filepath.Dir(socketPath))
	if derr == nil {
		if dirInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("media socket parent directory must not be a symlink")
		}
		if st, ok := dirInfo.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
			return fmt.Errorf("media socket parent directory is not owned by current user")
		}
	}
	return nil
}

func callMediaUDS(ctx context.Context, socketPath string, req mediaExtractRequest) (mediaExtractResponse, error) {
	var resp mediaExtractResponse
	if err := verifyOwnedSocket(socketPath); err != nil {
		return resp, err
	}
	dialTimeout := udsConnectTimeout
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return resp, context.DeadlineExceeded
		}
		if rem < dialTimeout {
			dialTimeout = rem
		}
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return resp, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		if req.Kind == "extract" && req.DeadlineMS == 0 {
			remMS := time.Until(dl).Milliseconds()
			if remMS <= 0 {
				return resp, context.DeadlineExceeded
			}
			req.DeadlineMS = remMS
		}
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		return resp, err
	}

	lr := io.LimitReader(conn, maxMediaResponseBytes+1)
	br := bufio.NewReaderSize(lr, 64*1024)
	line, err := br.ReadBytes('\n')
	if err != nil && err != io.EOF {
		return resp, err
	}
	if len(line) > maxMediaResponseBytes {
		return resp, fmt.Errorf("media helper response exceeded %d MiB cap", maxMediaResponseBytes/(1024*1024))
	}
	if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
		return resp, fmt.Errorf("parse media helper response: %w", err)
	}
	if resp.Protocol != mediaProtocolVersion {
		return resp, fmt.Errorf("media helper protocol mismatch (got %d)", resp.Protocol)
	}
	return resp, nil
}

func callMediaOneShot(ctx context.Context, pyPath, scriptPath, modelDir string, req mediaExtractRequest) (mediaExtractResponse, error) {
	var resp mediaExtractResponse
	if dl, ok := ctx.Deadline(); ok {
		if time.Until(dl) < minRemainingForOneShot {
			return resp, context.DeadlineExceeded
		}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	cmd := exec.CommandContext(ctx, pyPath, scriptPath, "--model-dir", modelDir, "--stdin-json")
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"CUDA_VISIBLE_DEVICES=",
		"HF_HUB_OFFLINE=1",
		"TRANSFORMERS_OFFLINE=1",
		"MODELSCOPE_OFFLINE=1",
		"OMP_NUM_THREADS=2",
		"OPENBLAS_NUM_THREADS=2",
		"MKL_NUM_THREADS=2",
		"BLIS_NUM_THREADS=2",
		"NUMEXPR_NUM_THREADS=2",
		"OPENCV_FOR_THREADS_NUM=2",
	}
	cmd.Stdin = bytes.NewReader(payload)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxMediaResponseBytes}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4096}
	runErr := cmd.Run()
	if stdout.Len() > 0 {
		if uerr := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); uerr == nil && resp.Protocol == mediaProtocolVersion {
			if resp.Error != "" {
				return resp, fmt.Errorf("media helper error: %s", resp.Error)
			}
			return resp, nil
		}
	}
	if runErr != nil {
		return resp, fmt.Errorf("media helper failed: %v", runErr)
	}
	return resp, fmt.Errorf("media helper returned empty response")
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

// IsMediaHelperConfigured returns true when either a UDS daemon socket or one-shot Python
// helper path is configured in policy.toml.
func (e *Engine) IsMediaHelperConfigured() bool {
	if e == nil || e.Cfg == nil {
		return false
	}
	p := e.Cfg.Policy
	if strings.TrimSpace(p.MediaSocket) != "" {
		return true
	}
	return strings.TrimSpace(p.MediaPython) != "" &&
		strings.TrimSpace(p.MediaScript) != "" &&
		strings.TrimSpace(p.MediaModelDir) != ""
}

// CheckMediaHealth probes the configured media OCR/barcode backend without leaking secrets.
func (e *Engine) CheckMediaHealth(ctx context.Context) MediaHealthInfo {
	if !e.IsMediaHelperConfigured() {
		return MediaHealthInfo{
			Configured: false,
			Mode:       "none",
			Ready:      false,
			Detail:     "not configured (optional; run `egress-guard setup-media`)",
		}
	}
	p := e.Cfg.Policy
	sock := expandUserPath(strings.TrimSpace(p.MediaSocket))
	if sock != "" {
		t0 := time.Now()
		resp, err := callMediaUDS(ctx, sock, mediaExtractRequest{Protocol: mediaProtocolVersion, Kind: "health"})
		dt := float64(time.Since(t0).Microseconds()) / 1000.0
		if err == nil && resp.OK {
			return MediaHealthInfo{
				Configured:  true,
				Mode:        "daemon",
				Ready:       true,
				ExtractorID: resp.ExtractorID,
				LatencyMS:   dt,
				Detail:      fmt.Sprintf("ready (daemon warm via UDS, %.1fms, id=%s)", dt, resp.ExtractorID),
			}
		}
		// Fall through to one-shot check if configured; otherwise report broken daemon.
		if strings.TrimSpace(p.MediaPython) == "" || strings.TrimSpace(p.MediaScript) == "" || strings.TrimSpace(p.MediaModelDir) == "" {
			return MediaHealthInfo{
				Configured: true,
				Mode:       "daemon",
				Ready:      false,
				Detail:     fmt.Sprintf("UNAVAILABLE daemon at %s (%v)", sock, err),
			}
		}
	}

	py := expandUserPath(strings.TrimSpace(p.MediaPython))
	script := expandUserPath(strings.TrimSpace(p.MediaScript))
	mdir := expandUserPath(strings.TrimSpace(p.MediaModelDir))
	t0 := time.Now()
	resp, err := callMediaOneShot(ctx, py, script, mdir, mediaExtractRequest{Protocol: mediaProtocolVersion, Kind: "health"})
	dt := float64(time.Since(t0).Microseconds()) / 1000.0
	if err == nil && resp.OK {
		return MediaHealthInfo{
			Configured:  true,
			Mode:        "oneshot",
			Ready:       true,
			ExtractorID: resp.ExtractorID,
			LatencyMS:   dt,
			Detail:      fmt.Sprintf("ready (one-shot fallback, %.0fms, id=%s)", dt, resp.ExtractorID),
		}
	}
	return MediaHealthInfo{
		Configured: true,
		Mode:       "oneshot",
		Ready:      false,
		Detail:     fmt.Sprintf("UNAVAILABLE one-shot helper (%v)", err),
	}
}

func mediaDedupKey(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func (e *Engine) extractImageViaHelper(ctx context.Context, raw []byte, dedup *mediaDedupCache) (mediaExtractResponse, bool, error) {
	var zero mediaExtractResponse
	if !e.IsMediaHelperConfigured() {
		return zero, false, nil
	}
	if len(raw) > maxMediaInputBytes {
		return zero, true, fmt.Errorf("image exceeds 16 MiB cap")
	}
	key := mediaDedupKey(raw)
	if dedup != nil {
		dedup.mu.Lock()
		if cached, ok := dedup.items[key]; ok {
			dedup.mu.Unlock()
			return cached, true, nil
		}
		dedup.mu.Unlock()
	}

	req := mediaExtractRequest{
		Protocol: mediaProtocolVersion,
		Kind:     "extract",
		ImageB64: base64.StdEncoding.EncodeToString(raw),
	}
	p := e.Cfg.Policy
	sock := expandUserPath(strings.TrimSpace(p.MediaSocket))
	var resp mediaExtractResponse
	var err error
	triedDaemon := false
	if sock != "" {
		triedDaemon = true
		resp, err = callMediaUDS(ctx, sock, req)
		if err == nil && resp.Error == "" {
			if dedup != nil {
				dedup.mu.Lock()
				dedup.items[key] = resp
				dedup.mu.Unlock()
			}
			return resp, true, nil
		}
	}
	// Fallback to one-shot ONLY if daemon wasn't tried or failed to connect (not if request timed out).
	py := expandUserPath(strings.TrimSpace(p.MediaPython))
	script := expandUserPath(strings.TrimSpace(p.MediaScript))
	mdir := expandUserPath(strings.TrimSpace(p.MediaModelDir))
	if py != "" && script != "" && mdir != "" && ctx.Err() == nil {
		if !triedDaemon || (err != nil && !os.IsTimeout(err) && ctx.Err() == nil) {
			resp2, err2 := callMediaOneShot(ctx, py, script, mdir, req)
			if err2 == nil && resp2.Error == "" {
				if dedup != nil {
					dedup.mu.Lock()
					dedup.items[key] = resp2
					dedup.mu.Unlock()
				}
				return resp2, true, nil
			}
			if err2 != nil {
				return resp2, true, err2
			}
		}
	}
	if err != nil {
		return resp, true, err
	}
	if resp.Error != "" {
		return resp, true, fmt.Errorf("media helper: %s", resp.Error)
	}
	return resp, true, nil
}

// isCanonicalInSensitiveMediaDir performs component-aware containment checks against canonical
// paths (after EvalSymlinks) so workspace symlinks pointing into ~/Downloads cannot bypass policy.
func (e *Engine) isCanonicalInSensitiveMediaDir(canonicalPath string) bool {
	if canonicalPath == "" {
		return false
	}
	cleanTarget := filepath.Clean(canonicalPath)
	for _, rawDir := range e.Cfg.ResolvedSensitiveMediaDirs() {
		rawDir = strings.TrimSpace(rawDir)
		if rawDir == "" {
			continue
		}
		expDir := expandUserPath(rawDir)
		if resolvedDir, err := filepath.EvalSymlinks(expDir); err == nil {
			expDir = resolvedDir
		}
		cleanDir := filepath.Clean(expDir)
		if cleanTarget == cleanDir {
			return true
		}
		if strings.HasPrefix(cleanTarget, cleanDir+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// scanImageBytes executes Layer 0 (pure-Go metadata/EXIF/GPS/PNG-text) and optional Layer 1
// (offline CPU OCR + zxing-cpp QR/PDF417), honoring shared budgets and the unified ContentResult contract.
func (e *Engine) scanImageBytes(ctx context.Context, kind string, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget) (ContentResult, error) {
	res := ContentResult{ContainsMedia: true}

	// Stage A: Pure-Go zero-dependency metadata inspection (always runs).
	meta := extractImageMetadata(kind, data)
	if meta.Truncated {
		res.Incomplete = true
		res.ReasonCode = ReasonMediaPartialExtract
		res.Warnings = append(res.Warnings, fmt.Sprintf("image metadata truncated (>%d KiB): %s", maxImageMetaBytes/1024, relPath))
	}
	for _, w := range meta.Warnings {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %s", w, relPath))
	}
	if meta.HasGPS && e.Cfg.BlockExifGPSEnabled() {
		act := ActionBlock
		if opts.Profile == ProfileGitPrivate {
			act = ActionWarn
		}
		fp := FingerprintValue("pii.exif-gps", meta.GPSDigest)
		res.Merge(ContentResult{Findings: []Finding{{
			RuleID:      "pii.exif-gps",
			Category:    "pii",
			Description: "EXIF GPS location coordinates embedded in image metadata",
			Action:      act,
			Profile:     opts.Profile,
			Location:    relPath + "::metadata",
			Commit:      commit,
			Fingerprint: fp,
			Redacted:    "<REDACTED:EXIF_GPS>",
			Source:      "metadata",
		}}})
	}
	if len(meta.TextLines) > 0 {
		metaOpts := opts
		metaOpts.TreatAsText = true
		mres, merr := e.scanTextBytes([]byte(strings.Join(meta.TextLines, "\n")), repoRoot, relPath+"::metadata", commit, metaOpts)
		if merr != nil {
			return res, merr
		}
		res.Merge(mres)
	}

	// Stage B: Optional offline CPU OCR + barcode helper.
	if !opts.ScanMedia {
		if meta.MultiFrame && meta.FrameCount > maxMultiFrameInspect {
			res.Warnings = append(res.Warnings, fmt.Sprintf("multi-frame image (%d frames) metadata-only scan: %s", meta.FrameCount, relPath))
		}
		return res, nil
	}

	// Only charge the OCR image budget for actual uncached helper extractions.
	if !e.IsMediaHelperConfigured() {
		if opts.RequireMedia {
			res.Incomplete = true
			res.ReasonCode = ReasonMediaHelperUnavail
			res.Warnings = append(res.Warnings, fmt.Sprintf("media OCR/barcode helper not configured for %s (run `egress-guard setup-media`)", relPath))
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("media OCR/barcode helper not configured; scanned metadata only: %s", relPath))
		}
		return res, nil
	}

	isCached := false
	if opts.MediaDedup != nil {
		key := mediaDedupKey(data)
		opts.MediaDedup.mu.Lock()
		_, isCached = opts.MediaDedup.items[key]
		opts.MediaDedup.mu.Unlock()
	}
	if !isCached && budget != nil && !budget.takeMediaImage(opts.MediaImageCap) {
		res.Incomplete = true
		res.ReasonCode = ReasonMediaImageBudget
		res.Warnings = append(res.Warnings, fmt.Sprintf("image inspection budget exceeded: %s", relPath))
		return res, nil
	}

	resp, configured, herr := e.extractImageViaHelper(ctx, data, opts.MediaDedup)
	if !configured {
		if opts.RequireMedia {
			res.Incomplete = true
			res.ReasonCode = ReasonMediaHelperUnavail
			res.Warnings = append(res.Warnings, fmt.Sprintf("media OCR/barcode helper not configured for %s (run `egress-guard setup-media`)", relPath))
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("media OCR/barcode helper not configured; scanned metadata only: %s", relPath))
		}
		return res, nil
	}
	if herr != nil {
		res.Incomplete = true
		if ctx.Err() != nil {
			res.ReasonCode = ReasonHookDeadlineExceeded
		} else {
			res.ReasonCode = ReasonMediaExtractFailed
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("media extraction failed for %s: %v", relPath, herr))
		return res, nil
	}
	if resp.Incomplete || resp.TruncatedFrames || (meta.MultiFrame && meta.FrameCount > maxMultiFrameInspect) {
		res.Incomplete = true
		res.ReasonCode = ReasonMediaPartialExtract
		res.Warnings = append(res.Warnings, fmt.Sprintf("partial media extraction (frame/dimension/output cap) for %s", relPath))
	}

	// Scan OCR lines and each decoded barcode independently so tokens never merge across boundaries.
	if len(resp.Lines) > 0 {
		ocrOpts := opts
		ocrOpts.TreatAsText = true
		ores, oerr := e.scanTextBytes([]byte(strings.Join(resp.Lines, "\n")), repoRoot, relPath+"::ocr", commit, ocrOpts)
		if oerr != nil {
			return res, oerr
		}
		res.Merge(ores)
	}
	for i, bc := range resp.Barcodes {
		if strings.TrimSpace(bc.Text) == "" {
			continue
		}
		bcOpts := opts
		bcOpts.TreatAsText = true
		loc := fmt.Sprintf("%s::barcode-%d", relPath, i+1)
		bres, berr := e.scanTextBytes([]byte(bc.Text), repoRoot, loc, commit, bcOpts)
		if berr != nil {
			return res, berr
		}
		res.Merge(bres)
	}
	return res, nil
}
