package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultEmptyTreeOID = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	zeroOID             = "0000000000000000000000000000000000000000"
	zeroOID64           = "0000000000000000000000000000000000000000000000000000000000000000"
)

var reGitHubURL = regexp.MustCompile(`(?i)(?:^https?://(?:[^@/\s]+@)?|^(?:ssh://)?git@)github\.com[:/]([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?$`)

func isZeroOID(oid string) bool {
	return oid == "" || oid == zeroOID || oid == zeroOID64 || strings.Trim(oid, "0") == ""
}

func gitCmd(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func gitRepoRoot(ctx context.Context) (string, error) {
	out, err := gitCmd(ctx, "", "rev-parse", "--show-toplevel")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func gitHasHead(ctx context.Context, root string) bool {
	_, err := gitCmd(ctx, root, "rev-parse", "--verify", "--quiet", "HEAD")
	return err == nil
}

// gitEmptyTreeOID resolves the empty tree hash dynamically (supports both SHA-1 and SHA-256 repos).
func gitEmptyTreeOID(ctx context.Context, root string) string {
	out, err := gitCmd(ctx, root, "hash-object", "-t", "tree", "/dev/null")
	if err == nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return s
		}
	}
	return defaultEmptyTreeOID
}

func gitObjectExists(ctx context.Context, root, oid string) bool {
	if isZeroOID(oid) {
		return false
	}
	_, err := gitCmd(ctx, root, "cat-file", "-e", oid)
	return err == nil
}

type stagedEntry struct {
	Mode   string
	OID    string
	Status string
	Path   string
}

func parseDiffIndexRawZ(data []byte) []stagedEntry {
	var out []stagedEntry
	i := 0
	n := len(data)
	for i < n {
		if data[i] != ':' {
			break
		}
		nul := bytes.IndexByte(data[i:], 0)
		if nul < 0 {
			break
		}
		meta := string(data[i+1 : i+nul])
		i += nul + 1

		nul1 := bytes.IndexByte(data[i:], 0)
		if nul1 < 0 {
			break
		}
		path1 := string(data[i : i+nul1])
		i += nul1 + 1

		fields := strings.Fields(meta)
		if len(fields) < 5 {
			continue
		}
		dstMode := fields[1]
		dstOID := fields[3]
		status := fields[4]

		targetPath := path1
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			nul2 := bytes.IndexByte(data[i:], 0)
			if nul2 < 0 {
				break
			}
			targetPath = string(data[i : i+nul2])
			i += nul2 + 1
		}
		if strings.HasPrefix(status, "D") {
			continue
		}
		out = append(out, stagedEntry{
			Mode:   dstMode,
			OID:    dstOID,
			Status: status,
			Path:   targetPath,
		})
	}
	return out
}

// batchReadGitObjects streams requested OIDs via a single `git cat-file --batch` invocation.
// Returns (missingCount, skippedLargeCount, err).
func batchReadGitObjects(ctx context.Context, root string, oids []string, fn func(oid, objType string, data []byte) error) (int, int, error) {
	if len(oids) == 0 {
		return 0, 0, nil
	}
	cmd := exec.CommandContext(ctx, "git", "cat-file", "--batch")
	cmd.Dir = root
	var stdin bytes.Buffer
	for _, oid := range oids {
		stdin.WriteString(oid)
		stdin.WriteByte('\n')
	}
	cmd.Stdin = &stdin
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, 0, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return 0, 0, err
	}

	reader := bufio.NewReaderSize(stdout, 256*1024)
	missing := 0
	skippedLarge := 0
	var cbErr error
	for range oids {
		header, err := reader.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			cbErr = err
			break
		}
		header = strings.TrimRight(header, "\r\n")
		parts := strings.Fields(header)
		if len(parts) >= 2 && parts[1] == "missing" {
			missing++
			continue
		}
		if len(parts) < 3 {
			cbErr = fmt.Errorf("unexpected cat-file header: %q", header)
			break
		}
		oid := parts[0]
		objType := parts[1]
		size, serr := strconv.ParseInt(parts[2], 10, 64)
		if serr != nil {
			cbErr = fmt.Errorf("invalid cat-file size %q: %w", parts[2], serr)
			break
		}
		if size > 16*1024*1024 {
			skippedLarge++
			if _, derr := io.CopyN(io.Discard, reader, size+1); derr != nil {
				cbErr = derr
				break
			}
			continue
		}
		buf := make([]byte, size)
		if _, rerr := io.ReadFull(reader, buf); rerr != nil {
			cbErr = rerr
			break
		}
		if _, lfErr := reader.ReadByte(); lfErr != nil {
			cbErr = lfErr
			break
		}
		if cbErr == nil {
			if err := fn(oid, objType, buf); err != nil {
				cbErr = err
			}
		}
	}
	waitErr := cmd.Wait()
	if cbErr != nil {
		return missing, skippedLarge, cbErr
	}
	if waitErr != nil {
		return missing, skippedLarge, fmt.Errorf("git cat-file --batch: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return missing, skippedLarge, nil
}

// RunGitPreCommit scans staged index blobs (never working tree) using git-private profile.
func (e *Engine) RunGitPreCommit(ctx context.Context) (*ScanResult, error) {
	res := &ScanResult{
		Profile:  ProfileGitPrivate,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
	}
	root, err := gitRepoRoot(ctx)
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("not a git repository: %v", err))
		res.Finalize()
		return res, err
	}
	target := "HEAD"
	if !gitHasHead(ctx, root) {
		target = gitEmptyTreeOID(ctx, root)
	}
	raw, err := gitCmd(ctx, root, "diff-index", "--cached", "--raw", "-z", target)
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("git diff-index failed: %v", err))
		res.Finalize()
		return res, err
	}
	entries := parseDiffIndexRawZ(raw)
	if len(entries) == 0 {
		res.Finalize()
		return res, nil
	}

	byOID := make(map[string][]stagedEntry, len(entries))
	oids := make([]string, 0, len(entries))
	for _, ent := range entries {
		res.Scanned++
		res.Findings = append(res.Findings, e.ScanPathOnly(root, ent.Path, "", ProfileGitPrivate)...)
		if ent.Mode == "160000" || isZeroOID(ent.OID) {
			continue
		}
		if _, exists := byOID[ent.OID]; !exists {
			oids = append(oids, ent.OID)
		}
		byOID[ent.OID] = append(byOID[ent.OID], ent)
	}

	missing, skippedLarge, err := batchReadGitObjects(ctx, root, oids, func(oid, objType string, data []byte) error {
		if objType != "blob" {
			return nil
		}
		for _, ent := range byOID[oid] {
			// For symlinks (120000), blob content is the link target path — check path policy on target too.
			if ent.Mode == "120000" {
				targetPath := strings.TrimSpace(string(data))
				res.Findings = append(res.Findings, e.ScanPathOnly(root, targetPath, "", ProfileGitPrivate)...)
			}
			cres, serr := e.ScanContent(ctx, data, root, ent.Path, "", ScanOptions{
				Profile:   ProfileGitPrivate,
				RepoRoot:  root,
				ScanMedia: e.Cfg.Policy.ScanMediaInPreCommit,
			})
			if serr != nil {
				return serr
			}
			if cres.Incomplete {
				res.Incomplete = true
			}
			res.Warnings = append(res.Warnings, cres.Warnings...)
			for _, f := range cres.Findings {
				// Skip duplicate outer-path sensitive-file finding already checked above,
				// while preserving inner archive member findings (e.g. archive.zip::.env).
				if f.Category == "sensitive-file" && f.Location == ent.Path {
					continue
				}
				res.Findings = append(res.Findings, f)
			}
		}
		return nil
	})
	if err != nil || missing > 0 || skippedLarge > 0 {
		res.Incomplete = true
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("staged blob read failed: %v", err))
		}
		if missing > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d staged git object(s) missing", missing))
		}
		if skippedLarge > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d staged blob(s) exceeded 16 MiB content scan cap", skippedLarge))
		}
	}

	res.Finalize()
	return res, nil
}

// RunGitCommitMsg scans a commit message file (excluding '#' comments).
func (e *Engine) RunGitCommitMsg(ctx context.Context, msgPath string) (*ScanResult, error) {
	res := &ScanResult{
		Profile:  ProfileGitPrivate,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
	}
	root, _ := gitRepoRoot(ctx)
	data, err := os.ReadFile(msgPath)
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("cannot read commit-msg %s: %v", msgPath, err))
		res.Finalize()
		return res, err
	}
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		kept = append(kept, line)
	}
	res.Scanned = 1
	findings, serr := e.ScanBytes([]byte(strings.Join(kept, "\n")), root, "COMMIT_EDITMSG", "", ScanOptions{
		Profile:     ProfileGitPrivate,
		RepoRoot:    root,
		TreatAsText: true,
	})
	if serr != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("commit-msg scan failed: %v", serr))
	} else {
		res.Findings = append(res.Findings, findings...)
	}
	res.Finalize()
	return res, serr
}

type visibilityCacheEntry struct {
	Visibility string `json:"visibility"`
	CheckedAt  int64  `json:"checked_at"`
}

func (e *Engine) loadVisibilityCache() map[string]visibilityCacheEntry {
	p := filepath.Join(e.Cfg.CacheDir, "visibility.json")
	data, err := os.ReadFile(p)
	if err != nil {
		return map[string]visibilityCacheEntry{}
	}
	var m map[string]visibilityCacheEntry
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return map[string]visibilityCacheEntry{}
	}
	return m
}

func (e *Engine) saveVisibilityCache(m map[string]visibilityCacheEntry) {
	if err := os.MkdirAll(e.Cfg.CacheDir, 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return
	}
	p := filepath.Join(e.Cfg.CacheDir, "visibility.json")
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

func (e *Engine) resolvePushProfile(ctx context.Context, root, remoteName, remoteURL string) (Profile, string) {
	if remoteURL == "" && remoteName != "" {
		if out, err := gitCmd(ctx, root, "remote", "get-url", "--push", remoteName); err == nil {
			remoteURL = strings.TrimSpace(string(out))
		}
	}
	m := reGitHubURL.FindStringSubmatch(strings.TrimSpace(remoteURL))
	if len(m) != 3 {
		return ProfilePublicStrict, "non-GitHub or local remote URL -> fail-safe public-strict"
	}
	slug := strings.ToLower(m[1] + "/" + m[2])
	key := "github.com/" + slug
	now := time.Now().Unix()

	cache := e.loadVisibilityCache()
	if ent, ok := cache[key]; ok {
		ttl := int64(e.Cfg.Policy.PublicVisibilityTTLSeconds)
		if strings.EqualFold(ent.Visibility, "PRIVATE") {
			ttl = int64(e.Cfg.Policy.PrivateVisibilityTTLSeconds)
		}
		if now-ent.CheckedAt <= ttl {
			if strings.EqualFold(ent.Visibility, "PRIVATE") {
				return ProfileGitPrivate, fmt.Sprintf("cached GitHub PRIVATE (%s)", slug)
			}
			return ProfilePublicStrict, fmt.Sprintf("cached GitHub %s (%s)", ent.Visibility, slug)
		}
	}

	if _, err := exec.LookPath("gh"); err != nil {
		return ProfilePublicStrict, "gh CLI unavailable -> fail-safe public-strict"
	}
	ghCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ghCtx, "gh", "repo", "view", slug, "--json", "visibility")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return ProfilePublicStrict, fmt.Sprintf("gh visibility lookup failed for %s -> fail-safe public-strict", slug)
	}
	var parsed struct {
		Visibility string `json:"visibility"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || parsed.Visibility == "" {
		return ProfilePublicStrict, fmt.Sprintf("unparseable gh visibility for %s -> fail-safe public-strict", slug)
	}
	cache[key] = visibilityCacheEntry{
		Visibility: strings.ToUpper(parsed.Visibility),
		CheckedAt:  now,
	}
	e.saveVisibilityCache(cache)

	if strings.EqualFold(parsed.Visibility, "PRIVATE") {
		return ProfileGitPrivate, fmt.Sprintf("verified GitHub PRIVATE (%s)", slug)
	}
	return ProfilePublicStrict, fmt.Sprintf("verified GitHub %s (%s)", strings.ToUpper(parsed.Visibility), slug)
}

type blobCacheFile struct {
	Clean map[string]int64 `json:"clean"`
}

func (e *Engine) loadBlobCache() blobCacheFile {
	p := filepath.Join(e.Cfg.CacheDir, "blob-cache.json")
	data, err := os.ReadFile(p)
	if err != nil {
		return blobCacheFile{Clean: map[string]int64{}}
	}
	var c blobCacheFile
	if err := json.Unmarshal(data, &c); err != nil || c.Clean == nil {
		return blobCacheFile{Clean: map[string]int64{}}
	}
	return c
}

func (e *Engine) saveBlobCache(c blobCacheFile) {
	if err := os.MkdirAll(e.Cfg.CacheDir, 0o700); err != nil {
		return
	}
	if len(c.Clean) > 50000 {
		trimmed := make(map[string]int64, 25000)
		n := 0
		for k, v := range c.Clean {
			trimmed[k] = v
			n++
			if n >= 25000 {
				break
			}
		}
		c.Clean = trimmed
	}
	data, err := json.Marshal(c)
	if err != nil {
		return
	}
	p := filepath.Join(e.Cfg.CacheDir, "blob-cache.json")
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

// parseCommitIdentityEmails extracts author, committer, and tagger emails from raw git object headers.
func parseCommitIdentityEmails(raw []byte) []string {
	var emails []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "author ") || strings.HasPrefix(line, "committer ") || strings.HasPrefix(line, "tagger ") {
			lt := strings.LastIndexByte(line, '<')
			gt := strings.LastIndexByte(line, '>')
			if lt >= 0 && gt > lt+1 {
				em := strings.ToLower(strings.TrimSpace(line[lt+1 : gt]))
				if em != "" && !seen[em] {
					seen[em] = true
					emails = append(emails, em)
				}
			}
		}
	}
	return emails
}

func extractGitObjectMessage(raw []byte) string {
	idx := bytes.Index(raw, []byte("\n\n"))
	if idx < 0 {
		return ""
	}
	return string(raw[idx+2:])
}

// RunGitPrePush scans full newly reachable outgoing history (commits, annotated tags,
// filenames, and blobs) across all pushed refs.
func (e *Engine) RunGitPrePush(ctx context.Context, remoteName, remoteURL string, stdin io.Reader, profileOverride Profile) (*ScanResult, error) {
	root, err := gitRepoRoot(ctx)
	if err != nil {
		res := &ScanResult{
			Profile:    ProfilePublicStrict,
			Incomplete: true,
			Warnings:   []string{fmt.Sprintf("not a git repository: %v", err)},
		}
		res.Finalize()
		return res, err
	}

	profile := profileOverride
	if profile == "" {
		profile, _ = e.resolvePushProfile(ctx, root, remoteName, remoteURL)
	}

	res := &ScanResult{
		Profile:  profile,
		Warnings: append([]string(nil), e.Cfg.Warnings...),
	}

	if !e.Cfg.Policy.AllowShallowGit {
		if out, err := gitCmd(ctx, root, "rev-parse", "--is-shallow-repository"); err == nil && strings.TrimSpace(string(out)) == "true" {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, "shallow clone detected: cannot guarantee complete outgoing history scan (set allow_shallow_git = true to override)")
			res.Finalize()
			return res, nil
		}
		if out, err := gitCmd(ctx, root, "config", "--get-regexp", `^remote\..*\.promisor$`); err == nil && strings.TrimSpace(string(out)) != "" {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, "partial/promisor clone detected: cannot guarantee complete offline object scan")
			res.Finalize()
			return res, nil
		}
	}

	var refLines [][4]string
	sc := bufio.NewScanner(stdin)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		refLines = append(refLines, [4]string{fields[0], fields[1], fields[2], fields[3]})
	}
	if len(refLines) == 0 {
		res.Finalize()
		return res, nil
	}

	var remoteTips []string
	if remoteName != "" {
		if out, err := gitCmd(ctx, root, "for-each-ref", "--format=%(objectname)", "refs/remotes/"+remoteName); err == nil {
			for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				if ln != "" && gitObjectExists(ctx, root, ln) {
					remoteTips = append(remoteTips, ln)
				}
			}
		}
	}

	commitAndTagOIDs := make(map[string]struct{})
	blobPaths := make(map[string]map[string]struct{})
	var missingRemoteOIDs []string

	for _, ref := range refLines {
		localRef := ref[0]
		localOID := ref[1]
		remoteRef := ref[2]
		remoteOID := ref[3]
		if isZeroOID(localOID) {
			continue
		}
		// Scan pushed ref names (branch/tag names) for accidentally embedded secrets or canaries.
		for _, refName := range []string{localRef, remoteRef} {
			if refName == "" {
				continue
			}
			if rf, rerr := e.ScanBytes([]byte(refName), root, "git-ref", "", ScanOptions{
				Profile:     profile,
				RepoRoot:    root,
				TreatAsText: true,
			}); rerr == nil {
				res.Findings = append(res.Findings, rf...)
			}
		}
		if !gitObjectExists(ctx, root, localOID) {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("local ref OID %s missing locally", localOID))
			continue
		}

		if tOut, err := gitCmd(ctx, root, "cat-file", "-t", localOID); err == nil && strings.TrimSpace(string(tOut)) == "tag" {
			commitAndTagOIDs[localOID] = struct{}{}
		}

		revArgs := []string{"rev-list", "--objects", localOID}
		if !isZeroOID(remoteOID) {
			if gitObjectExists(ctx, root, remoteOID) {
				revArgs = append(revArgs, "^"+remoteOID)
			} else {
				missingRemoteOIDs = append(missingRemoteOIDs, remoteOID)
				for _, tip := range remoteTips {
					revArgs = append(revArgs, "^"+tip)
				}
			}
		} else {
			for _, tip := range remoteTips {
				revArgs = append(revArgs, "^"+tip)
			}
		}

		out, err := gitCmd(ctx, root, revArgs...)
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("git rev-list failed for %s: %v", ref[0], err))
			continue
		}
		for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			if line == "" {
				continue
			}
			sp := strings.IndexByte(line, ' ')
			if sp < 0 {
				commitAndTagOIDs[line] = struct{}{}
				continue
			}
			oid := line[:sp]
			path := line[sp+1:]
			if path == "" {
				continue
			}
			if blobPaths[oid] == nil {
				blobPaths[oid] = map[string]struct{}{}
			}
			blobPaths[oid][path] = struct{}{}
		}
	}

	if len(missingRemoteOIDs) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("remote tip(s) absent locally; conservatively expanded outgoing history scan (%d ref(s))", len(missingRemoteOIDs)))
	}

	// 1. Scan commit messages, tag messages, and identity emails (author + committer + tagger).
	metaOIDs := make([]string, 0, len(commitAndTagOIDs))
	for oid := range commitAndTagOIDs {
		metaOIDs = append(metaOIDs, oid)
	}
	missingMeta, skippedMeta, err := batchReadGitObjects(ctx, root, metaOIDs, func(oid, objType string, data []byte) error {
		if objType != "commit" && objType != "tag" {
			return nil
		}
		res.Scanned++
		shortOID := oid
		if len(shortOID) > 12 {
			shortOID = shortOID[:12]
		}
		msg := extractGitObjectMessage(data)
		if strings.TrimSpace(msg) != "" {
			loc := objType + ":" + shortOID
			findings, serr := e.ScanBytes([]byte(msg), root, loc, shortOID, ScanOptions{
				Profile:     profile,
				RepoRoot:    root,
				TreatAsText: true,
			})
			if serr != nil {
				return serr
			}
			res.Findings = append(res.Findings, findings...)
		}
		if profile == ProfilePublicStrict {
			for _, idEmail := range parseCommitIdentityEmails(data) {
				for _, blocked := range e.Cfg.Private.BlockCommitEmails {
					if strings.EqualFold(strings.TrimSpace(blocked), idEmail) {
						fp := FingerprintValue("git.identity-email", idEmail)
						if !e.Cfg.IsAllowed(root, "COMMIT_IDENTITY", "git.identity-email", fp) {
							res.Findings = append(res.Findings, Finding{
								RuleID:      "git.identity-email",
								Category:    "pii",
								Description: "Commit/tag identity email (author/committer/tagger) matches block_commit_emails on public push",
								Action:      ActionBlock,
								Profile:     profile,
								Location:    objType + ":" + shortOID,
								Commit:      shortOID,
								Fingerprint: fp,
								Redacted:    "<REDACTED:EMAIL>",
								Source:      "git",
							})
						}
					}
				}
				for _, warned := range e.Cfg.Private.WarnOnCommitEmails {
					if strings.EqualFold(strings.TrimSpace(warned), idEmail) {
						res.Findings = append(res.Findings, Finding{
							RuleID:      "git.identity-email-warn",
							Category:    "pii",
							Description: "Commit/tag identity email matches warn_on_commit_emails on public push",
							Action:      ActionWarn,
							Profile:     profile,
							Location:    objType + ":" + shortOID,
							Commit:      shortOID,
							Fingerprint: FingerprintValue("git.identity-email-warn", idEmail),
							Redacted:    "<REDACTED:EMAIL>",
							Source:      "git",
						})
					}
				}
			}
		}
		return nil
	})
	if err != nil || missingMeta > 0 || skippedMeta > 0 {
		res.Incomplete = true
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("commit/tag object scan failed: %v", err))
		}
		if missingMeta > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d commit/tag object(s) missing", missingMeta))
		}
	}

	// 2. Check filenames unconditionally, then scan uncached blobs.
	// IMPORTANT: Never cache a blob if any finding was suppressed by IsAllowed (prevents cross-repo cache poisoning).
	blobCache := e.loadBlobCache()
	cacheDirty := false
	uncachedOIDs := make([]string, 0, len(blobPaths))
	for oid, paths := range blobPaths {
		for p := range paths {
			res.Findings = append(res.Findings, e.ScanPathOnly(root, p, "", profile)...)
		}
		cacheKey := oid + "|" + e.Cfg.PolicyHash + "|" + string(profile)
		if _, ok := blobCache.Clean[cacheKey]; ok {
			res.Scanned++
			continue
		}
		uncachedOIDs = append(uncachedOIDs, oid)
	}

	mediaDedup := newMediaDedupCache()
	missingBlobs, skippedBlobs, err := batchReadGitObjects(ctx, root, uncachedOIDs, func(oid, objType string, data []byte) error {
		if objType != "blob" {
			return nil
		}
		res.Scanned++
		hadFinding := false
		hadSuppressed := false
		hadIncomplete := false
		hadPDF := false
		hadMedia := false
		for p := range blobPaths[oid] {
			cres, serr := e.ScanContent(ctx, data, root, p, "", ScanOptions{
				Profile:    profile,
				RepoRoot:   root,
				ScanMedia:  e.Cfg.Policy.ScanMediaInGitHistory,
				MediaDedup: mediaDedup,
			})
			if serr != nil {
				return serr
			}
			if cres.Suppressed {
				hadSuppressed = true
			}
			if cres.Incomplete {
				hadIncomplete = true
				res.Incomplete = true
			}
			if cres.ContainsPDF {
				hadPDF = true
			}
			if cres.ContainsMedia {
				hadMedia = true
			}
			res.Warnings = append(res.Warnings, cres.Warnings...)
			for _, f := range cres.Findings {
				// Preserve inner archive member sensitive-file findings (archive::member); skip only outer duplicate.
				if f.Category == "sensitive-file" && f.Location == p {
					continue
				}
				hadFinding = true
				res.Findings = append(res.Findings, f)
			}
		}
		// Cache only complete, clean, non-suppressed, non-PDF blobs (and media only when fully scanned under PolicyHash).
		if !hadFinding && !hadSuppressed && !hadIncomplete && !hadPDF && (!hadMedia || e.Cfg.Policy.ScanMediaInGitHistory) {
			cacheKey := oid + "|" + e.Cfg.PolicyHash + "|" + string(profile)
			blobCache.Clean[cacheKey] = time.Now().Unix()
			cacheDirty = true
		}
		return nil
	})
	if cacheDirty {
		e.saveBlobCache(blobCache)
	}
	if err != nil || missingBlobs > 0 || skippedBlobs > 0 {
		res.Incomplete = true
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("blob scan failed: %v", err))
		}
		if missingBlobs > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d outgoing blob(s) missing", missingBlobs))
		}
		if skippedBlobs > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d outgoing blob(s) exceeded 16 MiB content scan cap", skippedBlobs))
		}
	}

	res.Finalize()
	return res, nil
}
