package egress

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	maxContainerMembers      = 256
	maxContainerEntryBytes   = 4 * 1024 * 1024
	maxContainerExpandedSize = 16 * 1024 * 1024
	maxContainerDepth        = 2
	defaultMaxMediaImages    = 12
	pdfExtractTimeout        = 2500 * time.Millisecond
)

type containerBudget struct {
	membersUsed     int
	bytesUsed       int64
	mediaImagesUsed int
}

func (b *containerBudget) takeMediaImage(capOverride int) bool {
	limit := defaultMaxMediaImages
	if capOverride > 0 {
		limit = capOverride
	}
	if b.mediaImagesUsed >= limit {
		return false
	}
	b.mediaImagesUsed++
	return true
}

func (b *containerBudget) remainingBytes() int64 {
	rem := int64(maxContainerExpandedSize) - b.bytesUsed
	if rem < 0 {
		return 0
	}
	return rem
}

func (b *containerBudget) takeMember() bool {
	if b.membersUsed >= maxContainerMembers {
		return false
	}
	b.membersUsed++
	return true
}

func (b *containerBudget) readBounded(r io.Reader, entryCap int64) ([]byte, bool, error) {
	rem := b.remainingBytes()
	if rem <= 0 {
		return nil, true, nil
	}
	capBytes := entryCap
	if capBytes <= 0 || capBytes > rem {
		capBytes = rem
	}
	lr := io.LimitReader(r, capBytes+1)
	data, err := io.ReadAll(lr)
	truncated := false
	if int64(len(data)) > capBytes {
		data = data[:capBytes]
		truncated = true
	}
	// Always charge actual decompressed bytes consumed even when ReadAll returns a terminal error.
	b.bytesUsed += int64(len(data))
	if err != nil {
		return data, truncated, err
	}
	return data, truncated, nil
}

func isCrediblePDFHeader(data []byte) bool {
	// Skip optional UTF-8 BOM and leading whitespace (per PDF spec header sits at start of file).
	s := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	s = bytes.TrimLeft(s, " \t\r\n")
	if len(s) < 9 || !bytes.HasPrefix(s, []byte("%PDF-")) {
		return false
	}
	// Require credible PDF major.minor version (e.g. %PDF-1.4 or %PDF-2.0) followed by EOL/whitespace.
	if (s[5] != '1' && s[5] != '2') || s[6] != '.' || s[7] < '0' || s[7] > '9' {
		return false
	}
	if s[8] != '\r' && s[8] != '\n' && s[8] != ' ' {
		return false
	}
	// Require basic PDF structure markers so ordinary text mentioning %PDF-1.4 on line 1 is not misclassified.
	return bytes.Contains(s, []byte(" obj")) || bytes.Contains(s, []byte("endobj")) || bytes.Contains(s, []byte("%%EOF"))
}

func detectContainerKind(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	if bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04}) || bytes.HasPrefix(data, []byte{'P', 'K', 0x05, 0x06}) {
		return "zip"
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b, 0x08}) {
		return "gzip"
	}
	if isCrediblePDFHeader(data) {
		return "pdf"
	}
	if len(data) >= 265 && (bytes.Equal(data[257:263], []byte("ustar\x00")) || bytes.Equal(data[257:263], []byte("ustar "))) {
		return "tar"
	}
	return ""
}

func isContainerFileExt(path string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".pdf", ".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".gz", ".tgz", ".tar", ".jar":
		return true
	}
	return false
}

func isOfficeArchiveExt(path string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp":
		return true
	}
	return false
}

// sanitizeMemberPath cleans archive entry paths for safe reporting and path-policy matching.
func sanitizeMemberPath(raw string) string {
	s := strings.ReplaceAll(raw, "\\", "/")
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	clean := filepath.ToSlash(filepath.Clean("/" + b.String()))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		return "entry"
	}
	return clean
}

// extractOfficeXMLText uses encoding/xml.Decoder to reconstruct logical text units from
// DOCX (<w:p>), XLSX (<si>/<c>), PPTX (<a:p>), and ODT (<text:p>/<text:h>) XML streams:
// formatting runs inside a paragraph/cell are joined seamlessly while independent paragraphs
// and cells remain separated by hard newline boundaries.
func extractOfficeXMLText(xmlBytes []byte) string {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	dec.Strict = false

	var out strings.Builder
	var unit strings.Builder
	inUnit := false
	unitDepth := 0

	flushUnit := func() {
		s := strings.TrimSpace(unit.String())
		if s != "" {
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
			out.WriteString(s)
		}
		unit.Reset()
	}

	isLogicalUnitTag := func(local string) bool {
		switch local {
		case "p", "si", "c", "h", "title", "subject", "creator", "description", "keywords":
			return true
		}
		return false
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			loc := strings.ToLower(t.Name.Local)
			if isLogicalUnitTag(loc) {
				if inUnit {
					unitDepth++
				} else {
					inUnit = true
					unitDepth = 1
				}
			} else if inUnit {
				switch loc {
				case "tab":
					unit.WriteByte('\t')
				case "br", "cr":
					unit.WriteByte('\n')
				case "s":
					unit.WriteByte(' ')
				}
			}
		case xml.EndElement:
			loc := strings.ToLower(t.Name.Local)
			if inUnit && isLogicalUnitTag(loc) {
				unitDepth--
				if unitDepth <= 0 {
					flushUnit()
					inUnit = false
					unitDepth = 0
				}
			}
		case xml.CharData:
			if inUnit {
				unit.Write(t)
			}
		}
	}
	flushUnit()
	if out.Len() > 0 {
		return out.String()
	}
	// Fallback for non-standard XML documents (e.g. custom metadata XML): collect CharData per element.
	dec2 := xml.NewDecoder(bytes.NewReader(xmlBytes))
	dec2.Strict = false
	for {
		tok, err := dec2.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			s := strings.TrimSpace(string(cd))
			if s != "" {
				if out.Len() > 0 {
					out.WriteByte('\n')
				}
				out.WriteString(s)
			}
		}
	}
	return out.String()
}

func (e *Engine) scanContainerBytes(ctx context.Context, kind string, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	if ctx.Err() != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonHookDeadlineExceeded
		res.Warnings = append(res.Warnings, fmt.Sprintf("container scan canceled: %s", relPath))
		return res, nil
	}
	if depth > maxContainerDepth {
		res.Incomplete = true
		res.ReasonCode = ReasonArchiveDepthCap
		res.Warnings = append(res.Warnings, fmt.Sprintf("nested archive depth cap (%d) exceeded: %s", maxContainerDepth, relPath))
		return res, nil
	}
	if int64(len(data)) > maxContainerExpandedSize {
		res.Incomplete = true
		res.ReasonCode = ReasonContainerSizeCap
		res.Warnings = append(res.Warnings, fmt.Sprintf("container exceeds %d MiB inspection cap: %s", maxContainerExpandedSize/(1024*1024), relPath))
		return res, nil
	}

	switch kind {
	case "zip":
		return e.scanZIPContainer(ctx, data, repoRoot, relPath, commit, opts, budget, depth)
	case "gzip":
		return e.scanGZIPContainer(ctx, data, repoRoot, relPath, commit, opts, budget, depth)
	case "tar":
		return e.scanTARContainer(ctx, data, repoRoot, relPath, commit, opts, budget, depth)
	case "pdf":
		return e.scanPDFContainer(ctx, data, repoRoot, relPath, commit, opts, budget)
	default:
		return res, nil
	}
}

func normalizeArchiveMembers(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, m := range raw {
		clean := sanitizeMemberPath(m)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func matchesArchiveMember(member string, targets []string) bool {
	for _, t := range targets {
		if member == t || strings.HasPrefix(member, t+"/") {
			return true
		}
	}
	return false
}

func (e *Engine) scanZIPContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonArchiveUnreadable
		res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable ZIP archive: %s", relPath))
		return res, nil
	}

	targetMembers := normalizeArchiveMembers(opts.ArchiveMembers)
	entryCap := int64(maxContainerEntryBytes)
	if len(targetMembers) > 0 {
		entryCap = int64(maxContainerExpandedSize)
	}

	isOffice := isOfficeArchiveExt(relPath)
	if !isOffice {
		for _, f := range zr.File {
			low := strings.ToLower(f.Name)
			if low == "[content_types].xml" || low == "mimetype" {
				isOffice = true
				break
			}
		}
	}

	// Check names before decompression. A single large entry can exhaust the
	// hook deadline or the shared byte budget before later evidence is seen.
	var selected []*zip.File
	for _, f := range zr.File {
		if ctx.Err() != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonHookDeadlineExceeded
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive scan canceled: %s", relPath))
			return res, nil
		}
		if f.FileInfo().IsDir() {
			continue
		}
		member := sanitizeMemberPath(f.Name)
		if len(targetMembers) > 0 && !matchesArchiveMember(member, targetMembers) {
			continue
		}
		if !budget.takeMember() {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveMemberCap
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive member cap (%d) exceeded: %s", maxContainerMembers, relPath))
			break
		}

		memberLoc := relPath + "::" + member

		// Always check member filename policy (catches .env, id_ed25519, wallet.dat inside archives).
		for _, pf := range e.scanPathName(repoRoot, member, commit, opts.Profile, false) {
			pf.Location = memberLoc
			res.Merge(ContentResult{Findings: []Finding{pf}})
		}
		selected = append(selected, f)
	}

	// ZIP allows random access. Inspect small entries first within the same
	// member budget. Declared sizes affect order only, never the read limits.
	slices.SortStableFunc(selected, func(a, b *zip.File) int {
		return cmp.Compare(a.UncompressedSize64, b.UncompressedSize64)
	})
	for _, f := range selected {
		if ctx.Err() != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonHookDeadlineExceeded
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive scan canceled: %s", relPath))
			break
		}
		member := sanitizeMemberPath(f.Name)
		memberLoc := relPath + "::" + member
		// Encrypted ZIP entry cannot be inspected without password.
		if f.Flags&0x1 != 0 {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveEncrypted
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("encrypted archive entry cannot be inspected: %s", relPath))
			continue
		}

		rc, oerr := f.Open()
		if oerr != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveUnreadable
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable archive entry in %s", relPath))
			continue
		}
		entryBytes, truncated, rerr := budget.readBounded(rc, entryCap)
		_ = rc.Close()
		if rerr != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveUnreadable
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive decompression error in %s", relPath))
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}
		if truncated {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveExpansionCap
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive expansion cap exceeded in %s", relPath))
		}
		if len(entryBytes) == 0 {
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}

		if isOffice && (strings.HasSuffix(strings.ToLower(member), ".xml") || strings.HasSuffix(strings.ToLower(member), ".rels")) {
			extracted := extractOfficeXMLText(entryBytes)
			if strings.TrimSpace(extracted) != "" {
				childOpts := opts
				childOpts.TreatAsText = true
				childOpts.ArchiveMembers = nil
				child, cerr := e.scanContentWithBudget(ctx, []byte(extracted), repoRoot, memberLoc, commit, childOpts, budget, depth+1)
				if cerr != nil {
					return res, cerr
				}
				res.Merge(child)
			}
			// Also scan raw XML bytes so secrets hidden in XML attributes/hyperlinks (e.g. w:val, Target) are caught.
			rawOpts := opts
			rawOpts.TreatAsText = true
			rawOpts.ArchiveMembers = nil
			rawChild, cerr := e.scanContentWithBudget(ctx, entryBytes, repoRoot, memberLoc, commit, rawOpts, budget, depth+1)
			if cerr != nil {
				return res, cerr
			}
			res.Merge(rawChild)
			continue
		}

		childOpts := opts
		childOpts.TreatAsText = false
		childOpts.ArchiveMembers = nil
		child, cerr := e.scanContentWithBudget(ctx, entryBytes, repoRoot, memberLoc, commit, childOpts, budget, depth+1)
		if cerr != nil {
			return res, cerr
		}
		res.Merge(child)
	}
	return res, nil
}

func (e *Engine) scanGZIPContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonArchiveUnreadable
		res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable gzip stream: %s", relPath))
		return res, nil
	}
	defer gr.Close()

	expanded, truncated, err := budget.readBounded(gr, maxContainerExpandedSize)
	if err != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonArchiveUnreadable
		res.Warnings = append(res.Warnings, fmt.Sprintf("gzip decompression error: %s", relPath))
		return res, nil
	}
	if truncated {
		res.Incomplete = true
		res.ReasonCode = ReasonArchiveExpansionCap
		res.Warnings = append(res.Warnings, fmt.Sprintf("gzip expansion cap exceeded: %s", relPath))
	}
	if len(expanded) == 0 {
		return res, nil
	}

	innerName := strings.TrimSuffix(relPath, ".gz")
	if innerName == relPath {
		innerName = relPath + "::gunzip"
	}
	childOpts := opts
	childOpts.TreatAsText = false
	child, cerr := e.scanContentWithBudget(ctx, expanded, repoRoot, innerName, commit, childOpts, budget, depth+1)
	if cerr != nil {
		return res, cerr
	}
	res.Merge(child)
	return res, nil
}

func (e *Engine) scanTARContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	targetMembers := normalizeArchiveMembers(opts.ArchiveMembers)
	entryCap := int64(maxContainerEntryBytes)
	if len(targetMembers) > 0 {
		entryCap = int64(maxContainerExpandedSize)
	}
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		if ctx.Err() != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonHookDeadlineExceeded
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("tar scan canceled: %s", relPath))
			break
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveUnreadable
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable tar archive: %s", relPath))
			break
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		member := sanitizeMemberPath(hdr.Name)
		if len(targetMembers) > 0 && !matchesArchiveMember(member, targetMembers) {
			continue
		}
		if !budget.takeMember() {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveMemberCap
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive member cap (%d) exceeded: %s", maxContainerMembers, relPath))
			break
		}

		memberLoc := relPath + "::" + member
		for _, pf := range e.scanPathName(repoRoot, member, commit, opts.Profile, false) {
			pf.Location = memberLoc
			res.Merge(ContentResult{Findings: []Finding{pf}})
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			linkTarget := sanitizeMemberPath(hdr.Linkname)
			for _, pf := range e.scanPathName(repoRoot, linkTarget, commit, opts.Profile, false) {
				pf.Location = memberLoc
				res.Merge(ContentResult{Findings: []Finding{pf}})
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}

		entryBytes, truncated, rerr := budget.readBounded(tr, entryCap)
		if rerr != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveUnreadable
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("tar entry read error in %s", relPath))
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}
		if truncated {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonArchiveExpansionCap
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("tar expansion cap exceeded in %s", relPath))
		}
		if len(entryBytes) == 0 {
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}
		childOpts := opts
		childOpts.TreatAsText = false
		childOpts.ArchiveMembers = nil
		child, cerr := e.scanContentWithBudget(ctx, entryBytes, repoRoot, memberLoc, commit, childOpts, budget, depth+1)
		if cerr != nil {
			return res, cerr
		}
		res.Merge(child)
	}
	return res, nil
}

func resolveTrustedBinary(envName, binName string) string {
	if override := strings.TrimSpace(os.Getenv(envName)); override != "" {
		if override == "none" || override == "disabled" {
			return ""
		}
		if filepath.IsAbs(override) {
			if st, err := os.Stat(override); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
				return override
			}
		}
		return ""
	}
	p, err := exec.LookPath(binName)
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	return abs
}

// ResolvePDFToText returns the trusted pdftotext binary path (honoring EGRESS_GUARD_PDFTOTEXT).
func ResolvePDFToText() string {
	return resolveTrustedBinary("EGRESS_GUARD_PDFTOTEXT", "pdftotext")
}

// ResolvePDFToPPM returns the trusted pdftoppm binary path (honoring EGRESS_GUARD_PDFTOPPM).
func ResolvePDFToPPM() string {
	return resolveTrustedBinary("EGRESS_GUARD_PDFTOPPM", "pdftoppm")
}

func resolveTrustedPDFToText() string {
	return ResolvePDFToText()
}

func (e *Engine) scanPDFContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget) (ContentResult, error) {
	res := ContentResult{ContainsPDF: true}

	if bytes.Contains(data, []byte("/Encrypt")) {
		res.Incomplete = true
		res.ReasonCode = ReasonPDFSuspectedEncrypted
		res.Warnings = append(res.Warnings, fmt.Sprintf("encrypted PDF cannot be inspected: %s", relPath))
		return res, nil
	}

	pdfBin := ResolvePDFToText()
	if pdfBin == "" {
		res.Incomplete = true
		res.ReasonCode = ReasonPDFToTextMissing
		res.Warnings = append(res.Warnings, fmt.Sprintf("pdftotext unavailable; PDF content not inspected: %s", relPath))
		return res, nil
	}

	pdfCtx, cancel := context.WithTimeout(ctx, pdfExtractTimeout)
	defer cancel()

	cmd := exec.CommandContext(pdfCtx, pdfBin, "-q", "-enc", "UTF-8", "-", "-")
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	cmd.Stdin = bytes.NewReader(data)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonPDFExtractFailed
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF extractor pipe setup failed: %s", relPath))
		return res, nil
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonPDFExtractFailed
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF extractor failed to start: %s", relPath))
		return res, nil
	}

	extracted, truncated, readErr := budget.readBounded(stdout, maxContainerExpandedSize)
	if truncated {
		// Stop pdftotext immediately on truncation so a full stdout pipe cannot stall until timeout.
		cancel()
		_ = stdout.Close()
	}
	waitErr := cmd.Wait()

	if truncated {
		res.Incomplete = true
		res.ReasonCode = ReasonContainerSizeCap
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF extracted text exceeded %d MiB cap: %s", maxContainerExpandedSize/(1024*1024), relPath))
	} else if pdfCtx.Err() != nil {
		res.Incomplete = true
		if ctx.Err() != nil {
			res.ReasonCode = ReasonHookDeadlineExceeded
		} else {
			res.ReasonCode = ReasonPDFExtractTimeout
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF text extraction timed out: %s", relPath))
	} else if readErr != nil || waitErr != nil {
		res.Incomplete = true
		res.ReasonCode = ReasonPDFExtractFailed
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF text extraction failed (encrypted or malformed): %s", relPath))
	}

	// Page-aware split using Poppler form-feed (\f) separators.
	rawText := string(extracted)
	rawPages := strings.Split(rawText, "\f")
	if len(rawPages) > 1 && strings.TrimSpace(rawPages[len(rawPages)-1]) == "" {
		rawPages = rawPages[:len(rawPages)-1]
	}
	var blankPages []int
	hasAnyText := false
	for i, pageText := range rawPages {
		tr := strings.TrimSpace(pageText)
		if len(tr) >= 16 {
			hasAnyText = true
			childOpts := opts
			childOpts.TreatAsText = true
			loc := relPath
			if len(rawPages) > 1 {
				loc = fmt.Sprintf("%s::page-%d", relPath, i+1)
			}
			textRes, serr := e.scanTextBytes([]byte(pageText), repoRoot, loc, commit, childOpts)
			if serr != nil {
				return res, serr
			}
			res.Merge(textRes)
		} else {
			if tr != "" {
				hasAnyText = true
				childOpts := opts
				childOpts.TreatAsText = true
				textRes, serr := e.scanTextBytes([]byte(pageText), repoRoot, fmt.Sprintf("%s::page-%d", relPath, i+1), commit, childOpts)
				if serr != nil {
					return res, serr
				}
				res.Merge(textRes)
			}
			blankPages = append(blankPages, i+1)
		}
	}

	hasImages := bytes.Contains(data, []byte("/Image")) || bytes.Contains(data, []byte("/XObject"))
	// Determine which pages should be rasterized for OCR.
	var ocrPages []int
	if opts.OCRPDFPages > 0 {
		totalPages := len(rawPages)
		if totalPages == 0 {
			totalPages = 1
		}
		for p := 1; p <= totalPages; p++ {
			ocrPages = append(ocrPages, p)
		}
	} else if hasImages && len(blankPages) > 0 {
		// Trigger page-aware OCR on blank/image-only pages (and when whole PDF has no text).
		if !hasAnyText || opts.ScanMedia {
			ocrPages = blankPages
		}
	}

	if len(ocrPages) > 0 && !res.Incomplete {
		ppmBin := ResolvePDFToPPM()
		if !opts.ScanMedia || !e.IsMediaHelperConfigured() || ppmBin == "" {
			if !hasAnyText {
				res.Incomplete = true
				res.ReasonCode = ReasonPDFNoTextLayer
				res.Warnings = append(res.Warnings, fmt.Sprintf("PDF has no extractable text layer (likely scanned/image-only): %s", relPath))
			}
			return res, nil
		}

		maxPages := 10
		if opts.OCRPDFPages > 0 {
			maxPages = opts.OCRPDFPages
		} else if opts.MediaImageCap > 0 && opts.MediaImageCap < maxPages {
			maxPages = opts.MediaImageCap
		}
		pagesToScan := ocrPages
		if len(pagesToScan) > maxPages {
			pagesToScan = pagesToScan[:maxPages]
			res.Incomplete = true
			res.ReasonCode = ReasonPDFOCRCapped
			res.Warnings = append(res.Warnings, fmt.Sprintf("scanned PDF OCR capped at %d/%d image-only page(s): %s", maxPages, len(ocrPages), relPath))
		}

		tmpDir, terr := os.MkdirTemp("", "egress-pdf-ocr-*")
		if terr != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonPDFRenderFailed
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("failed to create temp dir for PDF OCR: %s", relPath))
			return res, nil
		}
		defer os.RemoveAll(tmpDir)
		_ = os.Chmod(tmpDir, 0o700)

		tmpPDF := filepath.Join(tmpDir, "in.pdf")
		if werr := os.WriteFile(tmpPDF, data, 0o600); werr != nil {
			res.Incomplete = true
			if res.ReasonCode == "" {
				res.ReasonCode = ReasonPDFRenderFailed
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("failed to stage PDF for OCR: %s", relPath))
			return res, nil
		}

		for _, pageNum := range pagesToScan {
			if ctx.Err() != nil {
				res.Incomplete = true
				if res.ReasonCode == "" {
					res.ReasonCode = ReasonHookDeadlineExceeded
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf("scanned PDF OCR deadline exceeded on page %d: %s", pageNum, relPath))
				break
			}
			outPrefix := filepath.Join(tmpDir, fmt.Sprintf("p%d", pageNum))
			rcmd := exec.CommandContext(ctx, ppmBin, "-png", "-scale-to", "2048", "-f", fmt.Sprintf("%d", pageNum), "-l", fmt.Sprintf("%d", pageNum), tmpPDF, outPrefix)
			rcmd.WaitDelay = 250 * time.Millisecond
			rcmd.Env = []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"LANG=C.UTF-8",
				"LC_ALL=C.UTF-8",
			}
			if rerr := rcmd.Run(); rerr != nil {
				res.Incomplete = true
				if res.ReasonCode == "" {
					res.ReasonCode = ReasonPDFRenderFailed
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf("pdftoppm failed on page %d of %s", pageNum, relPath))
				continue
			}
			matches, _ := filepath.Glob(outPrefix + "*.png")
			if len(matches) == 0 {
				res.Incomplete = true
				if res.ReasonCode == "" {
					res.ReasonCode = ReasonPDFRenderFailed
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf("pdftoppm produced no image for page %d of %s", pageNum, relPath))
				continue
			}
			pngBytes, perr := os.ReadFile(matches[0])
			_ = os.Remove(matches[0])
			if perr != nil || len(pngBytes) == 0 || len(pngBytes) > maxMediaInputBytes {
				res.Incomplete = true
				if res.ReasonCode == "" {
					res.ReasonCode = ReasonContainerSizeCap
				}
				res.Warnings = append(res.Warnings, fmt.Sprintf("rendered PDF page %d unreadable or >16 MiB: %s", pageNum, relPath))
				continue
			}
			pageOpts := opts
			pageOpts.ScanMedia = true
			pageRes, serr := e.scanImageBytes(ctx, "png", pngBytes, repoRoot, fmt.Sprintf("%s::page-%d", relPath, pageNum), commit, pageOpts, budget)
			if serr != nil {
				return res, serr
			}
			res.Merge(pageRes)
		}
	}

	return res, nil
}
