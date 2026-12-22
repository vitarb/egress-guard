package egress

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxContainerMembers      = 256
	maxContainerEntryBytes   = 4 * 1024 * 1024
	maxContainerExpandedSize = 16 * 1024 * 1024
	maxContainerDepth        = 2
	pdfExtractTimeout        = 2500 * time.Millisecond
)

type containerBudget struct {
	membersUsed int
	bytesUsed   int64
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
		res.Warnings = append(res.Warnings, fmt.Sprintf("container scan canceled: %s", relPath))
		return res, nil
	}
	if depth > maxContainerDepth {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("nested archive depth cap (%d) exceeded: %s", maxContainerDepth, relPath))
		return res, nil
	}
	if int64(len(data)) > maxContainerExpandedSize {
		res.Incomplete = true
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

func (e *Engine) scanZIPContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget, depth int) (ContentResult, error) {
	var res ContentResult
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable ZIP archive: %s", relPath))
		return res, nil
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

	for _, f := range zr.File {
		if ctx.Err() != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive scan canceled: %s", relPath))
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !budget.takeMember() {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive member cap (%d) exceeded: %s", maxContainerMembers, relPath))
			break
		}

		member := sanitizeMemberPath(f.Name)
		memberLoc := relPath + "::" + member

		// Always check member filename policy (catches .env, id_ed25519, wallet.dat inside archives).
		for _, pf := range e.ScanPathOnly(repoRoot, member, commit, opts.Profile) {
			pf.Location = memberLoc
			res.Merge(ContentResult{Findings: []Finding{pf}})
		}

		// Encrypted ZIP entry cannot be inspected without password.
		if f.Flags&0x1 != 0 {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("encrypted archive entry cannot be inspected: %s", relPath))
			continue
		}

		rc, oerr := f.Open()
		if oerr != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable archive entry in %s", relPath))
			continue
		}
		entryBytes, truncated, rerr := budget.readBounded(rc, maxContainerEntryBytes)
		_ = rc.Close()
		if rerr != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive decompression error in %s", relPath))
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}
		if truncated {
			res.Incomplete = true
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
				child, cerr := e.scanContentWithBudget(ctx, []byte(extracted), repoRoot, memberLoc, commit, childOpts, budget, depth+1)
				if cerr != nil {
					return res, cerr
				}
				res.Merge(child)
			}
			// Also scan raw XML bytes so secrets hidden in XML attributes/hyperlinks (e.g. w:val, Target) are caught.
			rawOpts := opts
			rawOpts.TreatAsText = true
			rawChild, cerr := e.scanContentWithBudget(ctx, entryBytes, repoRoot, memberLoc, commit, rawOpts, budget, depth+1)
			if cerr != nil {
				return res, cerr
			}
			res.Merge(rawChild)
			continue
		}

		childOpts := opts
		childOpts.TreatAsText = false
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
		res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable gzip stream: %s", relPath))
		return res, nil
	}
	defer gr.Close()

	expanded, truncated, err := budget.readBounded(gr, maxContainerExpandedSize)
	if err != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("gzip decompression error: %s", relPath))
		return res, nil
	}
	if truncated {
		res.Incomplete = true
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
	tr := tar.NewReader(bytes.NewReader(data))
	for {
		if ctx.Err() != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("tar scan canceled: %s", relPath))
			break
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("unreadable tar archive: %s", relPath))
			break
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if !budget.takeMember() {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("archive member cap (%d) exceeded: %s", maxContainerMembers, relPath))
			break
		}

		member := sanitizeMemberPath(hdr.Name)
		memberLoc := relPath + "::" + member
		for _, pf := range e.ScanPathOnly(repoRoot, member, commit, opts.Profile) {
			pf.Location = memberLoc
			res.Merge(ContentResult{Findings: []Finding{pf}})
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			linkTarget := sanitizeMemberPath(hdr.Linkname)
			for _, pf := range e.ScanPathOnly(repoRoot, linkTarget, commit, opts.Profile) {
				pf.Location = memberLoc
				res.Merge(ContentResult{Findings: []Finding{pf}})
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}

		entryBytes, truncated, rerr := budget.readBounded(tr, maxContainerEntryBytes)
		if rerr != nil {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("tar entry read error in %s", relPath))
			if budget.remainingBytes() <= 0 {
				break
			}
			continue
		}
		if truncated {
			res.Incomplete = true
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
		child, cerr := e.scanContentWithBudget(ctx, entryBytes, repoRoot, memberLoc, commit, childOpts, budget, depth+1)
		if cerr != nil {
			return res, cerr
		}
		res.Merge(child)
	}
	return res, nil
}

func resolveTrustedPDFToText() string {
	if override := strings.TrimSpace(os.Getenv("EGRESS_GUARD_PDFTOTEXT")); override != "" {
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
	p, err := exec.LookPath("pdftotext")
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	return abs
}

func (e *Engine) scanPDFContainer(ctx context.Context, data []byte, repoRoot, relPath, commit string, opts ScanOptions, budget *containerBudget) (ContentResult, error) {
	res := ContentResult{ContainsPDF: true}

	if bytes.Contains(data, []byte("/Encrypt")) {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("encrypted PDF cannot be inspected: %s", relPath))
		return res, nil
	}

	pdfBin := resolveTrustedPDFToText()
	if pdfBin == "" {
		res.Incomplete = true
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
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF extractor pipe setup failed: %s", relPath))
		return res, nil
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		res.Incomplete = true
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
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF extracted text exceeded %d MiB cap: %s", maxContainerExpandedSize/(1024*1024), relPath))
	} else if pdfCtx.Err() != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF text extraction timed out: %s", relPath))
	} else if readErr != nil || waitErr != nil {
		res.Incomplete = true
		res.Warnings = append(res.Warnings, fmt.Sprintf("PDF text extraction failed (encrypted or malformed): %s", relPath))
	}

	trimmed := strings.TrimSpace(string(extracted))
	if trimmed != "" {
		childOpts := opts
		childOpts.TreatAsText = true
		// Scan extracted PDF text directly without re-running outer path check.
		textRes, serr := e.scanTextBytes(extracted, repoRoot, relPath, commit, childOpts)
		if serr != nil {
			return res, serr
		}
		res.Merge(textRes)
	} else if !res.Incomplete {
		// Zero extracted text: if the PDF contains embedded image objects, surface honest incomplete coverage.
		if bytes.Contains(data, []byte("/Image")) || bytes.Contains(data, []byte("/XObject")) {
			res.Incomplete = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("PDF has no extractable text layer (likely scanned/image-only): %s", relPath))
		}
	}

	return res, nil
}
