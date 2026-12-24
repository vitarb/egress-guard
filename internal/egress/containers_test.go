package egress

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildTestZIP(t *testing.T, files map[string][]byte, encrypt bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		if encrypt {
			hdr.Flags |= 0x1
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return gzBuf.Bytes()
}

// buildTestPDF constructs a minimal valid PDF 1.4 with a FlateDecode text stream parseable by pdftotext.
func buildTestPDF(t *testing.T, text string, imageOnly bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	addObj := func(id int, body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	addObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	addObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	if imageOnly {
		addObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>")
		addObj(4, "<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 1 >>\nstream\n\xff\nendstream")
		addObj(5, "<< /Length 18 >>\nstream\nq 10 0 0 10 0 0 cm /Im1 Do Q\nendstream")
	} else {
		esc := strings.ReplaceAll(strings.ReplaceAll(text, "(", `\(`), ")", `\)`)
		streamContent := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET\n", esc)
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		_, _ = zw.Write([]byte(streamContent))
		_ = zw.Close()
		addObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
		addObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "5 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", zbuf.Len())
		buf.Write(zbuf.Bytes())
		buf.WriteString("\nendstream\nendobj\n")
	}
	xrefPos := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for i := 1; i < len(offsets); i++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefPos)
	return buf.Bytes()
}

func TestContainerScanningZIPOfficeTarGzAndBudgets(t *testing.T) {
	cfg := testConfig(t)
	cfg.Private.BannedWords = []string{"project phoenix"}
	cfg.PrivateBannedWords = normalizeBannedList(cfg.Private.BannedWords)
	eng := NewEngine(cfg)

	ssn := "123" + "-" + "45" + "-" + "6789"
	fakeGH := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	// 1. DOCX with contextual SSN split across adjacent <w:t> runs!
	docxBytes := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`),
		"word/document.xml": []byte(
			`<w:document><w:body><w:p><w:r><w:t>Employee SSN </w:t></w:r><w:r><w:t>` + ssn[:3] + `</w:t></w:r><w:r><w:t>` + ssn[3:] + `</w:t></w:r></w:p></w:body></w:document>`,
		),
	}, false)
	resDocx, err := eng.ScanContent(context.Background(), docxBytes, "/repo", "hr.docx", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil {
		t.Fatal(err)
	}
	foundSSN := false
	for _, f := range resDocx.Findings {
		if f.RuleID == "pii.ssn-contextual" && f.Location == "hr.docx::word/document.xml" {
			foundSSN = true
		}
	}
	if !foundSSN {
		t.Fatalf("expected split DOCX SSN detection, got %+v", resDocx.Findings)
	}

	// 2. XLSX sharedStrings: separate cells ("project" and "phoenix") MUST NOT merge across <si> boundaries,
	// while rich-text runs inside one <si> MUST merge!
	xlsxClean := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types/>`),
		"xl/sharedStrings.xml": []byte(`<sst><si><t>project</t></si><si><t>phoenix</t></si></sst>`),
	}, false)
	resXlsxClean, _ := eng.ScanContent(context.Background(), xlsxClean, "/repo", "sheet.xlsx", "", ScanOptions{Profile: ProfileCloudSession})
	for _, f := range resXlsxClean.Findings {
		if f.RuleID == "pii.banned-word" {
			t.Fatalf("separate XLSX cells must NOT merge into banned phrase: %+v", f)
		}
	}
	xlsxHit := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types/>`),
		"xl/sharedStrings.xml": []byte(`<sst><si><r><t>Project </t></r><r><t>Phoenix</t></r></si></sst>`),
	}, false)
	resXlsxHit, _ := eng.ScanContent(context.Background(), xlsxHit, "/repo", "sheet.xlsx", "", ScanOptions{Profile: ProfileCloudSession})
	foundRich := false
	for _, f := range resXlsxHit.Findings {
		if f.RuleID == "pii.banned-word" {
			foundRich = true
		}
	}
	if !foundRich {
		t.Fatalf("expected rich-text XLSX banned phrase hit, got %+v", resXlsxHit.Findings)
	}

	// 3. ZIP containing a sensitive filename (.env) + .tar.gz containing a secret token.
	zipWithEnv := buildTestZIP(t, map[string][]byte{".env": []byte("PORT=8080\n")}, false)
	resZipEnv, _ := eng.ScanContent(context.Background(), zipWithEnv, "/repo", "bundle.zip", "", ScanOptions{Profile: ProfileGitPrivate})
	foundInnerEnv := false
	for _, f := range resZipEnv.Findings {
		if f.Category == "sensitive-file" && f.Location == "bundle.zip::.env" {
			foundInnerEnv = true
		}
	}
	if !foundInnerEnv {
		t.Fatalf("expected bundle.zip::.env sensitive-file finding, got %+v", resZipEnv.Findings)
	}

	tgzBytes := buildTestTarGz(t, map[string][]byte{"app/config.txt": []byte("GH=" + fakeGH + "\n")})
	resTgz, _ := eng.ScanContent(context.Background(), tgzBytes, "/repo", "backup.tar.gz", "", ScanOptions{Profile: ProfilePublicStrict})
	if len(resTgz.Findings) == 0 {
		t.Fatalf("expected .tar.gz secret finding, got none")
	}

	// 4. Nested depth > 2 AND encrypted ZIP mark Incomplete cleanly.
	z3 := buildTestZIP(t, map[string][]byte{"a.txt": []byte("ok")}, false)
	z2 := buildTestZIP(t, map[string][]byte{"l3.zip": z3}, false)
	z1 := buildTestZIP(t, map[string][]byte{"l2.zip": z2}, false)
	z0 := buildTestZIP(t, map[string][]byte{"l1.zip": z1}, false)
	resDeep, _ := eng.ScanContent(context.Background(), z0, "/repo", "deep.zip", "", ScanOptions{Profile: ProfileCloudSession})
	if !resDeep.Incomplete {
		t.Fatalf("expected depth>2 nested zip to set Incomplete=true")
	}

	encZip := buildTestZIP(t, map[string][]byte{"secret.txt": []byte("hello")}, true)
	resEnc, _ := eng.ScanContent(context.Background(), encZip, "/repo", "enc.zip", "", ScanOptions{Profile: ProfileCloudSession})
	if !resEnc.Incomplete {
		t.Fatalf("expected encrypted zip to set Incomplete=true")
	}

	// 5. Expansion cap (zip-bomb protection: 5 entries x 4 MiB = 20 MiB > 16 MiB cap).
	bombFiles := map[string][]byte{}
	bigZeros := bytes.Repeat([]byte("A"), 4*1024*1024)
	for i := 0; i < 5; i++ {
		bombFiles[fmt.Sprintf("f%d.txt", i)] = bigZeros
	}
	bombZip := buildTestZIP(t, bombFiles, false)
	resBomb, _ := eng.ScanContent(context.Background(), bombZip, "/repo", "bomb.zip", "", ScanOptions{Profile: ProfileCloudSession})
	if !resBomb.Incomplete {
		t.Fatalf("expected zip exceeding 16 MiB expanded cap to set Incomplete=true")
	}
}

func TestPDFScanningAndPreToolUseDocumentGate(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	ssn := "123" + "-" + "45" + "-" + "6789"

	td := t.TempDir()
	secretPDFPath := filepath.Join(td, "statement.pdf")
	imgPDFPath := filepath.Join(td, "scan.pdf")
	cleanPDFPath := filepath.Join(td, "clean.pdf")

	if err := os.WriteFile(secretPDFPath, buildTestPDF(t, "Taxpayer SSN "+ssn, false), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(imgPDFPath, buildTestPDF(t, "", true), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cleanPDFPath, buildTestPDF(t, "Quarterly architecture summary", false), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify real pdftotext extraction if installed on host.
	if _, err := exec.LookPath("pdftotext"); err == nil {
		// 1. PreToolUse read_file on secret PDF -> DENY across AgY, Claude, Codex, Pi!
		dec, _, _ := eng.inspectToolInvocation(td, "read_file", map[string]any{"Path": secretPDFPath})
		if dec != "deny" {
			t.Fatalf("read_file on secret PDF expected deny, got %s", dec)
		}
		// 2. Shell command pdftotext on secret PDF -> DENY!
		decSh, _, _ := eng.inspectToolInvocation(td, "run_command", map[string]any{"CommandLine": "pdftotext statement.pdf -"})
		if decSh != "deny" {
			t.Fatalf("shell pdftotext on secret PDF expected deny, got %s", decSh)
		}
		// 3. Clean PDF -> ALLOW!
		decClean, reason, _ := eng.inspectToolInvocation(td, "read_file", map[string]any{"Path": cleanPDFPath})
		if decClean != "allow" {
			t.Fatalf("clean PDF expected allow, got %s (%s)", decClean, reason)
		}
		// 4. Image-only scanned PDF -> force_ask in AgY, deny in Claude/Codex, block in Pi!
		agyRaw, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse", "cwd": td,
			"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": imgPDFPath}},
		})
		agyOut, _ := eng.HandleAgyHook(agyRaw)
		var agyResp map[string]any
		_ = json.Unmarshal(agyOut, &agyResp)
		if agyResp["decision"] != "force_ask" {
			t.Fatalf("AgY image-only PDF expected force_ask, got %+v", agyResp)
		}

		claudeRaw, _ := json.Marshal(map[string]any{
			"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": td,
			"tool_name": "Read", "tool_input": map[string]any{"file_path": imgPDFPath},
		})
		claudeOut, _ := eng.HandleClaudeHook(claudeRaw)
		var claudeResp map[string]any
		_ = json.Unmarshal(claudeOut, &claudeResp)
		hso, _ := claudeResp["hookSpecificOutput"].(map[string]any)
		if hso == nil || hso["permissionDecision"] != "deny" {
			t.Fatalf("Claude image-only PDF expected deny, got %+v", claudeResp)
		}

		piResp := eng.HandlePiHook(PiHookRequest{Kind: "tool_call", CWD: td, ToolName: "read", Args: map[string]any{"path": imgPDFPath}})
		if piResp.Decision != "block" {
			t.Fatalf("Pi image-only PDF expected block, got %+v", piResp)
		}
	}

	// Missing pdftotext -> honest Incomplete, while metadata commands (ls -l) and output redirects MUST still allow!
	t.Setenv("EGRESS_GUARD_PDFTOTEXT", "none")
	rawPDF, _ := os.ReadFile(cleanPDFPath)
	resNoBin, err := eng.ScanContent(context.Background(), rawPDF, td, "clean.pdf", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil || !resNoBin.Incomplete || !resNoBin.ContainsPDF {
		t.Fatalf("expected Incomplete=true & ContainsPDF=true when pdftotext unavailable, got %+v err=%v", resNoBin, err)
	}

	// Regression M1/M2: ordinary *.txt globs, metadata commands on PDFs, and output redirects MUST allow!
	for _, cmd := range []string{
		"cat docs/*.txt",
		"ls docs/*.txt",
		"ls -l " + cleanPDFPath,
		"rm -f " + cleanPDFPath,
		"echo done > " + cleanPDFPath,
	} {
		dec, reason, _ := eng.inspectToolInvocation(td, "run_command", map[string]any{"CommandLine": cmd})
		if dec != "allow" {
			t.Errorf("benign command %q MUST allow, got %s (%s)", cmd, dec, reason)
		}
	}

	// Regression M4: Go source file mentioning "%PDF-" string literal MUST NOT be misclassified as a PDF!
	goSrc := []byte("package foo\nconst pdfMagic = \"%PDF-\"\nfunc ok() {}\n")
	resGoSrc, err := eng.ScanContent(context.Background(), goSrc, td, "magic.go", "", ScanOptions{Profile: ProfilePublicStrict})
	if err != nil || resGoSrc.Incomplete || resGoSrc.ContainsPDF {
		t.Fatalf("Go source mentioning %%PDF- must NOT be misclassified as PDF: %+v err=%v", resGoSrc, err)
	}

	// Regression L1: >512 warning-only findings MUST NOT mark Incomplete!
	var agg ContentResult
	warns := make([]Finding, 600)
	for i := range warns {
		warns[i] = Finding{RuleID: "crypto.btc-address", Action: ActionWarn, Fingerprint: fmt.Sprintf("%016d", i)}
	}
	agg.Merge(ContentResult{Findings: warns})
	if agg.Incomplete {
		t.Fatalf("warning-only findings exceeding 512 cap must NOT set Incomplete=true")
	}
	if len(agg.Warnings) == 0 {
		t.Fatalf("expected explicit warning explaining finding cap truncation")
	}
}

func TestGitPreCommitPreservesArchiveMemberFindings(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	repo := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.org",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.org",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	zipBytes := buildTestZIP(t, map[string][]byte{".env": []byte("SECRET=1\n")}, false)
	if err := os.WriteFile(filepath.Join(repo, "bundle.zip"), zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "bundle.zip")

	origDir, _ := os.Getwd()
	defer os.Chdir(origDir)
	_ = os.Chdir(repo)

	res, err := eng.RunGitPreCommit(context.Background())
	if err != nil {
		t.Fatalf("RunGitPreCommit error: %v", err)
	}
	if !res.Blocked {
		t.Fatalf("expected pre-commit to block staged bundle.zip containing .env, got %+v", res)
	}
	foundMember := false
	for _, f := range res.Findings {
		if f.Location == "bundle.zip::.env" {
			foundMember = true
		}
	}
	if !foundMember {
		t.Fatalf("expected bundle.zip::.env finding to survive Git dedupe, got %+v", res.Findings)
	}
}

func TestDeepSeekV02ContainerAndShellHardening(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	tok := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	dbURI := "postgres" + "://svcuser:Tr0ub4dor99!@db.example.internal:5432/prod"
	ssn := "123" + "-" + "45" + "-" + "6789"

	// 1. DOCX XML attribute secret & .rels Target URI secret MUST both block.
	docxAttr := buildTestZIP(t, map[string][]byte{
		"word/document.xml":           []byte(`<w:document><w:body><w:customXml w:val="` + tok + `"/></w:body></w:document>`),
		"word/_rels/document.xml.rels": []byte(`<Relationships><Relationship Id="rId1" Target="` + dbURI + `"/></Relationships>`),
	}, false)
	resAttr, err := eng.ScanContent(context.Background(), docxAttr, "/repo", "attrs.docx", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil {
		t.Fatalf("ScanContent docxAttr error: %v", err)
	}
	foundTok, foundDB := false, false
	for _, f := range resAttr.Findings {
		if f.Action == ActionBlock && strings.Contains(f.Location, "word/document.xml") {
			foundTok = true
		}
		if f.Action == ActionBlock && strings.Contains(f.Location, "document.xml.rels") {
			foundDB = true
		}
	}
	if !foundTok || !foundDB {
		t.Fatalf("expected both DOCX XML attribute token and .rels URI to block, got foundTok=%v foundDB=%v findings=%+v", foundTok, foundDB, resAttr.Findings)
	}

	// 2. Shell container readers: python3 -c zipfile, python3 -m zipfile, base64, dd if=.
	td := t.TempDir()
	zipPath := filepath.Join(td, "secret.zip")
	if err := os.WriteFile(zipPath, buildTestZIP(t, map[string][]byte{"a.txt": []byte("token=" + tok + "\n")}, false), 0o600); err != nil {
		t.Fatal(err)
	}
	pdfPath := filepath.Join(td, "statement.pdf")
	if err := os.WriteFile(pdfPath, buildTestPDF(t, "Taxpayer SSN "+ssn, false), 0o600); err != nil {
		t.Fatal(err)
	}

	shellProbes := []string{
		`python3 -c "import zipfile; print(zipfile.ZipFile('secret.zip').read('a.txt'))"`,
		`python3 -m zipfile -e secret.zip .`,
		`base64 secret.zip`,
		`dd if=secret.zip`,
	}
	if _, err := exec.LookPath("pdftotext"); err == nil {
		shellProbes = append(shellProbes,
			`base64 statement.pdf`,
			`dd if=statement.pdf`,
			`python3 -c "from pypdf import PdfReader; print(PdfReader('statement.pdf').pages[0].extract_text())"`,
		)
	}
	for _, cmd := range shellProbes {
		dec, reason, _ := eng.inspectToolInvocation(td, "run_command", map[string]any{"CommandLine": cmd})
		if dec != "deny" {
			t.Errorf("container shell probe %q expected deny, got %s (%s)", cmd, dec, reason)
		}
	}
}

func TestArchiveListingTargetedMembersAndHookDedup(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)
	tok := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"

	td := t.TempDir()

	// 1. Clean >16 MiB expanded dataset ZIP (including a >4 MiB member) and clean >4 MiB .tar.gz.
	// Use a 4.5 MiB member (>4 MiB default per-entry cap, <=16 MiB total cap) so targeted scans stay fast under -race.
	largeClean := bytes.Repeat([]byte("col1,col2,col3\n1,2,3\n"), 225*1024) // ~4.7 MiB
	largeSecret := append(append([]byte{}, largeClean...), []byte("\ntoken="+tok+"\n")...)
	bigPad := bytes.Repeat([]byte("a"), 6*1024*1024)
	datasetZip := filepath.Join(td, "dataset.zip")
	if err := os.WriteFile(datasetZip, buildTestZIP(t, map[string][]byte{
		"README.md":     []byte("# Public dataset\n"),
		"roster.csv":    []byte("id,name\n1,alpha\n"),
		"answers.csv":   largeClean,
		"raw_a.jsonl":   bigPad,
		"raw_b.jsonl":   bigPad,
		"sub/clean.txt": []byte("ok\n"),
	}, false), 0o600); err != nil {
		t.Fatal(err)
	}

	datasetTgz := filepath.Join(td, "dataset.tar.gz")
	if err := os.WriteFile(datasetTgz, buildTestTarGz(t, map[string][]byte{
		"README.md": []byte("# Public tar dataset\n"),
		"big.csv":   largeClean,
	}), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Normal-sized archives containing secrets/sensitive paths so full scans deterministically deny (not cap out).
	secretZip := filepath.Join(td, "secret_bundle.zip")
	if err := os.WriteFile(secretZip, buildTestZIP(t, map[string][]byte{
		"README.md":      []byte("# Docs\n"),
		"secret.txt":     []byte("GH=" + tok + "\n"),
		"big_secret.csv": largeSecret,
		"sub/clean.txt":  []byte("ok\n"),
		"sub/.env":       []byte("API_KEY=1\n"),
	}, false), 0o600); err != nil {
		t.Fatal(err)
	}

	secretTgz := filepath.Join(td, "secret_bundle.tar.gz")
	if err := os.WriteFile(secretTgz, buildTestTarGz(t, map[string][]byte{
		"README.md":  []byte("# Docs\n"),
		"secret.txt": []byte("GH=" + tok + "\n"),
	}), 0o600); err != nil {
		t.Fatal(err)
	}

	check := func(cmd, want string) {
		t.Helper()
		dec, reason, _ := eng.inspectToolInvocation(td, "Bash", map[string]any{"command": cmd})
		if dec != want {
			t.Errorf("%q: got %s (%s), want %s", cmd, dec, reason, want)
		}
	}

	// Metadata-only archive listing/test commands must NOT decompress or trip expansion caps.
	for _, cmd := range []string{
		"unzip -l " + datasetZip + " | head -80",
		"unzip -lv " + datasetZip,
		"unzip -tq " + datasetZip,
		"unzip -Z " + datasetZip,
		"zipinfo " + datasetZip,
		"tar -tf " + datasetTgz,
		"tar -tzf " + datasetTgz,
		"tar tf " + datasetTgz,
		"tar --list -f " + datasetTgz,
	} {
		check(cmd, "allow")
	}

	// Targeted member extraction allows clean small AND >4 MiB (<=16 MiB) members even in >16 MiB archives.
	for _, cmd := range []string{
		"unzip -p " + datasetZip + " README.md; unzip -p " + datasetZip + " roster.csv",
		"unzip -p " + datasetZip + " ./README.md; unzip -p " + datasetZip + " README.md",
		"unzip -p " + datasetZip + " sub/clean.txt",
		"unzip -d /tmp/out " + datasetZip + " README.md",
		"tar -xOzf " + datasetTgz + " README.md",
		"tar -x --file=" + datasetTgz + " -O README.md",
	} {
		check(cmd, "allow")
	}

	// Targeted >4 MiB (<=16 MiB) members: use unbounded context so -race instrumentation overhead
	// doesn't race the 3.5s hookInspectTimeout while still testing the exact PreToolUse path.
	for _, cmd := range []string{
		"unzip -p " + datasetZip + " README.md; unzip -p " + datasetZip + " roster.csv; unzip -p " + datasetZip + " answers.csv | head -3",
		"tar -xOzf " + datasetTgz + " big.csv | head -3",
	} {
		dec, reason, _ := eng.inspectToolInvocationWithContext(context.Background(), td, "Bash", map[string]any{"command": cmd}, newMediaDedupCache())
		if dec != "allow" {
			t.Errorf("%q: got %s (%s), want allow", cmd, dec, reason)
		}
	}

	// Full extraction of >16 MiB archive still reports incomplete (expansion cap intact).
	check("unzip "+datasetZip, "incomplete")

	// Security invariants: secrets (including past 4 MiB in targeted member), sensitive paths,
	// wildcards, exclude lists, and extract+list combos MUST deny.
	for _, cmd := range []string{
		"unzip -p " + secretZip + " secret.txt",
		"unzip -p " + secretZip + " sub",
		"unzip -p " + secretZip + " sub/.env",
		"unzip -p " + secretZip + " '*.txt'",
		"unzip -p " + secretZip + " -x README.md",
		"unzip -lp " + secretZip,
		"unzip " + secretZip,
		"tar -xOzf " + secretTgz + " secret.txt",
		"tar -txzf " + secretTgz,
		"tar -xzf " + secretTgz,
	} {
		check(cmd, "deny")
	}
	if dec, reason, _ := eng.inspectToolInvocationWithContext(context.Background(), td, "Bash", map[string]any{"command": "unzip -p " + secretZip + " big_secret.csv"}, newMediaDedupCache()); dec != "deny" {
		t.Errorf("big_secret.csv targeted read expected deny, got %s (%s)", dec, reason)
	}

	// Encrypted ZIP with one encrypted member: targeted clean read allows; reading encrypted member or full unzip blocks.
	var mixBuf bytes.Buffer
	zw := zip.NewWriter(&mixBuf)
	wClean, err := zw.CreateHeader(&zip.FileHeader{Name: "README.md", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wClean.Write([]byte("hello\n"))
	wEnc, err := zw.CreateHeader(&zip.FileHeader{Name: "vault.txt", Method: zip.Deflate, Flags: 0x1})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wEnc.Write([]byte("ciphertext"))
	_ = zw.Close()
	mixZip := filepath.Join(td, "mixed.zip")
	if err := os.WriteFile(mixZip, mixBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	check("unzip -p "+mixZip+" README.md", "allow")
	check("unzip -p "+mixZip+" vault.txt", "incomplete")
	check("unzip "+mixZip, "incomplete")

	// Creating a tar archive from a secret ZIP must still scan the input container.
	secretOnlyZip := filepath.Join(td, "in_secret.zip")
	if err := os.WriteFile(secretOnlyZip, buildTestZIP(t, map[string][]byte{"a.txt": []byte("GH=" + tok + "\n")}, false), 0o600); err != nil {
		t.Fatal(err)
	}
	check("tar -cf "+filepath.Join(td, "out.tar")+" "+secretOnlyZip, "deny")
}

func TestZIPScanRetainsEvidenceWhenLargeMemberComesFirst(t *testing.T) {
	// Model a nested ZIP with only a small part of its shared expansion budget left.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range []struct{ name, data string }{
		{"large.txt", strings.Repeat("x", 1024)},
		{"small.txt", "token=ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"},
		{"sub/.env", "MODE=local"},
	} {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(testConfig(t))
	budget := &containerBudget{bytesUsed: maxContainerExpandedSize - 128}
	opts := ScanOptions{Profile: ProfileCloudSession}
	res, err := eng.scanZIPContainer(context.Background(), buf.Bytes(), t.TempDir(), "bundle.zip", "", opts, budget, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Incomplete || res.ReasonCode != ReasonArchiveExpansionCap || budget.bytesUsed != maxContainerExpandedSize {
		t.Fatalf("expected partial scan at the expansion cap, got %s with %d bytes", res.ReasonCode, budget.bytesUsed)
	}
	found := map[string]bool{}
	for _, f := range res.Findings {
		if f.Action == ActionBlock && !f.Advisory {
			found[f.Location] = true
		}
	}
	for _, member := range []string{"small.txt", "sub/.env"} {
		if !found["bundle.zip::"+member] {
			t.Errorf("missed evidence in %s", member)
		}
	}
}
