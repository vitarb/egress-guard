package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

// makePNGWithBase64Substring builds a valid PNG whose raw base64 encoding is guaranteed
// to contain wantB64Sub (inserted inside an ignored ancillary chunk before IEND
// so PNG structure is 100% valid while raw base64 collides with short-prefix regexes).
func makePNGWithBase64Substring(t *testing.T, wantB64Sub string) ([]byte, string) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	base := buf.Bytes()
	iendOff := len(base) - 12
	prefix := base[:iendOff]
	iend := base[iendOff:]

	// Pad injected chunk payload so wantB64Sub starts on a 3-byte boundary.
	pad := (3 - ((len(prefix) + 8) % 3)) % 3
	aligned := wantB64Sub
	for len(aligned)%4 != 0 {
		aligned += "A"
	}
	payloadRaw, err := base64.StdEncoding.DecodeString(aligned)
	if err != nil {
		t.Fatalf("decode synthetic b64 %q: %v", aligned, err)
	}
	chunkData := append(make([]byte, pad), payloadRaw...)
	var chunk bytes.Buffer
	_ = binary.Write(&chunk, binary.BigEndian, uint32(len(chunkData)))
	chunk.WriteString("tEST")
	chunk.Write(chunkData)
	crc := crc32.NewIEEE()
	crc.Write([]byte("tEST"))
	crc.Write(chunkData)
	_ = binary.Write(&chunk, binary.BigEndian, crc.Sum32())

	out := make([]byte, 0, len(prefix)+chunk.Len()+len(iend))
	out = append(out, prefix...)
	out = append(out, chunk.Bytes()...)
	out = append(out, iend...)
	b64 := base64.StdEncoding.EncodeToString(out)
	if !strings.Contains(b64, wantB64Sub) {
		t.Fatalf("constructed PNG base64 did not contain %q", wantB64Sub)
	}
	return out, b64
}

func makeJPEGWithBase64Substring(t *testing.T, wantB64Sub string) ([]byte, string) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(1, 1, color.RGBA{R: 120, G: 80, B: 40, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatal(err)
	}
	base := buf.Bytes()
	aligned := wantB64Sub
	for len(aligned)%4 != 0 {
		aligned += "A"
	}
	payloadRaw, err := base64.StdEncoding.DecodeString(aligned)
	if err != nil {
		t.Fatalf("decode synthetic b64 %q: %v", aligned, err)
	}
	// SOI (2) + FF EF (2) + len (2) = 6 bytes (divisible by 3).
	segLen := uint16(2 + len(payloadRaw))
	out := make([]byte, 0, len(base)+4+len(payloadRaw))
	out = append(out, base[:2]...)
	out = append(out, 0xff, 0xef, byte(segLen>>8), byte(segLen))
	out = append(out, payloadRaw...)
	out = append(out, base[2:]...)
	b64 := base64.StdEncoding.EncodeToString(out)
	if !strings.Contains(b64, wantB64Sub) {
		t.Fatalf("constructed JPEG base64 did not contain %q", wantB64Sub)
	}
	return out, b64
}

func makeMinimalWebP() []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(12))
	b.WriteString("WEBP")
	b.WriteString("VP8 ")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0))
	return b.Bytes()
}

func makeMinimalGIF(t *testing.T) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, 2, 2), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	if err := gif.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInlineBase64RasterImagesNoFalsePositiveAcrossHarnesses(t *testing.T) {
	eng := NewEngine(testConfig(t))
	cwd := t.TempDir()

	// Exact base64 shape that collides with Betterleaks brave-search-api-key:
	// "+" and "/" act as regex \b boundaries around a 31-char alphanumeric run.
	bsaCollision := "+BS" + "AA1B2C3D4E5F6G7H8I9J0K1L2M3N4/"

	_, pngB64 := makePNGWithBase64Substring(t, bsaCollision)
	_, jpgB64 := makeJPEGWithBase64Substring(t, bsaCollision)

	// Confirm the raw base64 string WOULD have tripped brave-search-api-key if scanned as plain text.
	rawFindings, err := scanBetterleaks(pngB64, "raw-test", "", ProfileCloudSession)
	if err != nil || len(rawFindings) == 0 || rawFindings[0].RuleID != "secret.brave-search-api-key" {
		t.Fatalf("expected raw base64 fixture to trigger secret.brave-search-api-key, got err=%v findings=%+v", err, rawFindings)
	}

	// 1. Codex PostToolUse (view_image) with JPEG, PNG, WebP, and GIF data URIs -> ALLOW.
	for _, tc := range []struct {
		name string
		uri  string
	}{
		{"codex_jpeg", "data:image/jpeg;base64," + jpgB64},
		{"codex_png", "data:image/png;base64," + pngB64},
		{"codex_webp", "data:image/webp;base64," + base64.StdEncoding.EncodeToString(makeMinimalWebP())},
		{"codex_gif", "data:image/gif;base64," + base64.StdEncoding.EncodeToString(makeMinimalGIF(t))},
	} {
		in, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse",
			"session_id":      "cx-img-1",
			"cwd":             cwd,
			"tool_name":       "view_image",
			"tool_response":   map[string]any{"image_url": tc.uri},
		})
		out, herr := eng.HandleCodexHook(in)
		if herr != nil || string(out) != "{}" {
			t.Errorf("%s: expected allow ({}), got %s err=%v", tc.name, string(out), herr)
		}
	}

	// 2. Claude Code PostToolUse with structured base64 image block -> ALLOW and NO quarantine.
	claudeIn, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "cl-img-1",
		"cwd":             cwd,
		"tool_name":       "Read",
		"tool_response": map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": "image/png",
				"data":       pngB64,
			},
		},
	})
	claudeOut, err := eng.HandleClaudeHook(claudeIn)
	if err != nil || string(claudeOut) != "{}" {
		t.Fatalf("claude structured image block expected allow ({}), got %s err=%v", string(claudeOut), err)
	}
	if _, q := eng.isSessionQuarantined("claude", "cl-img-1"); q {
		t.Fatalf("claude session must not be quarantined on clean image block")
	}

	// 3. Gemini AfterTool with MCP image block (mimeType + data) -> ALLOW.
	gemIn, _ := json.Marshal(map[string]any{
		"hook_event_name": "AfterTool",
		"session_id":      "gm-img-1",
		"cwd":             cwd,
		"tool_name":       "view_image",
		"tool_response": map[string]any{
			"type":     "image",
			"mimeType": "image/jpeg",
			"data":     jpgB64,
		},
	})
	gemOut, err := eng.HandleGeminiHook(gemIn)
	if err != nil || !strings.Contains(string(gemOut), `"decision":"allow"`) {
		t.Fatalf("gemini structured image block expected allow, got %s err=%v", string(gemOut), err)
	}
}

func TestInlineBase64RasterImagesStillBlockRealSecretsAndSmuggling(t *testing.T) {
	eng := NewEngine(testConfig(t))
	cwd := t.TempDir()
	fakeGH := "gh" + "p_1234567890abcdef1234567890abcdef1234"
	bsaCollision := "+BS" + "AA1B2C3D4E5F6G7H8I9J0K1L2M3N4/"

	// 1. Fake data:image/png;base64,<base64-of-secret-text> (not a real PNG) -> BLOCK.
	fakeURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("TOKEN="+fakeGH))
	out, _, err := eng.evaluateTextPolicy(`{"image_url":"`+fakeURI+`"}`, cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("fake data:image/png smuggling expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 2. Valid PNG with secret text appended AFTER IEND -> BLOCK.
	cleanPNG, _ := makePNGWithBase64Substring(t, bsaCollision)
	pngWithTail := append(append([]byte(nil), cleanPNG...), []byte("\nLEAK="+fakeGH+"\n")...)
	tailURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngWithTail)
	out, _, err = eng.evaluateTextPolicy(`{"image_url":"`+tailURI+`"}`, cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("PNG with appended secret after IEND expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 3. Valid JPEG with secret text appended AFTER EOI -> BLOCK.
	cleanJPG, _ := makeJPEGWithBase64Substring(t, bsaCollision)
	jpgWithTail := append(append([]byte(nil), cleanJPG...), []byte("SECRET="+fakeGH)...)
	jpgTailURI := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(jpgWithTail)
	out, _, err = eng.evaluateTextPolicy(`{"image_url":"`+jpgTailURI+`"}`, cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("JPEG with appended secret after EOI expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 4. Valid PNG with secret inside PNG tEXt metadata chunk -> BLOCK via Layer 0 metadata scan.
	secretMetaPNG := injectPNGChunkBeforeIEND(cleanPNG, buildPNGChunk("tEXt", []byte("Comment\x00token="+fakeGH)))
	metaURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(secretMetaPNG)
	out, _, err = eng.evaluateTextPolicy(`{"image_url":"`+metaURI+`"}`, cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("PNG with secret in tEXt chunk expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 5. Valid JPEG with EXIF GPS coordinates -> BLOCK (pii.exif-gps) via Layer 0 metadata scan.
	exifRaw := buildMinimalJPEGWithEXIF("", true)
	app1Seg := exifRaw[2 : len(exifRaw)-2]
	gpsJPG := make([]byte, 0, len(cleanJPG)+len(app1Seg))
	gpsJPG = append(gpsJPG, cleanJPG[:2]...)
	gpsJPG = append(gpsJPG, app1Seg...)
	gpsJPG = append(gpsJPG, cleanJPG[2:]...)
	gpsURI := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(gpsJPG)
	out, _, err = eng.evaluateTextPolicy(`{"image_url":"`+gpsURI+`"}`, cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("JPEG with EXIF GPS expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 6. Secret in sibling JSON field alongside a clean image -> BLOCK.
	cleanB64 := base64.StdEncoding.EncodeToString(cleanPNG)
	siblingJSON, _ := json.Marshal(map[string]any{
		"image_url": "data:image/png;base64," + cleanB64,
		"caption":   "leaked\\nkey=" + fakeGH,
	})
	out, _, err = eng.evaluateTextPolicy(string(siblingJSON), cwd, "tool-response:view_image", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("secret in sibling field alongside clean image expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 7. Duplicate JSON "data" key smuggling (secret in first key, clean PNG in second) -> BLOCK.
	dupJSON := `{"type":"image","media_type":"image/png","data":"TOKEN=` + fakeGH + `","data":"` + cleanB64 + `"}`
	out, _, err = eng.evaluateTextPolicy(dupJSON, cwd, "tool-response:mcp", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("duplicate JSON data key smuggling expected deny, got dec=%s err=%v", out.decision, err)
	}

	// 8. Valid PNG whose visual OCR text contains a secret (via mock UDS media helper) -> BLOCK.
	sock := startMockMediaUDS(t, func(req mediaExtractRequest) mediaExtractResponse {
		return mediaExtractResponse{
			Protocol:    1,
			OK:          true,
			ExtractorID: "mock-inline-ocr",
			Lines:       []string{"API_TOKEN=" + fakeGH},
		}
	})
	cfgMedia := testConfig(t)
	cfgMedia.Policy.MediaSocket = sock
	engMedia := NewEngine(cfgMedia)
	out, _, err = engMedia.evaluateTextPolicy(`{"image_url":"data:image/png;base64,`+cleanB64+`"}`, cwd, "tool-response:mcp", true)
	if err != nil || out.decision == "allow" {
		t.Fatalf("inline base64 PNG with OCR secret expected deny, got dec=%s err=%v", out.decision, err)
	}
}
