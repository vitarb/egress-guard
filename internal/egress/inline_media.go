package egress

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

const (
	maxInlineImageBytes     = maxMediaInputBytes
	maxInlineImageBase64Len = (maxInlineImageBytes/3+2)*4 + 64
	maxInlineImagesPerScan  = 16
)

type embeddedRasterImage struct {
	kind     string
	data     []byte
	trailing []byte
}

type textReplacement struct {
	start int
	end   int
	repl  string
}

func containsEmbeddedImageHint(s string) bool {
	if len(s) < 24 {
		return false
	}
	// Fast case-insensitive check for "data:image/" or JSON image block ("image/" + "data").
	if indexFoldASCII(s, "data:image/") >= 0 || indexFoldASCII(s, `data:image\/`) >= 0 {
		return true
	}
	return indexFoldASCII(s, `"image/`) >= 0 && indexFoldASCII(s, `"data"`) >= 0
}

func indexFoldASCII(s, needle string) int {
	n := len(needle)
	if n == 0 || len(s) < n {
		return -1
	}
	firstLo := needle[0]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - ('a' - 'A')
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != firstLo && c != firstHi {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			a := s[i+j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if a != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func isBase64PayloadByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
}

func decodeAndVerifyRasterBase64(b64 string) (embeddedRasterImage, bool) {
	if len(b64) < 16 || len(b64) > maxInlineImageBase64Len {
		return embeddedRasterImage{}, false
	}
	clean := b64
	if strings.Contains(clean, `\/`) {
		clean = strings.ReplaceAll(clean, `\/`, `/`)
	}
	if strings.ContainsAny(clean, " \t\r\n") {
		var sb strings.Builder
		sb.Grow(len(clean))
		for i := 0; i < len(clean); i++ {
			switch clean[i] {
			case ' ', '\t', '\r', '\n':
			default:
				sb.WriteByte(clean[i])
			}
		}
		clean = sb.String()
	}
	if len(clean) < 16 || len(clean) > maxInlineImageBase64Len {
		return embeddedRasterImage{}, false
	}

	var decoded []byte
	var err error
	if strings.ContainsAny(clean, "-_") {
		if strings.HasSuffix(clean, "=") {
			decoded, err = base64.URLEncoding.DecodeString(clean)
		} else {
			decoded, err = base64.RawURLEncoding.DecodeString(clean)
		}
	} else if strings.HasSuffix(clean, "=") || len(clean)%4 == 0 {
		decoded, err = base64.StdEncoding.DecodeString(clean)
	} else {
		decoded, err = base64.RawStdEncoding.DecodeString(clean)
	}
	if err != nil || len(decoded) == 0 || len(decoded) > maxInlineImageBytes {
		return embeddedRasterImage{}, false
	}

	kind := detectImageKind(decoded)
	if kind == "" {
		return embeddedRasterImage{}, false
	}
	end, ok := imageContainerEnd(kind, decoded)
	if !ok || end <= 0 || end > len(decoded) {
		return embeddedRasterImage{}, false
	}
	var trailing []byte
	if end < len(decoded) {
		tail := decoded[end:]
		if len(bytes.Trim(tail, "\x00")) > 0 {
			trailing = tail
		}
	}
	return embeddedRasterImage{
		kind:     kind,
		data:     decoded[:end],
		trailing: trailing,
	}, true
}

func isRasterImageMIME(mime string) bool {
	low := strings.ToLower(strings.TrimSpace(mime))
	if semi := strings.IndexByte(low, ';'); semi >= 0 {
		low = strings.TrimSpace(low[:semi])
	}
	switch low {
	case "image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif", "image/bmp", "image/x-ms-bmp":
		return true
	}
	return false
}

// collectJSONImageBlockReplacements walks a JSON token stream without dropping duplicate
// keys and locates exact string-literal byte spans for structured base64 image blocks
// (e.g. Anthropic {"type":"base64","media_type":"image/png","data":"..."} or MCP
// {"type":"image","mimeType":"image/png","data":"..."}).
func collectJSONImageBlockReplacements(raw string, images *[]embeddedRasterImage, repls *[]textReplacement) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return
	}
	if indexFoldASCII(raw, `"image/`) < 0 || indexFoldASCII(raw, `"data"`) < 0 {
		return
	}
	dec := json.NewDecoder(strings.NewReader(raw))

	type dataSpan struct {
		val   string
		start int
		end   int
	}

	var walkValue func(tok json.Token, before, after int64) error
	walkValue = func(tok json.Token, before, after int64) error {
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '[':
			for dec.More() {
				b := dec.InputOffset()
				sub, err := dec.Token()
				if err != nil {
					return err
				}
				if err := walkValue(sub, b, dec.InputOffset()); err != nil {
					return err
				}
			}
			_, err := dec.Token() // ']'
			return err

		case '{':
			hasImageMIME := false
			var candidates []dataSpan
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := ktok.(string)
				if !ok {
					return io.ErrUnexpectedEOF
				}
				vb := dec.InputOffset()
				vtok, err := dec.Token()
				if err != nil {
					return err
				}
				va := dec.InputOffset()
				if s, isStr := vtok.(string); isStr {
					lk := strings.ToLower(key)
					switch lk {
					case "media_type", "mimetype", "mime_type":
						if isRasterImageMIME(s) {
							hasImageMIME = true
						}
					case "data":
						if len(s) >= 16 && len(s) <= maxInlineImageBase64Len {
							qStart := strings.IndexByte(raw[vb:va], '"')
							if qStart >= 0 && int(va) <= len(raw) && raw[va-1] == '"' {
								candidates = append(candidates, dataSpan{
									val:   s,
									start: int(vb) + qStart + 1,
									end:   int(va) - 1,
								})
							}
						}
					}
					continue
				}
				if err := walkValue(vtok, vb, va); err != nil {
					return err
				}
			}
			_, err := dec.Token() // '}'
			if hasImageMIME {
				for _, c := range candidates {
					if len(*images) >= maxInlineImagesPerScan {
						break
					}
					if img, ok := decodeAndVerifyRasterBase64(c.val); ok {
						*images = append(*images, img)
						*repls = append(*repls, textReplacement{
							start: c.start,
							end:   c.end,
							repl:  "<MEDIA:image/" + img.kind + ">",
						})
					}
				}
			}
			return err
		}
		return nil
	}

	b := dec.InputOffset()
	tok, err := dec.Token()
	if err != nil {
		return
	}
	_ = walkValue(tok, b, dec.InputOffset())
}

// collectDataURIImageReplacements scans text for RFC 2397 data:image/<subtype>;base64,<b64>
// payloads (including JSON-escaped \/ slashes) and replaces only verified raster images.
func collectDataURIImageReplacements(raw string, images *[]embeddedRasterImage, repls *[]textReplacement) {
	pos := 0
	for pos < len(raw) && len(*images) < maxInlineImagesPerScan {
		rel := indexFoldASCII(raw[pos:], "data:image")
		if rel < 0 {
			break
		}
		start := pos + rel
		p := start + len("data:image")
		if p >= len(raw) {
			break
		}
		if raw[p] == '/' {
			p++
		} else if p+1 < len(raw) && raw[p] == '\\' && raw[p+1] == '/' {
			p += 2
		} else {
			pos = p
			continue
		}
		subStart := p
		for p < len(raw) && ((raw[p] >= 'a' && raw[p] <= 'z') || (raw[p] >= 'A' && raw[p] <= 'Z') ||
			(raw[p] >= '0' && raw[p] <= '9') || raw[p] == '-' || raw[p] == '+' || raw[p] == '.') {
			p++
		}
		if p == subStart || p >= len(raw) {
			pos = start + len("data:image")
			continue
		}
		subtype := raw[subStart:p]
		if !isRasterImageMIME("image/" + subtype) {
			pos = p
			continue
		}
		// Find ";base64," within a short header window (allowing optional params like ";charset=utf-8").
		headerEnd := min(len(raw), p+64)
		commaRel := strings.IndexByte(raw[p:headerEnd], ',')
		if commaRel < 0 {
			pos = p
			continue
		}
		params := strings.ToLower(raw[p : p+commaRel])
		if !strings.HasSuffix(params, ";base64") {
			pos = p + commaRel + 1
			continue
		}
		b64Start := p + commaRel + 1
		end := b64Start
		for end < len(raw) {
			if isBase64PayloadByte(raw[end]) {
				end++
				continue
			}
			if raw[end] == '\\' && end+1 < len(raw) && raw[end+1] == '/' {
				end += 2
				continue
			}
			break
		}
		if end-b64Start >= 16 {
			if img, ok := decodeAndVerifyRasterBase64(raw[b64Start:end]); ok {
				*images = append(*images, img)
				*repls = append(*repls, textReplacement{
					start: start,
					end:   end,
					repl:  "<MEDIA:image/" + img.kind + ">",
				})
				pos = end
				continue
			}
		}
		pos = max(end, b64Start)
	}
}

func extractEmbeddedRasterImages(raw string, inspectJSONBlocks bool) (string, []embeddedRasterImage) {
	if !containsEmbeddedImageHint(raw) {
		return raw, nil
	}
	var images []embeddedRasterImage
	var repls []textReplacement
	if inspectJSONBlocks {
		collectJSONImageBlockReplacements(raw, &images, &repls)
	}
	collectDataURIImageReplacements(raw, &images, &repls)
	if len(repls) == 0 {
		return raw, nil
	}
	slices.SortFunc(repls, func(a, b textReplacement) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	var sb strings.Builder
	sb.Grow(len(raw) / 4)
	cursor := 0
	for _, r := range repls {
		if r.start < cursor || r.end > len(raw) || r.start > r.end {
			continue
		}
		sb.WriteString(raw[cursor:r.start])
		sb.WriteString(r.repl)
		cursor = r.end
	}
	sb.WriteString(raw[cursor:])
	return sb.String(), images
}

// scanTextWithEmbeddedImages splits verified inline base64 raster images out of text/JSON
// payloads before regex scanning, inspecting each decoded image through scanImageBytes
// (EXIF/GPS/PNG-text + offline OCR/barcode) and scanning any appended trailing bytes.
func (e *Engine) scanTextWithEmbeddedImages(ctx context.Context, text, cwd, location string, expandJSON bool, opts ScanOptions) ([]Finding, error) {
	cleaned, images := extractEmbeddedRasterImages(text, expandJSON)
	scanText := cleaned
	if expandJSON {
		scanText = expandJSONTextForScan(cleaned)
	}
	textOpts := opts
	textOpts.TreatAsText = true
	findings, err := e.ScanBytes([]byte(scanText), cwd, location, "", textOpts)
	if err != nil {
		return nil, err
	}
	if len(images) == 0 {
		return findings, nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), hookInspectTimeout)
		defer cancel()
	}
	budget := &containerBudget{}
	imgOpts := opts
	imgOpts.TreatAsText = false
	imgOpts.ScanMedia = true
	imgOpts.RequireMedia = false
	imgOpts.MediaImageCap = 6
	if imgOpts.MediaDedup == nil {
		imgOpts.MediaDedup = newMediaDedupCache()
	}
	for i, img := range images {
		imgLoc := fmt.Sprintf("%s::inline-image-%d", location, i+1)
		ires, ierr := e.scanImageBytes(ctx, img.kind, img.data, cwd, imgLoc, "", imgOpts, budget)
		if ierr != nil {
			return nil, ierr
		}
		findings = append(findings, ires.Findings...)
		if len(img.trailing) > 0 {
			tailOpts := opts
			tailOpts.TreatAsText = false
			tres, terr := e.scanTextBytes(img.trailing, cwd, imgLoc+"::tail", "", tailOpts)
			if terr != nil {
				return nil, terr
			}
			findings = append(findings, tres.Findings...)
		}
	}
	filtered, _ := e.filterAndDedupe(cwd, location, findings)
	return filtered, nil
}
