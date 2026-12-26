package egress

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

const (
	maxImageMetaBytes    = 256 * 1024
	maxImageMetaChunks   = 256
	maxMultiFrameInspect = 4
)

type imageMetaResult struct {
	TextLines  []string
	HasGPS     bool
	GPSDigest  string
	FrameCount int
	MultiFrame bool
	Truncated  bool
	Warnings   []string
}

// detectImageKind identifies supported raster image formats by magic bytes.
// SVG is intentionally excluded so it remains scanned as ordinary XML/text.
func detectImageKind(data []byte) string {
	if len(data) < 4 {
		return ""
	}
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}) {
		return "png"
	}
	if data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return "jpeg"
	}
	if len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "webp"
	}
	if len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF87a")) || bytes.Equal(data[:6], []byte("GIF89a"))) {
		return "gif"
	}
	if data[0] == 'B' && data[1] == 'M' && len(data) >= 14 {
		return "bmp"
	}
	if (bytes.Equal(data[:4], []byte{'I', 'I', 0x2a, 0x00}) || bytes.Equal(data[:4], []byte{'M', 'M', 0x00, 0x2a})) && len(data) >= 8 {
		return "tiff"
	}
	return ""
}

func isImageFileExt(path string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(path))) {
	case ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff":
		return true
	}
	return false
}

// extractImageMetadata performs pure-Go, zero-dependency bounded inspection of raster image
// metadata (PNG tEXt/iTXt/zTXt/eXIf, JPEG/TIFF/WebP EXIF/GPS/XMP, GIF comments, and multi-frame counts).
func extractImageMetadata(kind string, data []byte) imageMetaResult {
	var res imageMetaResult
	totalBytes := 0
	addText := func(label, val string) {
		val = strings.TrimSpace(strings.ReplaceAll(val, "\x00", " "))
		if val == "" {
			return
		}
		if totalBytes >= maxImageMetaBytes {
			res.Truncated = true
			return
		}
		rem := maxImageMetaBytes - totalBytes
		if len(val) > rem {
			val = val[:rem]
			res.Truncated = true
		}
		totalBytes += len(val)
		if label != "" {
			res.TextLines = append(res.TextLines, label+": "+val)
		} else {
			res.TextLines = append(res.TextLines, val)
		}
	}

	switch kind {
	case "png":
		parsePNGMetadata(data, &res, addText)
	case "jpeg":
		parseJPEGMetadata(data, &res, addText)
	case "webp":
		parseWebPMetadata(data, &res, addText)
	case "tiff":
		parseEXIFTIFF(data, &res, addText, true)
	case "gif":
		parseGIFMetadata(data, &res, addText)
	}
	return res
}

func boundedZlibInflate(comp []byte, limit int64) ([]byte, bool, error) {
	zr, err := zlib.NewReader(bytes.NewReader(comp))
	if err != nil {
		return nil, false, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	truncated := false
	if int64(len(out)) > limit {
		out = out[:limit]
		truncated = true
	}
	return out, truncated, err
}

func parsePNGMetadata(data []byte, res *imageMetaResult, addText func(string, string)) {
	pos := 8
	chunks := 0
	for pos+12 <= len(data) && chunks < maxImageMetaChunks {
		chunks++
		clen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		ctype := string(data[pos+4 : pos+8])
		pos += 8
		if clen < 0 || pos+clen+4 > len(data) {
			break
		}
		payload := data[pos : pos+clen]
		pos += clen + 4

		switch ctype {
		case "tEXt":
			if nul := bytes.IndexByte(payload, 0); nul >= 0 {
				addText(string(payload[:nul]), string(payload[nul+1:]))
			}
		case "zTXt":
			if nul := bytes.IndexByte(payload, 0); nul >= 0 && nul+2 <= len(payload) {
				kw := string(payload[:nul])
				compMethod := payload[nul+1]
				if compMethod == 0 {
					inflated, trunc, err := boundedZlibInflate(payload[nul+2:], maxImageMetaBytes)
					if trunc {
						res.Truncated = true
					}
					if err == nil && len(inflated) > 0 {
						addText(kw, string(inflated))
					} else if err != nil {
						res.Truncated = true
						res.Warnings = append(res.Warnings, "unreadable compressed PNG zTXt chunk")
					}
				}
			}
		case "iTXt":
			// keyword\0 compFlag(1) compMethod(1) lang\0 transKey\0 text
			nul1 := bytes.IndexByte(payload, 0)
			if nul1 < 0 || nul1+3 >= len(payload) {
				continue
			}
			kw := string(payload[:nul1])
			compFlag := payload[nul1+1]
			compMethod := payload[nul1+2]
			rest := payload[nul1+3:]
			nul2 := bytes.IndexByte(rest, 0)
			if nul2 < 0 {
				continue
			}
			rest = rest[nul2+1:]
			nul3 := bytes.IndexByte(rest, 0)
			if nul3 < 0 {
				continue
			}
			textRaw := rest[nul3+1:]
			if compFlag == 1 && compMethod == 0 {
				inflated, trunc, err := boundedZlibInflate(textRaw, maxImageMetaBytes)
				if trunc {
					res.Truncated = true
				}
				if err == nil && len(inflated) > 0 {
					addText(kw, string(inflated))
				} else if err != nil {
					res.Truncated = true
					res.Warnings = append(res.Warnings, "unreadable compressed PNG iTXt chunk")
				}
			} else if compFlag == 0 {
				addText(kw, string(textRaw))
			}
		case "eXIf":
			parseEXIFTIFF(payload, res, addText, false)
		case "acTL":
			if len(payload) >= 4 {
				frames := int(binary.BigEndian.Uint32(payload[0:4]))
				if frames > 1 {
					res.MultiFrame = true
					res.FrameCount = frames
				}
			}
		case "IEND":
			return
		}
	}
}

func parseJPEGMetadata(data []byte, res *imageMetaResult, addText func(string, string)) {
	pos := 2 // skip SOI 0xFF 0xD8
	segs := 0
	for pos+4 <= len(data) && segs < maxImageMetaChunks {
		segs++
		if data[pos] != 0xff {
			break
		}
		for pos < len(data) && data[pos] == 0xff {
			pos++
		}
		if pos >= len(data) {
			break
		}
		marker := data[pos]
		pos++
		// SOS (0xDA) or EOI (0xD9) starts/ends entropy data
		if marker == 0xda || marker == 0xd9 {
			break
		}
		// Standalone markers without length
		if (marker >= 0xd0 && marker <= 0xd7) || marker == 0x01 {
			continue
		}
		if pos+2 > len(data) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			break
		}
		payload := data[pos+2 : pos+segLen]
		pos += segLen

		switch marker {
		case 0xe1: // APP1 (EXIF or XMP)
			if bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
				parseEXIFTIFF(payload[6:], res, addText, false)
			} else if bytes.HasPrefix(payload, []byte("http://ns.adobe.com/xap/1.0/\x00")) {
				addText("XMP", string(payload[29:]))
			}
		case 0xfe: // COM
			addText("JPEG-Comment", string(payload))
		}
	}
}

func parseWebPMetadata(data []byte, res *imageMetaResult, addText func(string, string)) {
	pos := 12 // skip RIFF <size> WEBP
	chunks := 0
	anmfCount := 0
	for pos+8 <= len(data) && chunks < maxImageMetaChunks {
		chunks++
		fourCC := string(data[pos : pos+4])
		clen := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		pos += 8
		if clen < 0 || pos+clen > len(data) {
			break
		}
		payload := data[pos : pos+clen]
		pos += clen
		if clen%2 == 1 && pos < len(data) {
			pos++ // RIFF pad byte
		}
		switch fourCC {
		case "EXIF":
			raw := payload
			if bytes.HasPrefix(raw, []byte("Exif\x00\x00")) {
				raw = raw[6:]
			}
			parseEXIFTIFF(raw, res, addText, false)
		case "XMP ":
			addText("XMP", string(payload))
		case "ANMF":
			anmfCount++
		}
	}
	if anmfCount > 1 {
		res.MultiFrame = true
		res.FrameCount = anmfCount
	}
}

func parseGIFMetadata(data []byte, res *imageMetaResult, addText func(string, string)) {
	if len(data) < 13 {
		return
	}
	pos := 13
	packed := data[10]
	if packed&0x80 != 0 {
		gctSize := 3 * (1 << ((packed & 0x07) + 1))
		pos += gctSize
	}
	frames := 0
	steps := 0
	for pos < len(data) && steps < 4096 {
		steps++
		b := data[pos]
		pos++
		switch b {
		case 0x3b: // Trailer
			if frames > 1 {
				res.MultiFrame = true
				res.FrameCount = frames
			}
			return
		case 0x2c: // Image Descriptor
			frames++
			if pos+9 > len(data) {
				break
			}
			ipacked := data[pos+8]
			pos += 9
			if ipacked&0x80 != 0 {
				lctSize := 3 * (1 << ((ipacked & 0x07) + 1))
				pos += lctSize
			}
			if pos >= len(data) {
				break
			}
			pos++ // LZW minimum code size
			for pos < len(data) {
				subLen := int(data[pos])
				pos++
				if subLen == 0 {
					break
				}
				pos += subLen
			}
		case 0x21: // Extension
			if pos >= len(data) {
				break
			}
			label := data[pos]
			pos++
			var comm bytes.Buffer
			for pos < len(data) {
				subLen := int(data[pos])
				pos++
				if subLen == 0 {
					break
				}
				if pos+subLen > len(data) {
					pos = len(data)
					break
				}
				if label == 0xfe && comm.Len() < maxImageMetaBytes {
					comm.Write(data[pos : pos+subLen])
				}
				pos += subLen
			}
			if label == 0xfe && comm.Len() > 0 {
				addText("GIF-Comment", comm.String())
			}
		default:
			if frames > 1 {
				res.MultiFrame = true
				res.FrameCount = frames
			}
			return
		}
	}
	if frames > 1 {
		res.MultiFrame = true
		res.FrameCount = frames
	}
}

// parseEXIFTIFF parses standard TIFF/EXIF IFD0, ExifIFD, and GPSInfoIFD structures safely
// without panicking on malformed or cyclic offsets.
func parseEXIFTIFF(tiff []byte, res *imageMetaResult, addText func(string, string), countPages bool) {
	if len(tiff) < 8 {
		return
	}
	var bo binary.ByteOrder
	switch {
	case tiff[0] == 'I' && tiff[1] == 'I':
		bo = binary.LittleEndian
	case tiff[0] == 'M' && tiff[1] == 'M':
		bo = binary.BigEndian
	default:
		return
	}
	if bo.Uint16(tiff[2:4]) != 42 {
		return
	}

	readValBytes := func(typ uint16, count, valOff uint32, entryOff int) []byte {
		elemSize := 1
		switch typ {
		case 1, 2, 6, 7: // BYTE, ASCII, SBYTE, UNDEFINED
			elemSize = 1
		case 3, 8: // SHORT, SSHORT
			elemSize = 2
		case 4, 9, 11: // LONG, SLONG, FLOAT
			elemSize = 4
		case 5, 10, 12: // RATIONAL, SRATIONAL, DOUBLE
			elemSize = 8
		default:
			return nil
		}
		if count == 0 || count > 65536 {
			return nil
		}
		total := int(count) * elemSize
		if total <= 4 {
			if entryOff+8+total <= len(tiff) {
				return tiff[entryOff+8 : entryOff+8+total]
			}
			return nil
		}
		off := int(valOff)
		if off < 0 || off+total > len(tiff) {
			return nil
		}
		return tiff[off : off+total]
	}

	readStringVal := func(typ uint16, count, valOff uint32, entryOff int) string {
		raw := readValBytes(typ, count, valOff, entryOff)
		if len(raw) == 0 {
			return ""
		}
		// EXIF UserComment (0x9286) often begins with 8-byte charset prefix ("ASCII\0\0\0" / "UNICODE\0").
		if bytes.HasPrefix(raw, []byte("ASCII\x00\x00\x00")) {
			raw = raw[8:]
		} else if bytes.HasPrefix(raw, []byte("UNICODE\x00")) {
			raw = raw[8:]
		}
		return strings.TrimRight(string(raw), "\x00 ")
	}

	visited := map[uint32]bool{}
	parseGPSIFD := func(off uint32) {
		if off == 0 || int(off)+2 > len(tiff) || visited[off] {
			return
		}
		visited[off] = true
		n := int(bo.Uint16(tiff[off : off+2]))
		if n > 128 {
			n = 128
		}
		hasLat, hasLon := false, false
		var gpsSig strings.Builder
		for i := 0; i < n; i++ {
			eOff := int(off) + 2 + i*12
			if eOff+12 > len(tiff) {
				break
			}
			tag := bo.Uint16(tiff[eOff : eOff+2])
			typ := bo.Uint16(tiff[eOff+2 : eOff+4])
			cnt := bo.Uint32(tiff[eOff+4 : eOff+8])
			val := bo.Uint32(tiff[eOff+8 : eOff+12])
			if tag == 0x0002 || tag == 0x0004 {
				// GPSLatitude / GPSLongitude: 3 RATIONALs (24 bytes)
				raw := readValBytes(typ, cnt, val, eOff)
				if len(raw) >= 24 {
					nonZero := false
					for j := 0; j < 24; j += 8 {
						num := bo.Uint32(raw[j : j+4])
						den := bo.Uint32(raw[j+4 : j+8])
						if num != 0 && den != 0 {
							nonZero = true
						}
					}
					if nonZero {
						if tag == 0x0002 {
							hasLat = true
						} else {
							hasLon = true
						}
						fmt.Fprintf(&gpsSig, "%x:%x;", tag, raw[:24])
					}
				}
			}
		}
		if hasLat && hasLon {
			res.HasGPS = true
			res.GPSDigest = gpsSig.String()
		}
	}

	var parseIFD func(off uint32, depth int) uint32
	parseIFD = func(off uint32, depth int) uint32 {
		if off == 0 || int(off)+2 > len(tiff) || visited[off] || depth > 3 {
			return 0
		}
		visited[off] = true
		n := int(bo.Uint16(tiff[off : off+2]))
		if n > 256 {
			n = 256
		}
		for i := 0; i < n; i++ {
			eOff := int(off) + 2 + i*12
			if eOff+12 > len(tiff) {
				break
			}
			tag := bo.Uint16(tiff[eOff : eOff+2])
			typ := bo.Uint16(tiff[eOff+2 : eOff+4])
			cnt := bo.Uint32(tiff[eOff+4 : eOff+8])
			val := bo.Uint32(tiff[eOff+8 : eOff+12])

			switch tag {
			case 0x010e:
				addText("EXIF-ImageDescription", readStringVal(typ, cnt, val, eOff))
			case 0x0131:
				addText("EXIF-Software", readStringVal(typ, cnt, val, eOff))
			case 0x013b:
				addText("EXIF-Artist", readStringVal(typ, cnt, val, eOff))
			case 0x013c:
				addText("EXIF-HostComputer", readStringVal(typ, cnt, val, eOff))
			case 0x02bc: // XMP embedded in TIFF
				addText("XMP", readStringVal(typ, cnt, val, eOff))
			case 0x8298:
				addText("EXIF-Copyright", readStringVal(typ, cnt, val, eOff))
			case 0x9286:
				addText("EXIF-UserComment", readStringVal(typ, cnt, val, eOff))
			case 0xa430:
				addText("EXIF-CameraOwnerName", readStringVal(typ, cnt, val, eOff))
			case 0x8769: // ExifIFD pointer
				parseIFD(val, depth+1)
			case 0x8825: // GPSInfoIFD pointer
				parseGPSIFD(val)
			}
		}
		nextPos := int(off) + 2 + n*12
		if nextPos+4 <= len(tiff) {
			return bo.Uint32(tiff[nextPos : nextPos+4])
		}
		return 0
	}

	ifdOff := bo.Uint32(tiff[4:8])
	pages := 0
	for ifdOff != 0 && pages < 64 {
		pages++
		next := parseIFD(ifdOff, 0)
		if !countPages {
			break
		}
		ifdOff = next
	}
	if countPages && pages > 1 {
		res.MultiFrame = true
		res.FrameCount = pages
	}
}

// imageContainerEnd validates raster image structure and returns the exact byte
// offset where the image container terminates so any appended trailing bytes
// remain visible to text scanning.
func imageContainerEnd(kind string, data []byte) (int, bool) {
	switch kind {
	case "png":
		if len(data) < 20 || !bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}) {
			return 0, false
		}
		pos := 8
		for chunks := 0; pos+12 <= len(data) && chunks < 65536; chunks++ {
			clen := uint64(binary.BigEndian.Uint32(data[pos : pos+4]))
			ctype := string(data[pos+4 : pos+8])
			next := uint64(pos) + 12 + clen
			if next > uint64(len(data)) {
				return 0, false
			}
			pos = int(next)
			if ctype == "IEND" {
				return pos, clen == 0
			}
		}
		return 0, false

	case "jpeg":
		if len(data) < 4 || data[0] != 0xff || data[1] != 0xd8 || data[2] != 0xff {
			return 0, false
		}
		pos := 2
		sawSOS := false
		for segs := 0; pos < len(data) && segs < 65536; segs++ {
			if data[pos] != 0xff {
				return 0, false
			}
			for pos < len(data) && data[pos] == 0xff {
				pos++
			}
			if pos >= len(data) {
				return 0, false
			}
			marker := data[pos]
			pos++
			if marker == 0xd9 { // EOI
				return pos, sawSOS
			}
			if marker == 0x00 {
				return 0, false
			}
			if marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7) {
				continue
			}
			if pos+2 > len(data) {
				return 0, false
			}
			segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			if segLen < 2 || pos+segLen > len(data) {
				return 0, false
			}
			pos += segLen
			if marker == 0xda { // SOS
				sawSOS = true
				for pos < len(data) {
					idx := bytes.IndexByte(data[pos:], 0xff)
					if idx < 0 {
						return 0, false
					}
					pos += idx
					ffStart := pos
					for pos < len(data) && data[pos] == 0xff {
						pos++
					}
					if pos >= len(data) {
						return 0, false
					}
					next := data[pos]
					if next == 0x00 || (next >= 0xd0 && next <= 0xd7) {
						pos++
						continue
					}
					pos = ffStart
					break
				}
			}
		}
		return 0, false

	case "webp":
		if len(data) < 12 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
			return 0, false
		}
		size := uint64(binary.LittleEndian.Uint32(data[4:8]))
		if size < 4 {
			return 0, false
		}
		end := 8 + size
		if size%2 == 1 && end < uint64(len(data)) {
			end++
		}
		if end > uint64(len(data)) {
			return 0, false
		}
		return int(end), true

	case "gif":
		if len(data) < 14 || (!bytes.Equal(data[:6], []byte("GIF87a")) && !bytes.Equal(data[:6], []byte("GIF89a"))) {
			return 0, false
		}
		pos := 13
		if data[10]&0x80 != 0 {
			pos += 3 * (1 << ((data[10] & 0x07) + 1))
		}
		if pos > len(data) {
			return 0, false
		}
		frames := 0
		for steps := 0; pos < len(data) && steps < 65536; steps++ {
			b := data[pos]
			pos++
			switch b {
			case 0x3b: // Trailer
				return pos, frames > 0
			case 0x2c: // Image Descriptor
				frames++
				if pos+9 > len(data) {
					return 0, false
				}
				ipacked := data[pos+8]
				pos += 9
				if ipacked&0x80 != 0 {
					pos += 3 * (1 << ((ipacked & 0x07) + 1))
				}
				if pos >= len(data) {
					return 0, false
				}
				pos++ // LZW minimum code size
				for {
					if pos >= len(data) {
						return 0, false
					}
					subLen := int(data[pos])
					pos++
					if subLen == 0 {
						break
					}
					if pos+subLen > len(data) {
						return 0, false
					}
					pos += subLen
				}
			case 0x21: // Extension
				if pos >= len(data) {
					return 0, false
				}
				pos++ // label
				for {
					if pos >= len(data) {
						return 0, false
					}
					subLen := int(data[pos])
					pos++
					if subLen == 0 {
						break
					}
					if pos+subLen > len(data) {
						return 0, false
					}
					pos += subLen
				}
			default:
				return 0, false
			}
		}
		return 0, false

	case "bmp":
		if len(data) < 14 || data[0] != 'B' || data[1] != 'M' {
			return 0, false
		}
		bfSize := uint64(binary.LittleEndian.Uint32(data[2:6]))
		bfOffBits := uint64(binary.LittleEndian.Uint32(data[10:14]))
		if bfOffBits < 14 || bfSize < bfOffBits || bfSize > uint64(len(data)) {
			return 0, false
		}
		return int(bfSize), true
	}
	return 0, false
}
