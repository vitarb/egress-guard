package egress

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var (
	// Armored private key header + encoded payload (supports 1-line Ed25519 PKCS#8 keys,
	// space-separated single-line PEMs, JSON \n-escaped PEMs, and PGP PRIVATE KEY BLOCKs).
	reArmoredKey = regexp.MustCompile(
		`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----(?:[\s\r\n]+|\\+n)(?:(?:(?:Proc-Type|DEK-Info|Comment|Version|Hash|Charset):[^\r\n\\]*)(?:[\r\n]+|\\+n))*(?:[\r\n]+|\\+n)*(?:[A-Za-z0-9+/=]{16,}(?:[\s\r\n]+|\\+n)?)+`,
	)

	// Database / broker connection strings with inline password (greedy up to final '@' before host
	// so passwords containing '@' before the host are still caught).
	reDBURI = regexp.MustCompile(
		`\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://([^\s:/@'"]+):([^\s/'"]{4,})@([^\s/@'"]+)`,
	)

	// 2FA authenticator URIs, Wi-Fi QR credentials, and structurally validated ID document payloads.
	reOTPAuthURI   = regexp.MustCompile(`(?i)\botpauth://(?:totp|hotp)/[^\s?]+\?[^\s]*\bsecret=[A-Z2-7]{8,}[^\s]*`)
	reWiFiQR       = regexp.MustCompile(`(?i)\bWIFI:[^\r\n]*;P:([^;\r\n]{4,})`)
	reAAMVAHeader  = regexp.MustCompile(`ANSI\s+636\d{3}`)
	reAAMVAField   = regexp.MustCompile(`(?m)(?:^|\x0a|\x0d|\x1e)(?:DAQ|DCS|DAC|DBB|DAG|DAI|DAJ|DAK)[^\r\n]{2,}`)
	reMRZLine1     = regexp.MustCompile(`^P<[A-Z<]{42}$`)
	reMRZLine2     = regexp.MustCompile(`^[A-Z0-9<]{44}$`)
	reIDCardHeader = regexp.MustCompile(`(?i)\b(?:driver(?:'s)?\s+licen[cs]e|identification\s+card|state\s+id\s+card)\b`)
	reIDCardCorrob = regexp.MustCompile(`(?i)\b(?:dmv|restrictions|endorsements|organ\s+donor|class\s+[a-z0-9]|dln|dob|issued)\b`)

	// Candidate payment card sequences (13-19 digits with optional spaces, dashes, or dots).
	reCardCandidate = regexp.MustCompile(`(?:\b|[^\dA-Fa-f])((?:\d[ -.]?){13,19})(?:\b|[^\dA-Fa-f])`)
	reCardGrouped   = regexp.MustCompile(`^(?:\d{4}(?:[- .]\d{4}){3}|\d{4}[- .]\d{6}[- .]\d{5})$`)
	reCardContext   = regexp.MustCompile(`(?i)\b(?:card|credit|debit|visa|mastercard|amex|discover|pan|cvv|cvc|expir|billing|payment)\b`)

	// Contextual US SSN (valid area/group/serial bounds; requires nearby context).
	reSSN        = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
	reSSNContext = regexp.MustCompile(`(?i)\b(?:ssn|social[\s_-]*security|tin|taxpayer|dob|date[\s_-]*of[\s_-]*birth)\b`)

	// Candidate IBAN (2-letter country + 2 check digits + 11-30 alnum chars, optionally space-grouped).
	reIBAN        = regexp.MustCompile(`\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?)\b`)
	reIBANContext = regexp.MustCompile(`(?i)\b(?:iban|swift|bic|bank|wire|sepa|routing|account)\b`)

	// Tailscale MagicDNS, IPv4, and IPv6 ULA candidates.
	reTailscaleDNS = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]{0,62}\.[a-z0-9-]+\.ts\.net\b`)
	reIPv4         = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reIPv6         = regexp.MustCompile(`(?i)(?:^|[^0-9a-f:])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?:[^0-9a-f:]|$)`)

	// User home directory paths (/home/<user> or /Users/<user>).
	reHomePath = regexp.MustCompile(`(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+)(?:/[^\s'"` + "`" + `)\]]*)?`)

	// Candidate phone sequences (10-15 digits with common separators; applied after Unicode dash/space norm).
	rePhoneLike = regexp.MustCompile(`(?:\+?\d[\d\s().-]{8,20}\d)`)

	// Linux procfs environment pseudo-files (covers self, thread-self, numeric PIDs, and shell-expanded $$/$PPID).
	reProcEnviron = regexp.MustCompile(`^/proc/[^/]+/environ$`)
)

var (
	// Sensitive file patterns blocked across all profiles unless clearly a template/example.
	sensitiveBasenameExact = map[string]bool{
		".env":                                 true,
		".envrc":                               true,
		".netrc":                               true,
		"_netrc":                               true,
		".npmrc":                               true,
		".pypirc":                              true,
		".git-credentials":                     true,
		".pgpass":                              true,
		".rclone.conf":                         true,
		".s3cfg":                               true,
		".boto":                                true,
		".vault-token":                         true,
		".mysql_history":                       true,
		".psql_history":                        true,
		"credentials":                          true,
		"credentials.json":                     true,
		"application_default_credentials.json": true,
		"pii-private.toml":                     true,
		"id_rsa":                               true,
		"id_ed25519":                           true,
		"id_ecdsa":                             true,
		"id_dsa":                               true,
		"kubeconfig":                           true,
		"wallet.dat":                           true,
		"mnemonic.txt":                         true,
		"recovery-phrase.txt":                  true,
		"recovery_phrase.txt":                  true,
	}
	sensitiveExtensions = map[string]bool{
		".pem":      true,
		".key":      true,
		".p12":      true,
		".pfx":      true,
		".kdbx":     true,
		".kdb":      true,
		".jks":      true,
		".ppk":      true,
		".keystore": true,
	}
	envTemplateSuffixes = []string{
		".example", ".sample", ".template", ".dist", ".schema",
	}
)

// IsSensitiveFilePath checks whether a target path refers to a protected credential/config file.
// Returns (matched, ruleID, description).
func IsSensitiveFilePath(path string, extraGlobs []string) (bool, string, string) {
	if strings.TrimSpace(path) == "" {
		return false, "", ""
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	// Prefix with "/" so repo-relative Git paths like ".ssh/deploy_key" or ".aws/config" match uniformly.
	normPath := "/" + strings.TrimPrefix(strings.ToLower(clean), "/")
	base := strings.ToLower(filepath.Base(clean))

	if reProcEnviron.MatchString(normPath) {
		return true, "file.proc-environ", "Protected process environment file (/proc/*/environ)"
	}

	// Allow .env.example / .env.sample / .env.template (still content-scanned!).
	if strings.HasPrefix(base, ".env") {
		for _, suf := range envTemplateSuffixes {
			if strings.HasSuffix(base, suf) {
				return false, "", ""
			}
		}
		if base == ".env" || strings.HasPrefix(base, ".env.") {
			return true, "file.env", "Protected environment secret file (.env)"
		}
	}

	// Explicit credential directories (matches both absolute ~/.ssh/... and repo-relative .ssh/...).
	if strings.Contains(normPath, "/.ssh/") && !strings.HasSuffix(base, ".pub") && base != "known_hosts" && base != "config" {
		return true, "file.ssh-key", "Protected SSH private key or credential under .ssh"
	}
	if strings.Contains(normPath, "/.aws/") && (base == "credentials" || base == "config") {
		return true, "file.aws-creds", "Protected AWS credential/config file"
	}
	if strings.Contains(normPath, "/.kube/") && base == "config" {
		return true, "file.kube-config", "Protected Kubernetes config file"
	}
	if strings.Contains(normPath, "/.gnupg/") && (strings.HasSuffix(base, ".key") || strings.Contains(normPath, "private-keys")) {
		return true, "file.gnupg-key", "Protected GnuPG private key"
	}
	if strings.Contains(normPath, "/.config/gh/") && base == "hosts.yml" {
		return true, "file.gh-hosts", "Protected GitHub CLI auth hosts.yml"
	}
	if strings.Contains(normPath, "/.docker/") && base == "config.json" {
		return true, "file.docker-config", "Protected Docker registry credential config.json"
	}
	if strings.Contains(normPath, "/.config/rclone/") && base == "rclone.conf" {
		return true, "file.rclone-conf", "Protected rclone remote credentials"
	}
	if strings.Contains(normPath, "/.config/gcloud/") && (base == "credentials.db" || base == "access_tokens.db" || base == "application_default_credentials.json") {
		return true, "file.gcloud-creds", "Protected Google Cloud CLI credentials"
	}
	if strings.Contains(normPath, "/.config/egress-guard/") && base == "pii-private.toml" {
		return true, "file.pii-private", "Protected private PII canary configuration"
	}
	if strings.HasSuffix(normPath, "/.cache/egress-guard/paused.json") {
		return true, "file.guard-state", "Protected egress-guard pause state file"
	}
	if strings.Contains(normPath, "/.pi/agent/") && base == "auth.json" {
		return true, "file.pi-auth", "Protected Pi provider auth.json"
	}
	if strings.Contains(normPath, "/.config/opencode/") && base == "service.json" {
		return true, "file.opencode-service", "Protected OpenCode service.json"
	}
	if strings.Contains(normPath, "/.config/swarm/") && base == "swarm.toml" {
		return true, "file.swarm-config", "Protected Swarm configuration (swarm.toml)"
	}
	if strings.Contains(normPath, "/.local/state/swarm/") &&
		(base == "token" || base == "node-token" || (strings.Contains(normPath, "/server/") && base == "node_tokens.json")) {
		return true, "file.swarm-token", "Protected Swarm authentication token"
	}
	if (strings.Contains(normPath, "/.bitcoin/wallets/") || (strings.Contains(normPath, "/.bitcoin/") && base == "wallet.dat")) ||
		strings.Contains(normPath, "/.electrum/wallets/") ||
		strings.Contains(normPath, "/.ethereum/keystore/") ||
		(strings.Contains(normPath, "/.config/solana/") && base == "id.json") ||
		(strings.Contains(normPath, "/.solana/") && base == "id.json") {
		return true, "file.crypto-wallet", "Protected cryptocurrency wallet or keystore file"
	}

	if sensitiveBasenameExact[base] {
		// Avoid flagging generic docs/code named "credentials" outside config dirs.
		if base == "credentials" && !strings.Contains(normPath, ".aws") && !strings.Contains(normPath, ".config") && !strings.Contains(normPath, ".docker") {
			return false, "", ""
		}
		return true, "file.sensitive", "Protected credential or secret file"
	}

	ext := strings.ToLower(filepath.Ext(base))
	if sensitiveExtensions[ext] {
		// Only exempt clearly public PEM certs when the name does NOT indicate key material.
		if ext == ".pem" {
			hasKeyHint := strings.Contains(base, "key") || strings.Contains(base, "priv") || strings.Contains(base, "secret")
			hasPubHint := strings.Contains(base, "ca-bundle") || strings.Contains(base, "cacert") ||
				strings.Contains(base, "fullchain") || strings.Contains(base, "chain") ||
				strings.HasSuffix(base, ".pub.pem") || base == "cert.pem" || base == "ca.pem"
			if hasPubHint && !hasKeyHint {
				return false, "", ""
			}
		}
		return true, "file.key-material", "Protected cryptographic key or keystore file"
	}

	for _, g := range extraGlobs {
		if ok, _ := filepath.Match(strings.ToLower(g), base); ok {
			return true, "file.custom-sensitive", "Protected file matched policy extra_sensitive_file_globs"
		}
	}
	return false, "", ""
}

// SensitiveGlobProbes derives canonical sample basenames for shell wildcard matching
// while excluding generic extensions (like *.txt) so ordinary `cat docs/*.txt` commands never false-positive.
func SensitiveGlobProbes() []string {
	probes := make([]string, 0, len(sensitiveBasenameExact)+len(sensitiveExtensions)+2)
	for base := range sensitiveBasenameExact {
		if strings.HasSuffix(base, ".txt") {
			continue
		}
		probes = append(probes, base)
	}
	probes = append(probes, ".env.local", ".env.production")
	for ext := range sensitiveExtensions {
		probes = append(probes, "secret"+ext)
	}
	return probes
}

// isKnownBinaryMagic returns true for genuine binary media/weight/executable formats
// where scanning random bytes is futile (not NUL-prefixed text smuggling or supported containers!).
func isKnownBinaryMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch {
	case bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return true // PNG
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		return true // JPEG
	case bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")):
		return true // GIF
	case bytes.HasPrefix(data, []byte("RIFF")) && len(data) >= 12 && bytes.Equal(data[8:12], []byte("WEBP")):
		return true // WebP
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		return true // ELF binary
	case bytes.HasPrefix(data, []byte("GGUF")):
		return true // GGUF weights
	case bytes.HasPrefix(data, []byte("PAR1")):
		return true // Parquet
	case bytes.HasPrefix(data, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return true // zstd
	case bytes.HasPrefix(data, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return true // xz
	case bytes.HasPrefix(data, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}):
		return true // 7z
	case len(data) >= 12 && bytes.Equal(data[4:8], []byte("ftyp")):
		return true // MP4/MOV/HEIF
	}
	return false
}

// decodeUTF16 detects UTF-16 LE/BE (via BOM or alternating-NUL ASCII heuristic) and decodes to UTF-8.
func decodeUTF16(data []byte) (string, bool) {
	if len(data) < 4 {
		return "", false
	}
	var le bool
	start := 0
	if data[0] == 0xff && data[1] == 0xfe {
		le = true
		start = 2
	} else if data[0] == 0xfe && data[1] == 0xff {
		le = false
		start = 2
	} else {
		// Heuristic: check first min(512, len) even bytes for alternating NUL pattern.
		n := len(data)
		if n > 512 {
			n = 512
		}
		n -= n % 2
		if n < 16 {
			return "", false
		}
		evenNulls, oddNulls, pairs := 0, 0, n/2
		for i := 0; i < n; i += 2 {
			if data[i] == 0 {
				evenNulls++
			}
			if data[i+1] == 0 {
				oddNulls++
			}
		}
		if oddNulls*10 >= pairs*7 && evenNulls*10 <= pairs*1 {
			le = true
		} else if evenNulls*10 >= pairs*7 && oddNulls*10 <= pairs*1 {
			le = false
		} else {
			return "", false
		}
	}

	raw := data[start:]
	if len(raw)%2 != 0 {
		raw = raw[:len(raw)-1]
	}
	u16 := make([]uint16, len(raw)/2)
	for i := 0; i < len(u16); i++ {
		if le {
			u16[i] = binary.LittleEndian.Uint16(raw[2*i : 2*i+2])
		} else {
			u16[i] = binary.BigEndian.Uint16(raw[2*i : 2*i+2])
		}
	}
	return string(utf16.Decode(u16)), true
}

// extractPrintableRuns extracts printable UTF-8/ASCII text runs separated by NUL/control bytes
// so NUL-prefixed smuggling (`\x00\x00token=ghp_...`) cannot hide secrets.
func extractPrintableRuns(data []byte) string {
	var b strings.Builder
	var cur []byte
	flush := func() {
		if len(cur) >= 6 {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.Write(cur)
		}
		cur = cur[:0]
	}
	for _, c := range data {
		if c == 0 {
			flush()
			continue
		}
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c != 0x7f) {
			cur = append(cur, c)
		} else {
			flush()
		}
	}
	flush()
	return b.String()
}

// PrepareScanText converts raw bytes into scannable UTF-8 text without allowing NUL-byte evasion.
// When treatAsText is true (hooks, stdin, commit/tag messages), NUL bytes are stripped rather than skipping.
func PrepareScanText(data []byte, treatAsText bool) (string, bool) {
	if len(data) == 0 {
		return "", false
	}
	if treatAsText {
		if bytes.IndexByte(data, 0) < 0 {
			return string(data), true
		}
		cleaned := bytes.ReplaceAll(data, []byte{0}, nil)
		return string(cleaned), len(cleaned) > 0
	}
	if s, ok := decodeUTF16(data); ok {
		return s, len(s) > 0
	}
	if isKnownBinaryMagic(data) {
		return "", false
	}
	if !IsBinaryContent(data) {
		return string(data), true
	}
	// Contains NUL byte(s) without known media/weight magic header: scan printable runs to prevent \x00 smuggling.
	runs := extractPrintableRuns(data)
	return runs, len(runs) > 0
}

// IsBinaryContent returns true if data contains a NUL byte in its initial 8 KiB.
func IsBinaryContent(data []byte) bool {
	n := len(data)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func normalizeUnicodeText(s string) string {
	if isPureASCII(s) {
		return s
	}
	return stripZeroWidth(norm.NFKC.String(s))
}

func stripZeroWidth(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u00ad':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// normalizePhoneText replaces Unicode dashes and non-breaking spaces with ASCII equivalents
// so rePhoneLike catches obfuscated phone numbers cleanly.
func normalizePhoneText(s string) string {
	s = stripZeroWidth(norm.NFKC.String(s))
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015', '\u2212':
			b.WriteByte('-')
		case '\u00a0', '\u2000', '\u2001', '\u2002', '\u2003', '\u2009', '\u202f':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func lineNumberAt(text string, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(text) {
		offset = len(text)
	}
	return strings.Count(text[:offset], "\n") + 1
}

func findLineMatching(text string, pred func(line string) bool) int {
	for i, line := range strings.Split(text, "\n") {
		if pred(line) {
			return i + 1
		}
	}
	return 1
}

func contextWindow(text string, start, end, radius int) string {
	s := start - radius
	if s < 0 {
		s = 0
	}
	e := end + radius
	if e > len(text) {
		e = len(text)
	}
	return text[s:e]
}

func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func mrzCharVal(c byte) int {
	switch {
	case c == '<':
		return 0
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return int(c-'A') + 10
	default:
		return -1
	}
}

func mrzCheckDigitValid(field string, check byte) bool {
	if check < '0' || check > '9' {
		return false
	}
	weights := [3]int{7, 3, 1}
	sum := 0
	for i := 0; i < len(field); i++ {
		v := mrzCharVal(field[i])
		if v < 0 {
			return false
		}
		sum += v * weights[i%3]
	}
	return (sum % 10) == int(check-'0')
}

func isValidICAO9303TD3(line1, line2 string) bool {
	if len(line1) != 44 || len(line2) != 44 {
		return false
	}
	if !reMRZLine1.MatchString(line1) || !reMRZLine2.MatchString(line2) {
		return false
	}
	// Verify check digits for passport number [0:9]/9, DOB [13:19]/19, and expiry [21:27]/27.
	return mrzCheckDigitValid(line2[0:9], line2[9]) &&
		mrzCheckDigitValid(line2[13:19], line2[19]) &&
		mrzCheckDigitValid(line2[21:27], line2[27])
}

func luhnValid(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func plausibleIssuer(digits string) bool {
	n := len(digits)
	switch {
	case strings.HasPrefix(digits, "4") && (n == 13 || n == 16 || n == 19):
		return true
	case n == 16 && ((digits[:2] >= "51" && digits[:2] <= "55") || (digits[:4] >= "2221" && digits[:4] <= "2720")):
		return true
	case n == 15 && (strings.HasPrefix(digits, "34") || strings.HasPrefix(digits, "37")):
		return true
	case n == 16 && (strings.HasPrefix(digits, "6011") || strings.HasPrefix(digits, "65") || (digits[:3] >= "644" && digits[:3] <= "649")):
		return true
	case n == 14 && (strings.HasPrefix(digits, "36") || strings.HasPrefix(digits, "38") || (digits[:3] >= "300" && digits[:3] <= "305")):
		return true
	case n == 16 && (digits[:4] >= "3528" && digits[:4] <= "3589"):
		return true
	default:
		return false
	}
}

func validIBAN(raw string) bool {
	s := strings.ToUpper(strings.ReplaceAll(raw, " ", ""))
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	var num strings.Builder
	for _, r := range rearranged {
		if r >= '0' && r <= '9' {
			num.WriteRune(r)
		} else if r >= 'A' && r <= 'Z' {
			v := int(r-'A') + 10
			num.WriteByte(byte('0' + v/10))
			num.WriteByte(byte('0' + v%10))
		} else {
			return false
		}
	}
	n, ok := new(big.Int).SetString(num.String(), 10)
	if !ok {
		return false
	}
	rem := new(big.Int).Mod(n, big.NewInt(97))
	return rem.Int64() == 1
}

func isLoopbackHost(hostPort string) bool {
	h := strings.ToLower(strings.TrimSpace(hostPort))
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if idx := strings.LastIndexByte(h, ':'); idx >= 0 {
		h = h[:idx]
	}
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func isLoopbackSameUserPass(hostPort, user, pw string) bool {
	return isLoopbackHost(hostPort) && user != "" && strings.EqualFold(strings.TrimSpace(user), strings.TrimSpace(pw))
}

var addressAbbrevMap = map[string]string{
	"street":    "st",
	"avenue":    "ave",
	"road":      "rd",
	"drive":     "dr",
	"lane":      "ln",
	"court":     "ct",
	"boulevard": "blvd",
	"terrace":   "ter",
	"place":     "pl",
	"circle":    "cir",
	"parkway":   "pkwy",
	"highway":   "hwy",
	"apartment": "apt",
	"suite":     "ste",
	"unit":      "apt",
}

// normalizeAddress strips commas/periods/hashes, normalizes Unicode/case/whitespace,
// and canonicalizes common street and unit abbreviations so formatting variations still match.
func normalizeAddress(s string) string {
	s = normalizeUnicodeText(s)
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch r {
		case ',', '.', ';':
			cleaned.WriteByte(' ')
		case '#':
			cleaned.WriteString(" apt ")
		default:
			if unicode.IsSpace(r) {
				cleaned.WriteByte(' ')
			} else {
				cleaned.WriteRune(r)
			}
		}
	}
	fields := strings.Fields(cleaned.String())
	for i, f := range fields {
		if repl, ok := addressAbbrevMap[f]; ok {
			fields[i] = repl
		}
	}
	return strings.Join(fields, " ")
}

func expandAddressNeedles(raw string) []string {
	full := normalizeAddress(raw)
	if len(full) < 6 {
		return nil
	}
	out := []string{full}
	// If the user configured a multi-part comma-separated address (including optional leading
	// unit like "Apt 5, 742 Evergreen Terrace, Springfield, IL 62704"), also index the first
	// street-number + street-name segment so partial mentions are caught too.
	if strings.Contains(raw, ",") {
		for _, part := range strings.Split(raw, ",") {
			core := normalizeAddress(part)
			if len(core) >= 6 && core != full && core[0] >= '0' && core[0] <= '9' && strings.Contains(core, " ") {
				out = append(out, core)
				break
			}
		}
	}
	return out
}

func isPlaceholderPassword(pw string) bool {
	low := strings.ToLower(strings.TrimSpace(pw))
	if strings.HasPrefix(low, "${") || strings.HasPrefix(low, "<") || strings.HasPrefix(low, "$") {
		return true
	}
	for _, p := range []string{"password", "passwd", "pass", "secret", "changeme", "example", "postgres", "root", "admin", "test", "dummy", "redacted", "xxxx"} {
		if low == p {
			return true
		}
	}
	return false
}

func normalizePhrase(s string) string {
	s = normalizeUnicodeText(s)
	var b strings.Builder
	prevSpace := true
	for _, r := range strings.ToLower(s) {
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func isTailscaleIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// CGNAT / Tailscale 100.64.0.0/10, excluding the RFC 6598 network CIDR base 100.64.0.0 itself.
	if ip4[0] == 100 && ip4[1] == 64 && ip4[2] == 0 && ip4[3] == 0 {
		return false
	}
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

func isTailscaleIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	// Tailscale IPv6 ULA prefix fd7a:115c:a1e0::/48, excluding the network base itself.
	if ip16[0] == 0xfd && ip16[1] == 0x7a && ip16[2] == 0x11 && ip16[3] == 0x5c && ip16[4] == 0xa1 && ip16[5] == 0xe0 {
		allZeroHost := true
		for i := 6; i < 16; i++ {
			if ip16[i] != 0 {
				allZeroHost = false
				break
			}
		}
		return !allZeroHost
	}
	return false
}

func isUnicodeWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) || r == '_'
}

// findWordMatch returns the byte offset of a Unicode-boundary-safe match, or -1.
// Both haystackLower and needleLower should be NFKC + zero-width normalized and lowercased.
func findWordMatch(haystackLower, needleLower string) int {
	if needleLower == "" {
		return -1
	}
	start := 0
	for {
		idx := strings.Index(haystackLower[start:], needleLower)
		if idx < 0 {
			return -1
		}
		pos := start + idx
		end := pos + len(needleLower)
		leftOK := true
		if pos > 0 {
			r, _ := utf8.DecodeLastRuneInString(haystackLower[:pos])
			leftOK = !isUnicodeWordRune(r)
		}
		rightOK := true
		if end < len(haystackLower) {
			r, _ := utf8.DecodeRuneInString(haystackLower[end:])
			rightOK = !isUnicodeWordRune(r)
		}
		if leftOK && rightOK {
			return pos
		}
		_, step := utf8.DecodeRuneInString(haystackLower[pos:])
		if step <= 0 {
			step = 1
		}
		start = pos + step
	}
}

// scanHardRules runs all deterministic rules independent of Betterleaks.
func isHexAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func scanHardRules(cfg *Config, text, location, commit string, profile Profile, strictPaths bool) []Finding {
	return scanHardRulesOpts(cfg, text, location, commit, profile, strictPaths, false)
}

func scanHardRulesOpts(cfg *Config, text, location, commit string, profile Profile, strictPaths bool, strictUngroupedPAN bool) []Finding {
	var out []Finding
	addAtLine := func(ruleID, category, desc string, action Action, line int, raw string) {
		out = append(out, Finding{
			RuleID:      ruleID,
			Category:    category,
			Description: desc,
			Action:      action,
			Profile:     profile,
			Location:    location,
			Line:        line,
			Commit:      commit,
			Fingerprint: FingerprintValue(ruleID, raw),
			Redacted:    RedactToken(category, raw),
			Source:      "rules",
		})
	}
	add := func(ruleID, category, desc string, action Action, offset int, raw string) {
		addAtLine(ruleID, category, desc, action, lineNumberAt(text, offset), raw)
	}

	// 1. Armored private key with real encoded body (all profiles -> block).
	// Require >= 40 base64 body characters after the header so regex/doc snippets never false-positive.
	for _, loc := range reArmoredKey.FindAllStringIndex(text, -1) {
		block := text[loc[0]:loc[1]]
		hdrEnd := strings.Index(block, "-----")
		if hdrEnd >= 0 {
			rest := block[hdrEnd+5:]
			if second := strings.Index(rest, "-----"); second >= 0 {
				body := rest[second+5:]
				b64Chars := 0
				for i := 0; i < len(body); i++ {
					c := body[i]
					if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
						b64Chars++
					}
				}
				if b64Chars < 40 {
					continue
				}
			}
		}
		add("secret.private-key-armored", "secret", "Armored private key block with encoded key payload", ActionBlock, loc[0], block)
	}

	// 2. Credential-bearing database/broker URIs (all profiles -> block).
	if strings.Contains(text, "://") {
		for _, m := range reDBURI.FindAllStringSubmatchIndex(text, -1) {
			user := text[m[2]:m[3]]
			pw := text[m[4]:m[5]]
			host := text[m[6]:m[7]]
			if isPlaceholderPassword(pw) || isLoopbackSameUserPass(host, user, pw) {
				continue
			}
			add("secret.db-uri-password", "secret", "Database or broker URI containing embedded password", ActionBlock, m[0], text[m[0]:m[1]])
		}
	}

	// 2b. 2FA authenticator otpauth:// URIs (all profiles -> block) and Wi-Fi QR credentials.
	if strings.Contains(text, "://") && strings.Contains(text, "?") && strings.Contains(text, "=") {
		for _, loc := range reOTPAuthURI.FindAllStringIndex(text, -1) {
			add("secret.otpauth-uri", "secret", "2FA authenticator URI containing embedded TOTP/HOTP secret", ActionBlock, loc[0], text[loc[0]:loc[1]])
		}
	}
	if strings.Contains(text, ";P:") || strings.Contains(text, ";p:") {
		for _, m := range reWiFiQR.FindAllStringSubmatchIndex(text, -1) {
			pw := strings.TrimSpace(text[m[2]:m[3]])
			if isPlaceholderPassword(pw) {
				continue
			}
			act := ActionBlock
			if profile == ProfileGitPrivate {
				act = ActionWarn
			}
			add("secret.wifi-qr", "secret", "Wi-Fi QR payload containing network password", act, m[0], text[m[0]:m[1]])
		}
	}

	// 2c. Structurally validated government ID formats: ICAO-9303 TD3 passport MRZ & AAMVA PDF417 barcode.
	{
		if strings.Contains(text, "<") {
			rawLines := strings.Split(text, "\n")
			for i := 0; i+1 < len(rawLines); i++ {
				if len(rawLines[i]) < 44 || !strings.Contains(rawLines[i], "<") {
					continue
				}
				l1 := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawLines[i]), " ", ""))
				l2 := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawLines[i+1]), " ", ""))
				if isValidICAO9303TD3(l1, l2) {
					act := ActionBlock
					if profile == ProfileGitPrivate {
						act = ActionWarn
					}
					addAtLine("pii.passport-mrz", "pii", "Checksum-validated ICAO-9303 passport machine-readable zone (MRZ)", act, i+1, l1+"\n"+l2)
				}
			}
		}
		if strings.Contains(text, "ANSI") && strings.Contains(text, "636") && reAAMVAHeader.MatchString(text) && len(reAAMVAField.FindAllStringIndex(text, 3)) >= 2 {
			act := ActionBlock
			if profile == ProfileGitPrivate {
				act = ActionWarn
			}
			addAtLine("pii.aamva-barcode", "pii", "AAMVA driver license / government ID PDF417 barcode payload", act, 1, text[:min(len(text), 120)])
		}
		// Contextual license-header rule is strictly advisory on OCR-extracted text until calibrated.
		if strings.HasSuffix(location, "::ocr") && reIDCardHeader.MatchString(text) && reIDCardCorrob.MatchString(text) {
			act := ActionWarn
			if profile == ProfilePublicStrict {
				act = ActionReview
			}
			loc := reIDCardHeader.FindStringIndex(text)
			ln := 1
			if loc != nil {
				ln = lineNumberAt(text, loc[0])
			}
			fp := FingerprintValue("pii.id-document-card", location)
			out = append(out, Finding{
				RuleID:      "pii.id-document-card",
				Category:    "pii-advisory",
				Description: "Government ID / driver license header detected in OCR text (advisory)",
				Action:      act,
				Profile:     profile,
				Location:    location,
				Line:        ln,
				Commit:      commit,
				Fingerprint: fp,
				Redacted:    "<ADVISORY:ID_CARD>",
				Advisory:    true,
				Source:      "rules",
			})
		}
	}

	// 3. Luhn-validated payment cards (all profiles -> block).
	for _, m := range reCardCandidate.FindAllStringSubmatchIndex(text, -1) {
		// Reject decimal fractions (0.4532...) and hex runs (a4532...).
		if m[2] > 0 && (text[m[2]-1] == '.' || isHexAlphaByte(text[m[2]-1])) {
			continue
		}
		if m[3] < len(text) && (text[m[3]] == '.' || isHexAlphaByte(text[m[3]])) {
			continue
		}
		raw := strings.TrimSpace(text[m[2]:m[3]])
		digits := digitsOnly(raw)
		if !plausibleIssuer(digits) || !luhnValid(digits) {
			continue
		}
		// Standard 4-4-4-4 / Amex 4-6-5 grouping always matches context-free.
		// Bare ungrouped 15/16-digit PANs match context-free on outbound network queries/URLs
		// (strictUngroupedPAN), while source-file/Git scans require card context to avoid numeric-table FPs.
		if !reCardGrouped.MatchString(raw) {
			allowBare := strictUngroupedPAN && (len(digits) == 15 || len(digits) == 16)
			if !allowBare {
				win := contextWindow(text, m[2], m[3], 120)
				if !reCardContext.MatchString(win) {
					continue
				}
			}
		}
		add("pii.payment-card", "pii", "Luhn-validated payment card number", ActionBlock, m[2], digits)
	}

	// 4. Contextual US SSN (all profiles -> block).
	if strings.Contains(text, "-") {
		for _, m := range reSSN.FindAllStringSubmatchIndex(text, -1) {
			area := text[m[2]:m[3]]
			group := text[m[4]:m[5]]
			serial := text[m[6]:m[7]]
			if area == "000" || area == "666" || strings.HasPrefix(area, "9") || group == "00" || serial == "0000" {
				continue
			}
			win := contextWindow(text, m[0], m[1], 120)
			if !reSSNContext.MatchString(win) {
				continue
			}
			add("pii.ssn-contextual", "pii", "Contextual US Social Security Number", ActionBlock, m[0], text[m[0]:m[1]])
		}
	}

	// 5. Validated IBAN (all profiles -> block).
	for _, m := range reIBAN.FindAllStringSubmatchIndex(text, -1) {
		raw := text[m[2]:m[3]]
		if !validIBAN(raw) {
			continue
		}
		if !strings.Contains(raw, " ") {
			win := contextWindow(text, m[2], m[3], 120)
			if !reIBANContext.MatchString(win) {
				continue
			}
		}
		add("pii.iban", "pii", "ISO-13616 validated IBAN", ActionBlock, m[2], strings.ReplaceAll(raw, " ", ""))
	}

	// 5b. Self-custody cryptocurrency keys, seed phrases, and addresses.
	scanCryptoRules(cfg, text, profile, add)

	// 6. Operator private canaries from pii-private.toml (mode 0600), resilient to zero-width chars & NFKC.
	cleanText := normalizeUnicodeText(text)
	lowerText := strings.ToLower(cleanText)

	for _, em := range cfg.Private.Emails {
		em = strings.ToLower(stripZeroWidth(norm.NFKC.String(strings.TrimSpace(em))))
		if len(em) < 5 {
			continue
		}
		if strings.Contains(lowerText, em) {
			ln := findLineMatching(text, func(line string) bool {
				return strings.Contains(strings.ToLower(stripZeroWidth(norm.NFKC.String(line))), em)
			})
			addAtLine("pii.private-email", "pii", "Configured private email address", ActionBlock, ln, em)
		}
	}
	for _, sec := range cfg.Private.CustomSecrets {
		secNorm := stripZeroWidth(norm.NFKC.String(strings.TrimSpace(sec)))
		if len(secNorm) < 4 {
			continue
		}
		if strings.Contains(cleanText, secNorm) {
			ln := findLineMatching(text, func(line string) bool {
				return strings.Contains(stripZeroWidth(norm.NFKC.String(line)), secNorm)
			})
			addAtLine("pii.custom-canary", "secret", "Configured private custom secret canary", ActionBlock, ln, secNorm)
		}
	}
	if len(cfg.Private.Phones) > 0 {
		targetPhones := make([]string, 0, len(cfg.Private.Phones))
		for _, p := range cfg.Private.Phones {
			d := digitsOnly(p)
			if len(d) >= 10 {
				targetPhones = append(targetPhones, d)
			}
		}
		if len(targetPhones) > 0 {
			phoneText := normalizePhoneText(text)
			for _, loc := range rePhoneLike.FindAllStringIndex(phoneText, -1) {
				cand := digitsOnly(phoneText[loc[0]:loc[1]])
				if len(cand) < 10 {
					continue
				}
				for _, tp := range targetPhones {
					if cand == tp || (len(cand) == len(tp)+1 && strings.HasSuffix(cand, tp)) || (len(tp) == len(cand)+1 && strings.HasSuffix(tp, cand)) {
						addAtLine("pii.private-phone", "pii", "Configured private phone number", ActionBlock, lineNumberAt(phoneText, loc[0]), tp)
						break
					}
				}
			}
		}
	}
	if len(cfg.Private.Addresses) > 0 {
		normDoc := normalizeAddress(text)
		for _, addr := range cfg.Private.Addresses {
			needles := expandAddressNeedles(addr)
			for _, na := range needles {
				if findWordMatch(normDoc, na) >= 0 {
					ln := findLineMatching(text, func(line string) bool {
						return findWordMatch(normalizeAddress(line), na) >= 0
					})
					addAtLine("pii.private-address", "pii", "Configured private street address", ActionBlock, ln, na)
					break
				}
			}
		}
	}
	if len(cfg.Private.Names) > 0 && (profile == ProfileCloudSession || profile == ProfilePublicStrict) {
		act := ActionWarn
		if profile == ProfilePublicStrict {
			act = ActionReview
		}
		for _, name := range cfg.Private.Names {
			nn := strings.ToLower(stripZeroWidth(norm.NFKC.String(strings.TrimSpace(name))))
			if len(nn) < 3 {
				continue
			}
			if findWordMatch(lowerText, nn) >= 0 {
				ln := findLineMatching(text, func(line string) bool {
					return findWordMatch(strings.ToLower(stripZeroWidth(norm.NFKC.String(line))), nn) >= 0
				})
				addAtLine("pii.private-name", "pii", "Configured personal name (advisory)", act, ln, nn)
			}
		}
	}

	// 6b. Whole-word banned words/phrases (single-pass line normalization, Unicode boundary-safe).
	privBanned := cfg.PrivateBannedWords
	if len(privBanned) == 0 && len(cfg.Private.BannedWords) > 0 {
		privBanned = normalizeBannedList(cfg.Private.BannedWords)
	}
	var polBanned []string
	if profile == ProfileCloudSession || profile == ProfilePublicStrict {
		polBanned = cfg.PolicyBannedWords
		if len(polBanned) == 0 && len(cfg.Policy.BannedWords) > 0 {
			polBanned = normalizeBannedList(cfg.Policy.BannedWords)
		}
	}
	if len(privBanned) > 0 || len(polBanned) > 0 {
		matchedPriv := make([]bool, len(privBanned))
		matchedPol := make([]bool, len(polBanned))
		remaining := len(privBanned) + len(polBanned)
		lines := strings.Split(text, "\n")
		for i, ln := range lines {
			if remaining == 0 {
				break
			}
			if strings.TrimSpace(ln) == "" {
				continue
			}
			normLn := normalizePhrase(ln)
			for pi, bw := range privBanned {
				if matchedPriv[pi] {
					continue
				}
				if findWordMatch(normLn, bw) >= 0 {
					matchedPriv[pi] = true
					remaining--
					addAtLine("pii.banned-word", "pii", "Configured private banned word", ActionBlock, i+1, bw)
				}
			}
			for qi, bw := range polBanned {
				if matchedPol[qi] {
					continue
				}
				if findWordMatch(normLn, bw) >= 0 {
					matchedPol[qi] = true
					remaining--
					addAtLine("policy.banned-word", "policy", "Configured policy banned word", ActionBlock, i+1, bw)
				}
			}
		}
	}

	// 7. Public-strict infrastructure & path privacy checks (never blocks private git).
	if profile == ProfilePublicStrict {
		// Tailscale MagicDNS (*.ts.net)
		for _, loc := range reTailscaleDNS.FindAllStringIndex(text, -1) {
			add("infra.tailscale-dns", "hostname", "Tailscale MagicDNS hostname in public output", ActionBlock, loc[0], text[loc[0]:loc[1]])
		}
		// Tailscale CGNAT IPv4 (100.64.0.0/10)
		for _, m := range reIPv4.FindAllStringSubmatchIndex(text, -1) {
			ipStr := text[m[2]:m[3]]
			if ip := net.ParseIP(ipStr); ip != nil && isTailscaleIP(ip) {
				add("infra.tailscale-ip", "ip", "Tailscale CGNAT IPv4 address in public output", ActionBlock, m[2], ipStr)
			}
		}
		// Tailscale ULA IPv6 (fd7a:115c:a1e0::/48)
		for _, m := range reIPv6.FindAllStringSubmatchIndex(text, -1) {
			ipStr := text[m[2]:m[3]]
			if ip := net.ParseIP(ipStr); ip != nil && isTailscaleIPv6(ip) {
				add("infra.tailscale-ipv6", "ip", "Tailscale ULA IPv6 address in public output", ActionBlock, m[2], strings.ToLower(ip.String()))
			}
		}
		// Internal hostnames (from policy.toml + os.Hostname() if enabled).
		for _, host := range cfg.Policy.InternalHostnames {
			h := strings.ToLower(strings.TrimSpace(host))
			if len(h) < 3 {
				continue
			}
			if idx := findWordMatch(lowerText, h); idx >= 0 {
				ln := findLineMatching(text, func(line string) bool {
					return findWordMatch(strings.ToLower(stripZeroWidth(norm.NFKC.String(line))), h) >= 0
				})
				addAtLine("infra.internal-hostname", "hostname", "Internal workstation hostname in public output", ActionBlock, ln, h)
			}
		}
		// User home paths (/home/<user> or /Users/<user>), skipping generic placeholder examples.
		currentUser := cfg.CurrentUser
		for _, loc := range reHomePath.FindAllStringIndex(text, -1) {
			matched := text[loc[0]:loc[1]]
			low := strings.ToLower(matched)
			if strings.HasPrefix(low, "/home/user") || strings.HasPrefix(low, "/users/user") ||
				strings.HasPrefix(low, "/home/<") || strings.HasPrefix(low, "/users/<") ||
				strings.HasPrefix(low, "/home/alice") || strings.HasPrefix(low, "/home/bob") ||
				strings.HasPrefix(low, "/home/example") || strings.HasPrefix(low, "/users/example") {
				continue
			}
			if strictPaths || (currentUser != "" && (strings.HasPrefix(low, "/home/"+currentUser) || strings.HasPrefix(low, "/users/"+currentUser))) {
				add("infra.home-path", "path", "Local user home path in public output", ActionBlock, loc[0], matched)
			}
		}
		// Under strictPaths (e.g. social publishing copy), also block configured AllowedInfraPaths.
		if strictPaths {
			for _, prefix := range cfg.Policy.AllowedInfraPaths {
				p := strings.TrimSpace(prefix)
				if len(p) < 2 {
					continue
				}
				if idx := strings.Index(text, p); idx >= 0 {
					add("infra.local-root-path", "path", "Local workstation path in public copy", ActionBlock, idx, p)
				}
			}
		}
	}

	return out
}
