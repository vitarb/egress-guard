package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// FingerprintValue returns a stable 16-hex-char SHA-256 prefix over ruleID and raw value.
// It survives redaction and never reveals the original bytes.
func FingerprintValue(ruleID, raw string) string {
	h := sha256.New()
	h.Write([]byte(ruleID))
	h.Write([]byte{0})
	h.Write([]byte(raw))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// RedactToken replaces a matched secret or PII value with a safe non-leaking placeholder.
// It never prints trailing characters or enough prefix to reconstruct sensitive material.
func RedactToken(category, raw string) string {
	n := len(raw)
	if n == 0 {
		return "<REDACTED>"
	}
	switch category {
	case "path", "hostname", "ip":
		// Still redact user/host specifics so diagnostics don't echo private data.
		return fmt.Sprintf("<REDACTED:%s:%dB>", strings.ToUpper(category), n)
	case "sensitive-file":
		return fmt.Sprintf("<SENSITIVE_FILE:%dB>", n)
	default:
		return fmt.Sprintf("<REDACTED:%s:%dB>", strings.ToUpper(category), n)
	}
}
