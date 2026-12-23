package egress

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	// Base58Check candidates: extended keys (xprv/xpub/yprv/ypub/zprv/zpub/tprv/tpub/etc.),
	// WIF keys (5/K/L/9/c), and legacy/P2SH Bitcoin addresses (1.../3...).
	reExtKeyCand = regexp.MustCompile(`\b(?:[xyzYZtuv](?:prv|pub))[1-9A-HJ-NP-Za-km-z]{95,115}\b`)
	reWIFCand    = regexp.MustCompile(`\b(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51}|9[1-9A-HJ-NP-Za-km-z]{50}|c[1-9A-HJ-NP-Za-km-z]{51})\b`)
	reBTCLegacy  = regexp.MustCompile(`\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b`)
	reBTCBech32  = regexp.MustCompile(`\b(?:bc1|BC1)[0-9A-Za-z]{25,87}\b`)

	// Contextual EVM 64-hex private key (same-line assignment/field context; excludes digest/hash fields).
	reHex64        = regexp.MustCompile(`\b(?:0x)?([0-9a-fA-F]{64})\b`)
	reEVMKeyCtx    = regexp.MustCompile(`(?i)(?:private[_-]?key|priv[_-]?key|eth[_-]?private|wallet[_-]?key|signer[_-]?key|deployer[_-]?key|signing[_-]?key)`)
	reDigestCtx    = regexp.MustCompile(`(?i)(?:sha[-_]?256|sha[-_]?512|sha[-_]?1|md5|blake2|digest|checksum|fingerprint|commit|etag|integrity|hash)`)
	reBIP39Context = regexp.MustCompile(`(?i)\b(?:seed|mnemonic|recovery|phrase|wallet|bip39|bip-39|passphrase|backup|vault|ledger|trezor|metamask|phantom|electrum|bitcoin|ethereum|solana|crypto)\b`)

	// Solana / Ed25519 64-byte JSON integer array candidate: [b0, b1, ..., b63]
	reJSONByteArray64 = regexp.MustCompile(`\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]`)
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58DecodeMap = func() [256]int8 {
	var m [256]int8
	for i := range m {
		m[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		m[base58Alphabet[i]] = int8(i)
	}
	return m
}()

// decodeBase58Check decodes a Base58Check string and verifies its 4-byte SHA-256d checksum.
// Returns the decoded payload (without the 4-byte checksum) and true if valid.
func decodeBase58Check(s string) ([]byte, bool) {
	if len(s) < 6 {
		return nil, false
	}
	val := big.NewInt(0)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		d := base58DecodeMap[s[i]]
		if d < 0 {
			return nil, false
		}
		val.Mul(val, base)
		val.Add(val, big.NewInt(int64(d)))
	}
	decoded := val.Bytes()
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == '1' {
		leadingZeros++
	}
	full := make([]byte, leadingZeros+len(decoded))
	copy(full[leadingZeros:], decoded)
	if len(full) < 5 {
		return nil, false
	}
	payload := full[:len(full)-4]
	check := full[len(full)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	if !bytes.Equal(check, h2[:4]) {
		return nil, false
	}
	return payload, true
}

// SLIP-0132 / BIP-0032 extended key version bytes (true = private, false = public).
var extKeyVersions = map[uint32]bool{
	0x0488ADE4: true,  // xprv (mainnet BIP44)
	0x0488B21E: false, // xpub
	0x049D7878: true,  // yprv (mainnet BIP49)
	0x049D7CB2: false, // ypub
	0x04B2430C: true,  // zprv (mainnet BIP84)
	0x04B24746: false, // zpub
	0x0295B005: true,  // Yprv (mainnet P2WSH-in-P2SH)
	0x0295B43F: false, // Ypub
	0x02AA7A99: true,  // Zprv (mainnet P2WSH)
	0x02AA7ED3: false, // Zpub
	0x04358394: true,  // tprv (testnet)
	0x043587CF: false, // tpub
	0x044A4E28: true,  // uprv (testnet BIP49)
	0x044A5262: false, // upub
	0x045F18BC: true,  // vprv (testnet BIP84)
	0x045F1CF6: false, // vpub
}

// validateExtendedKey verifies Base58Check, 78-byte BIP-32 length, SLIP-132 version bytes,
// and key-data prefix byte (0x00 for private keys, 0x02/0x03 for compressed public keys).
func validateExtendedKey(s string) (valid bool, isPriv bool) {
	payload, ok := decodeBase58Check(s)
	if !ok || len(payload) != 78 {
		return false, false
	}
	ver := binary.BigEndian.Uint32(payload[0:4])
	priv, known := extKeyVersions[ver]
	if !known {
		return false, false
	}
	keyPrefix := payload[45]
	if priv {
		if keyPrefix != 0x00 {
			return false, false
		}
		// Reject all-zero secret key
		allZero := true
		for _, b := range payload[46:78] {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return false, false
		}
		return true, true
	}
	if keyPrefix != 0x02 && keyPrefix != 0x03 {
		return false, false
	}
	return true, false
}

func validateBTCWIF(s string) bool {
	payload, ok := decodeBase58Check(s)
	if !ok {
		return false
	}
	if payload[0] != 0x80 && payload[0] != 0xEF {
		return false
	}
	if len(payload) == 33 {
		return true
	}
	if len(payload) == 34 && payload[33] == 0x01 {
		return true
	}
	return false
}

func validateBTCLegacyAddress(s string) bool {
	payload, ok := decodeBase58Check(s)
	if !ok || len(payload) != 21 {
		return false
	}
	return payload[0] == 0x00 || payload[0] == 0x05
}

// Bech32 / Bech32m validator per BIP-173 and BIP-350 (mainnet "bc" SegWit v0 & Taproot v1).
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Map = func() [256]int8 {
	var m [256]int8
	for i := range m {
		m[i] = -1
	}
	for i := 0; i < len(bech32Charset); i++ {
		m[bech32Charset[i]] = int8(i)
	}
	return m
}()

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 != 0 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func validateBTCBech32Address(s string) bool {
	if len(s) < 14 || len(s) > 90 {
		return false
	}
	// BIP-173 forbids mixed case.
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			hasLower = true
		} else if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return false
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "bc1") {
		return false
	}
	dataPart := low[3:]
	if len(dataPart) < 7 {
		return false
	}
	data := make([]byte, len(dataPart))
	for i := 0; i < len(dataPart); i++ {
		v := bech32Map[dataPart[i]]
		if v < 0 {
			return false
		}
		data[i] = byte(v)
	}
	// HRP "bc" expanded: ['b'>>5, 'c'>>5, 0, 'b'&31, 'c'&31]
	hrpExp := []byte{'b' >> 5, 'c' >> 5, 0, 'b' & 31, 'c' & 31}
	pm := bech32Polymod(append(hrpExp, data...))
	witVer := data[0]
	if witVer == 0 {
		if pm != 1 { // BIP-173 Bech32
			return false
		}
	} else if witVer >= 1 && witVer <= 16 {
		if pm != 0x2bc830a3 { // BIP-350 Bech32m
			return false
		}
	} else {
		return false
	}
	// Convert 5-bit payload (excluding witness version and 6-byte checksum) to 8-bit program with strict padding check.
	payload5 := data[1 : len(data)-6]
	acc := uint32(0)
	bits := 0
	progLen := 0
	for _, v := range payload5 {
		acc = (acc << 5) | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			progLen++
		}
	}
	if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
		return false
	}
	if progLen < 2 || progLen > 40 {
		return false
	}
	if witVer == 0 && progLen != 20 && progLen != 32 {
		return false
	}
	if witVer == 1 && progLen != 32 {
		return false
	}
	return true
}

// verifyBIP39Checksum verifies the exact BIP-39 SHA-256 entropy checksum for 12/15/18/21/24 word indices.
func verifyBIP39Checksum(indices []uint16) bool {
	n := len(indices)
	if n != 12 && n != 15 && n != 18 && n != 21 && n != 24 {
		return false
	}
	totalBits := n * 11
	csBits := totalBits / 33
	entBits := totalBits - csBits
	entBytes := entBits / 8

	buf := make([]byte, (totalBits+7)/8)
	bitPos := 0
	for _, idx := range indices {
		for b := 10; b >= 0; b-- {
			if (idx>>uint(b))&1 != 0 {
				buf[bitPos/8] |= 1 << uint(7-(bitPos%8))
			}
			bitPos++
		}
	}
	hash := sha256.Sum256(buf[:entBytes])
	mask := byte(0xff) << uint(8-csBits)
	expectedCS := hash[0] & mask
	actualCS := buf[entBytes] & mask
	return expectedCS == actualCS
}

type wordTok struct {
	word  string
	start int
	end   int
	idx   uint16
}

// scanBIP39 scans text in O(1) bounded memory (rolling window of at most 24 consecutive
// BIP-39 dictionary words) so large CSVs/logs never accumulate unbounded token slices.
func scanBIP39(text string, add func(ruleID, category, desc string, action Action, offset int, raw string)) {
	dict := loadBIP39Index()
	if len(dict) != 2048 {
		return
	}

	var run []wordTok // bounded to <= 24 consecutive dictionary words
	segHasNonDict := false
	segWordCount := 0

	emitRun := func() {
		defer func() {
			run = run[:0]
		}()
		if len(run) < 12 {
			return
		}
		used := make([]bool, len(run))
		for _, winLen := range []int{24, 21, 18, 15, 12} {
			if len(run) < winLen {
				continue
			}
			for i := 0; i <= len(run)-winLen; i++ {
				if used[i] {
					continue
				}
				overlap := false
				indices := make([]uint16, winLen)
				for j := 0; j < winLen; j++ {
					if used[i+j] {
						overlap = true
						break
					}
					indices[j] = run[i+j].idx
				}
				if overlap || !verifyBIP39Checksum(indices) {
					continue
				}
				startOff := run[i].start
				endOff := run[i+winLen-1].end
				if winLen <= 15 {
					standalone := !segHasNonDict && segWordCount == winLen && i == 0 && len(run) == winLen
					win := contextWindow(text, startOff, endOff, 160)
					if !standalone && !reBIP39Context.MatchString(win) {
						continue
					}
				}
				for j := 0; j < winLen; j++ {
					used[i+j] = true
				}
				rawWords := make([]string, winLen)
				for j := 0; j < winLen; j++ {
					rawWords[j] = run[i+j].word
				}
				add("crypto.bip39-mnemonic", "secret", "Checksum-validated BIP-39 seed phrase", ActionBlock, startOff, strings.Join(rawWords, " "))
			}
		}
	}

	resetSeg := func() {
		emitRun()
		segHasNonDict = false
		segWordCount = 0
	}

	i := 0
	n := len(text)
	for i < n {
		c := text[i]
		if c == '\n' {
			if i+1 < n && text[i+1] == '\n' {
				resetSeg()
			}
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == ',' || c == ';' || c == '"' || c == '\'' || c == '[' || c == ']' {
			i++
			continue
		}
		// Allow YAML list markers ("- word") between mnemonic lines without resetting the run.
		if c == '-' && (i+1 < n && (text[i+1] == ' ' || text[i+1] == '\t')) {
			i++
			continue
		}
		if c >= '0' && c <= '9' {
			j := i
			for j < n && text[j] >= '0' && text[j] <= '9' {
				j++
			}
			if j < n && (text[j] == '.' || text[j] == ')') && (j+1 == n || text[j+1] == ' ' || text[j+1] == '\t') {
				i = j + 1
				continue
			}
			resetSeg()
			i = j
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			j := i
			for j < n && ((text[j] >= 'a' && text[j] <= 'z') || (text[j] >= 'A' && text[j] <= 'Z')) {
				j++
			}
			if j < n && (text[j] == '_' || text[j] == '-' || (text[j] >= '0' && text[j] <= '9')) {
				resetSeg()
				for j < n && (unicode.IsLetter(rune(text[j])) || unicode.IsDigit(rune(text[j])) || text[j] == '_' || text[j] == '-') {
					j++
				}
				i = j
				continue
			}
			segWordCount++
			w := strings.ToLower(text[i:j])
			if idx, ok := dict[w]; ok {
				if len(run) == 24 {
					emitRun()
				}
				run = append(run, wordTok{word: w, start: i, end: j, idx: idx})
			} else {
				segHasNonDict = true
				emitRun()
			}
			i = j
			continue
		}
		resetSeg()
		i++
	}
	resetSeg()
}

func isTrivialHex(h string) bool {
	low := strings.ToLower(h)
	if strings.Contains(low, "deadbeef") || strings.Contains(low, "cafebabe") || strings.Contains(low, "0123456789abcdef") {
		return true
	}
	var seen [16]bool
	uniq := 0
	for i := 0; i < len(low); i++ {
		c := low[i]
		var idx int
		if c >= '0' && c <= '9' {
			idx = int(c - '0')
		} else if c >= 'a' && c <= 'f' {
			idx = int(c-'a') + 10
		} else {
			continue
		}
		if !seen[idx] {
			seen[idx] = true
			uniq++
		}
	}
	return uniq < 6
}

// validateEd25519KeypairJSON verifies a 64-byte JSON integer array is a mathematically valid
// Ed25519 private+public keypair (as used by Solana CLI id.json).
func validateEd25519KeypairJSON(raw string) ([]byte, bool) {
	inner := strings.TrimSpace(raw)
	if len(inner) < 2 || inner[0] != '[' || inner[len(inner)-1] != ']' {
		return nil, false
	}
	parts := strings.Split(inner[1:len(inner)-1], ",")
	if len(parts) != 64 {
		return nil, false
	}
	buf := make([]byte, 64)
	for i, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || v < 0 || v > 255 {
			return nil, false
		}
		buf[i] = byte(v)
	}
	derived := ed25519.NewKeyFromSeed(buf[:32])
	if !bytes.Equal(derived[32:], buf[32:]) {
		return nil, false
	}
	return buf, true
}

func scanCryptoRules(cfg *Config, text string, profile Profile, add func(ruleID, category, desc string, action Action, offset int, raw string)) {
	// 1. SLIP-132 / BIP-32 extended private and public keys.
	if strings.Contains(text, "prv") || strings.Contains(text, "pub") {
		for _, loc := range reExtKeyCand.FindAllStringIndex(text, -1) {
			cand := text[loc[0]:loc[1]]
			valid, isPriv := validateExtendedKey(cand)
			if !valid {
				continue
			}
			if isPriv {
				add("crypto.extended-private-key", "secret", "BIP-32/SLIP-132 extended private key", ActionBlock, loc[0], cand)
			} else {
				act := ActionBlock
				if profile == ProfileGitPrivate {
					act = ActionWarn
				}
				add("crypto.extended-public-key", "pii", "BIP-32/SLIP-132 extended public key (wallet privacy)", act, loc[0], cand)
			}
		}
	}

	// 2. Bitcoin WIF private keys.
	for _, loc := range reWIFCand.FindAllStringIndex(text, -1) {
		cand := text[loc[0]:loc[1]]
		if validateBTCWIF(cand) {
			add("crypto.btc-wif-key", "secret", "Bitcoin WIF private key", ActionBlock, loc[0], cand)
		}
	}

	// 3. Checksum-validated mainnet Bitcoin addresses (Base58Check 1.../3... and Bech32/Bech32m bc1q/bc1p).
	addrAction := ActionWarn
	if cfg.BlockCryptoAddressesEnabled() && (profile == ProfileCloudSession || profile == ProfilePublicStrict) {
		addrAction = ActionBlock
	}
	if strings.Contains(text, "bc1") || strings.Contains(text, "BC1") {
		for _, loc := range reBTCBech32.FindAllStringIndex(text, -1) {
			cand := text[loc[0]:loc[1]]
			if validateBTCBech32Address(cand) {
				add("crypto.btc-address", "pii", "Bitcoin SegWit/Taproot address", addrAction, loc[0], strings.ToLower(cand))
			}
		}
	}
	for _, loc := range reBTCLegacy.FindAllStringIndex(text, -1) {
		cand := text[loc[0]:loc[1]]
		if validateBTCLegacyAddress(cand) {
			add("crypto.btc-address", "pii", "Bitcoin Base58Check address", addrAction, loc[0], cand)
		}
	}

	// 4. Checksum-validated BIP-39 English seed phrases.
	scanBIP39(text, add)

	// 5. Mathematically verified Ed25519 / Solana 64-byte JSON keypairs.
	if strings.Contains(text, "[") {
		for _, loc := range reJSONByteArray64.FindAllStringIndex(text, -1) {
			raw := text[loc[0]:loc[1]]
			if _, ok := validateEd25519KeypairJSON(raw); ok {
				add("crypto.solana-keypair", "secret", "Verified Ed25519/Solana 64-byte private keypair", ActionBlock, loc[0], raw)
			}
		}
	}

	// 6. Contextual EVM 64-hex private keys: restrict context to the same line and exclude digest/hash fields.
	for _, m := range reHex64.FindAllStringSubmatchIndex(text, -1) {
		hexBody := text[m[2]:m[3]]
		if isTrivialHex(hexBody) {
			continue
		}
		lineStart := strings.LastIndexByte(text[:m[0]], '\n') + 1
		lineEnd := len(text)
		if nl := strings.IndexByte(text[m[1]:], '\n'); nl >= 0 {
			lineEnd = m[1] + nl
		}
		sameLine := text[lineStart:lineEnd]
		prefix := text[lineStart:m[0]]
		if reDigestCtx.MatchString(prefix) {
			continue
		}
		if !reEVMKeyCtx.MatchString(sameLine) {
			continue
		}
		add("crypto.evm-private-key", "secret", "Contextual 64-hex private key", ActionBlock, m[0], strings.ToLower(hexBody))
	}
}
