package egress

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func testEncodeBase58Check(payload []byte) string {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	full := append(append([]byte(nil), payload...), h2[:4]...)
	val := new(big.Int).SetBytes(full)
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for val.Sign() > 0 {
		val.DivMod(val, base, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, b := range full {
		if b != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func testEncodeBech32(hrp string, witVer byte, prog []byte) string {
	data := []byte{witVer}
	acc := uint32(0)
	bits := 0
	for _, b := range prog {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			data = append(data, byte((acc>>uint(bits))&31))
		}
	}
	if bits > 0 {
		data = append(data, byte((acc<<uint(5-bits))&31))
	}
	hrpExp := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		hrpExp = append(hrpExp, hrp[i]>>5)
	}
	hrpExp = append(hrpExp, 0)
	for i := 0; i < len(hrp); i++ {
		hrpExp = append(hrpExp, hrp[i]&31)
	}
	constVal := uint32(1)
	if witVer > 0 {
		constVal = 0x2bc830a3
	}
	vals := append(append(hrpExp, data...), 0, 0, 0, 0, 0, 0)
	pm := bech32Polymod(vals) ^ constVal
	var chk [6]byte
	for i := 0; i < 6; i++ {
		chk[i] = byte((pm >> uint(5*(5-i))) & 31)
	}
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range append(data, chk[:]...) {
		sb.WriteByte(bech32Charset[d])
	}
	return sb.String()
}

func testBuildBIP39(entropy []byte) string {
	dict := loadBIP39Index()
	rev := make([]string, 2048)
	for w, idx := range dict {
		rev[idx] = w
	}
	h := sha256.Sum256(entropy)
	csBits := len(entropy) / 4
	totalBits := len(entropy)*8 + csBits
	full := append(append([]byte(nil), entropy...), h[0])
	nWords := totalBits / 11
	words := make([]string, nWords)
	for i := 0; i < nWords; i++ {
		var idx uint16
		for b := 0; b < 11; b++ {
			bitPos := i*11 + b
			if (full[bitPos/8]>>uint(7-(bitPos%8)))&1 != 0 {
				idx |= 1 << uint(10-b)
			}
		}
		words[i] = rev[idx]
	}
	return strings.Join(words, " ")
}

func makeExtKey(version uint32, isPriv bool) string {
	payload := make([]byte, 78)
	binary.BigEndian.PutUint32(payload[0:4], version)
	payload[4] = 3 // depth
	for i := 5; i < 45; i++ {
		payload[i] = byte(i + 17)
	}
	if isPriv {
		payload[45] = 0x00
		for i := 46; i < 78; i++ {
			payload[i] = byte(i * 7)
		}
	} else {
		payload[45] = 0x02
		for i := 46; i < 78; i++ {
			payload[i] = byte(i * 11)
		}
	}
	return testEncodeBase58Check(payload)
}

func flipLastChar(s string) string {
	b := []byte(s)
	if b[len(b)-1] == 'a' {
		b[len(b)-1] = 'b'
	} else {
		b[len(b)-1] = 'a'
	}
	return string(b)
}

func TestCryptoDetectorsPositiveAndNegative(t *testing.T) {
	cfg := testConfig(t)
	eng := NewEngine(cfg)

	xprv := makeExtKey(0x0488ADE4, true)
	xpub := makeExtKey(0x0488B21E, false)
	zprv := makeExtKey(0x04B2430C, true)
	zpub := makeExtKey(0x04B24746, false)

	wifPayload := make([]byte, 34)
	wifPayload[0] = 0x80
	for i := 1; i < 33; i++ {
		wifPayload[i] = byte(i * 13)
	}
	wifPayload[33] = 0x01
	wifKey := testEncodeBase58Check(wifPayload)

	p2pkhPayload := make([]byte, 21)
	p2pkhPayload[0] = 0x00
	for i := 1; i < 21; i++ {
		p2pkhPayload[i] = byte(i * 9)
	}
	btcLegacy := testEncodeBase58Check(p2pkhPayload)

	prog20 := make([]byte, 20)
	prog32 := make([]byte, 32)
	for i := range prog20 {
		prog20[i] = byte(i + 3)
	}
	for i := range prog32 {
		prog32[i] = byte(i + 5)
	}
	btcBech32 := testEncodeBech32("bc", 0, prog20)
	btcTaproot := testEncodeBech32("bc", 1, prog32)

	ent16 := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xf0, 0x0f}
	ent32 := append(append([]byte(nil), ent16...), 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01)
	seed12 := testBuildBIP39(ent16)
	seed24 := testBuildBIP39(ent32)

	// Real Ed25519 / Solana 64-byte JSON keypair vs random 64-byte JSON array.
	edSeed := make([]byte, 32)
	for i := range edSeed {
		edSeed[i] = byte(i*5 + 3)
	}
	edKey := ed25519.NewKeyFromSeed(edSeed)
	nums := make([]string, 64)
	badNums := make([]string, 64)
	for i := 0; i < 64; i++ {
		nums[i] = fmt.Sprintf("%d", edKey[i])
		badNums[i] = fmt.Sprintf("%d", (i*37+11)%256)
	}
	validSolana := "[" + strings.Join(nums, ",") + "]"
	invalidSolana := "[" + strings.Join(badNums, ",") + "]"

	evmHex := "a3f9c2817e4b60d25891c3e4f702819b6d4a5c8e9012f3456789abcd1234ef56"

	cases := []struct {
		name     string
		text     string
		profile  Profile
		wantRule string
		wantAct  Action
	}{
		{"xprv_valid", "master=" + xprv, ProfileCloudSession, "crypto.extended-private-key", ActionBlock},
		{"xprv_bad_checksum", "master=" + flipLastChar(xprv), ProfileCloudSession, "", ""},
		{"zprv_valid", "z=" + zprv, ProfileGitPrivate, "crypto.extended-private-key", ActionBlock},
		{"xpub_cloud_block", "watch=" + xpub, ProfileCloudSession, "crypto.extended-public-key", ActionBlock},
		{"xpub_git_private_warn", "watch=" + xpub, ProfileGitPrivate, "crypto.extended-public-key", ActionWarn},
		{"zpub_public_block", "watch=" + zpub, ProfilePublicStrict, "crypto.extended-public-key", ActionBlock},
		{"wif_valid", "wif=" + wifKey, ProfileGitPrivate, "crypto.btc-wif-key", ActionBlock},
		{"wif_bad_checksum", "wif=" + flipLastChar(wifKey), ProfileCloudSession, "", ""},
		{"btc_legacy_cloud_block", "pay to " + btcLegacy, ProfileCloudSession, "crypto.btc-address", ActionBlock},
		{"btc_legacy_git_private_warn", "pay to " + btcLegacy, ProfileGitPrivate, "crypto.btc-address", ActionWarn},
		{"btc_legacy_bad_checksum", "pay to " + flipLastChar(btcLegacy), ProfileCloudSession, "", ""},
		{"btc_bech32_valid", "send " + btcBech32, ProfilePublicStrict, "crypto.btc-address", ActionBlock},
		{"btc_taproot_valid", "taproot " + btcTaproot, ProfileCloudSession, "crypto.btc-address", ActionBlock},
		{"btc_bech32_mixed_case_invalid", "bad " + strings.ToUpper(btcBech32[:6]) + btcBech32[6:], ProfileCloudSession, "", ""},
		{"btc_bech32_bad_checksum", "bad " + flipLastChar(btcBech32), ProfileCloudSession, "", ""},
		{"bip39_24_unconditional", "notes: " + seed24, ProfileCloudSession, "crypto.bip39-mnemonic", ActionBlock},
		{"bip39_12_with_context", "wallet recovery phrase: " + seed12, ProfileCloudSession, "crypto.bip39-mnemonic", ActionBlock},
		{"bip39_12_standalone", seed12, ProfileCloudSession, "crypto.bip39-mnemonic", ActionBlock},
		{"bip39_12_json_array", `{"seed": ["` + strings.Join(strings.Fields(seed12), `", "`) + `"]}`, ProfileCloudSession, "crypto.bip39-mnemonic", ActionBlock},
		{"bip39_12_yaml_list", "wallet_mnemonic:\n- " + strings.Join(strings.Fields(seed12), "\n- "), ProfileCloudSession, "crypto.bip39-mnemonic", ActionBlock},
		{"bip39_12_prose_no_context", "Yesterday we discussed " + seed12 + " during lunch with friends.", ProfileCloudSession, "", ""},
		{"solana_ed25519_valid", "keypair=" + validSolana, ProfileGitPrivate, "crypto.solana-keypair", ActionBlock},
		{"solana_random_64_bytes_no_match", "weights=" + invalidSolana, ProfilePublicStrict, "", ""},
		{"evm_key_with_context", "ETH_PRIVATE_KEY=0x" + evmHex, ProfileCloudSession, "crypto.evm-private-key", ActionBlock},
		{"sha256_hash_no_context", "commit sha256 " + evmHex, ProfilePublicStrict, "", ""},
		{"sha256_after_privkey_filename_line", "private_key_path: /etc/app/key\nartifact_sha256: " + evmHex, ProfilePublicStrict, "", ""},
		{"sha256_digest_same_line_excluded", "private_key_sha256_digest=" + evmHex, ProfilePublicStrict, "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := eng.ScanContent(context.Background(), []byte(tc.text), "/tmp/repo", "probe.txt", "", ScanOptions{
				Profile:     tc.profile,
				RepoRoot:    "/tmp/repo",
				TreatAsText: true,
			})
			if err != nil {
				t.Fatalf("ScanContent error: %v", err)
			}
			var matched *Finding
			for i := range res.Findings {
				if res.Findings[i].RuleID == tc.wantRule {
					matched = &res.Findings[i]
					break
				}
			}
			if tc.wantRule == "" {
				for _, f := range res.Findings {
					if strings.HasPrefix(f.RuleID, "crypto.") {
						t.Fatalf("unexpected crypto finding: %+v", f)
					}
				}
				return
			}
			if matched == nil {
				t.Fatalf("expected rule %s, got findings=%+v", tc.wantRule, res.Findings)
			}
			if matched.Action != tc.wantAct {
				t.Fatalf("rule %s: got action %s want %s", tc.wantRule, matched.Action, tc.wantAct)
			}
		})
	}

	// Verify block_crypto_addresses = false explicitly detects and downgrades BTC address to ActionWarn.
	fVal := false
	cfg.Policy.BlockCryptoAddresses = &fVal
	resWarn, werr := eng.ScanContent(context.Background(), []byte("send "+btcBech32), "/tmp/repo", "probe.txt", "", ScanOptions{
		Profile:     ProfileCloudSession,
		TreatAsText: true,
	})
	if werr != nil {
		t.Fatalf("ScanContent error: %v", werr)
	}
	foundBTCWarn := false
	for _, f := range resWarn.Findings {
		if f.RuleID == "crypto.btc-address" {
			foundBTCWarn = true
			if f.Action != ActionWarn {
				t.Fatalf("expected warn when block_crypto_addresses=false, got %s", f.Action)
			}
		}
	}
	if !foundBTCWarn {
		t.Fatalf("expected crypto.btc-address finding when block_crypto_addresses=false, got %+v", resWarn.Findings)
	}

	// Wallet paths: targeted sensitive paths block; non-secret config paths allow.
	for _, p := range []string{"wallet.dat", ".bitcoin/wallet.dat", ".bitcoin/wallets/main.dat", ".electrum/wallets/default", ".ethereum/keystore/UTC--1", ".config/solana/id.json", "vault.keystore", "mnemonic.txt"} {
		if f := eng.ScanPathOnly("/repo", p, "", ProfileCloudSession); len(f) == 0 {
			t.Errorf("expected wallet path %q to block", p)
		}
	}
	for _, p := range []string{".bitcoin/bitcoin.conf", "seed.txt", "docs/wallet-guide.md"} {
		if f := eng.ScanPathOnly("/repo", p, "", ProfileCloudSession); len(f) > 0 {
			t.Errorf("expected benign path %q to allow, got %+v", p, f)
		}
	}
}

func TestUnicodeBannedWordsAndProfileMatrix(t *testing.T) {
	cfg := testConfig(t)
	cfg.Private.BannedWords = []string{"Phoenix", "caf", "Project   Titan"}
	cfg.Policy.BannedWords = []string{"Codename-Orion"}
	cfg.PrivateBannedWords = normalizeBannedList(cfg.Private.BannedWords)
	cfg.PolicyBannedWords = normalizeBannedList(cfg.Policy.BannedWords)
	eng := NewEngine(cfg)

	// Unicode boundary checks.
	mustMatch := []struct {
		text string
		line int
	}{
		{"Discuss Phoenix! tomorrow", 1},
		{"Ship project-phoenix now", 1},
		{"line1\nline2\nReview Project   Titan today", 3},
		{"Zero-width Phoe\u200bnix match", 1},
	}
	for _, tc := range mustMatch {
		res, err := eng.ScanContent(context.Background(), []byte(tc.text), "/repo", "doc.md", "", ScanOptions{
			Profile:     ProfileCloudSession,
			TreatAsText: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range res.Findings {
			if f.RuleID == "pii.banned-word" && f.Action == ActionBlock {
				found = true
				if f.Line != tc.line {
					t.Errorf("text %q: got line %d want %d", tc.text, f.Line, tc.line)
				}
			}
		}
		if !found {
			t.Errorf("expected pii.banned-word block for %q, got %+v", tc.text, res.Findings)
		}
		// Never echo raw banned word in serialized diagnostics.
		rawJSON, _ := json.Marshal(res)
		if strings.Contains(strings.ToLower(string(rawJSON)), "phoenix") || strings.Contains(strings.ToLower(string(rawJSON)), "titan") {
			t.Fatalf("serialized result leaked raw banned word: %s", string(rawJSON))
		}
	}

	// Must NOT match substrings, underscore continuations, Unicode accents, or across line breaks.
	mustNotMatch := []string{
		"Visit phoenixville soon",
		"variable phoenix_2026 = 1",
		"Drink at the café downtown",
		"Project\nTitan on separate lines",
	}
	for _, txt := range mustNotMatch {
		res, _ := eng.ScanContent(context.Background(), []byte(txt), "/repo", "doc.md", "", ScanOptions{
			Profile:     ProfileCloudSession,
			TreatAsText: true,
		})
		for _, f := range res.Findings {
			if f.RuleID == "pii.banned-word" {
				t.Errorf("unexpected pii.banned-word FP on %q: %+v", txt, f)
			}
		}
	}

	// Profile scoping: policy banned_words blocks cloud-session & public-strict, allows git-private.
	for _, prof := range []Profile{ProfileCloudSession, ProfilePublicStrict, ProfileGitPrivate} {
		res, _ := eng.ScanContent(context.Background(), []byte("Launch Codename-Orion today"), "/repo", "doc.md", "", ScanOptions{
			Profile:     prof,
			TreatAsText: true,
		})
		hasPol := false
		for _, f := range res.Findings {
			if f.RuleID == "policy.banned-word" && f.Action == ActionBlock {
				hasPol = true
			}
		}
		wantPol := prof != ProfileGitPrivate
		if hasPol != wantPol {
			t.Errorf("profile %s: policy.banned-word blocked=%v want %v", prof, hasPol, wantPol)
		}
	}
}
