package cryptodb

import "testing"

func TestAESConstructionRulesDoNotInventModeOrAlgorithm(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range db.Rules {
		switch r.ID {
		case "aes-gcm":
			if r.Matches("aes.NewCipher(key)") || r.Matches("cipher.NewGCMWithTagSize(block,16)") {
				t.Fatal("constructor incorrectly proves AES-GCM")
			}
		case "aes-block", "gcm-block":
			if r.Status != "GRAY" || r.QuantumRisk {
				t.Fatal("unresolved constructor is not review-only")
			}
		}
	}
}

func TestClassicalBaselineRules(t *testing.T) {
	database, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if database.Version != "1.16.0" {
		t.Fatalf("CryptoDB version = %q", database.Version)
	}
	tests := map[string]string{
		"dsa":            "KeyPairGenerator.getInstance(\"DSA\")",
		"diffie-hellman": "DH.generateParameters(1024)",
		"aes-cbc":        "Cipher.getInstance(\"AES/CBC/PKCS5Padding\")",
		"aes-ecb":        "Cipher.getInstance(\"AES/ECB/NoPadding\")",
		"triple-des":     "DES.newTripleDESCipher(key)",
		"des":            "DES.newCipher(key)",
		"rc4":            "ARC4.new(key)",
		"md5":            "hashlib.md5(payload)",
		"sha1":           "sha1.New()",
		"legacy-tls":     "MinVersion: tls.VersionTLS10",
		"hmac":           "hmac.New(sha256.New, key)",
		"pbkdf2":         "pbkdf2.Key(password, salt, 100000, 32, sha256.New)",
		"insecure-rng":   "token := math/rand.Int63()",
		"static-nonce":   "ciphertext := gcm.Seal(nil, make([]byte, 12), plaintext, nil)",
	}
	rules := map[string]Rule{}
	for _, rule := range database.Rules {
		if _, duplicate := rules[rule.ID]; duplicate {
			t.Fatalf("duplicate rule ID %q", rule.ID)
		}
		rules[rule.ID] = rule
	}
	for ruleID, input := range tests {
		rule, ok := rules[ruleID]
		if !ok || !rule.Matches(input) {
			t.Errorf("rule %q did not match %q", ruleID, input)
		}
		asymmetric := ruleID == "dsa" || ruleID == "diffie-hellman"
		if asymmetric && (!rule.QuantumRisk || rule.Status != "RED") || !asymmetric && (rule.QuantumRisk || rule.Status != "GRAY") {
			t.Errorf("rule %q has an incorrect independent PQC status: %+v", ruleID, rule)
		}
	}
}

func TestContextConstrainedRulesRejectUnrelatedUse(t *testing.T) {
	database, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]Rule{}
	for _, rule := range database.Rules {
		rules[rule.ID] = rule
	}
	for _, test := range []struct {
		ruleID string
		input  string
	}{
		{"insecure-rng", "simulationValue := math/rand.Int63()"},
		{"static-nonce", "buffer := make([]byte, 12)"},
	} {
		if rules[test.ruleID].Matches(test.input) {
			t.Errorf("context-constrained rule %q matched unrelated input %q", test.ruleID, test.input)
		}
	}
}

func TestHMACTokenDoesNotSplitPBKDF2Identifier(t *testing.T) {
	database, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var hmac Rule
	for _, rule := range database.Rules {
		if rule.ID == "hmac" {
			hmac = rule
			break
		}
	}
	if !hmac.Matches("tag := HMAC(message)") {
		t.Fatal("standalone HMAC call was not detected")
	}
	if hmac.Matches(`hashlib.pbkdf2_hmac("sha256", password, salt, rounds)`) {
		t.Fatal("PBKDF2 internal HMAC identifier became a duplicate HMAC finding")
	}
	if hmac.Matches(`import "crypto/hmac"`) {
		t.Fatal("HMAC import became an active operation finding")
	}
	if hmac.Matches(`hmac.compare_digest(expected, actual)`) {
		t.Fatal("constant-time digest comparison became an HMAC generation finding")
	}
}

func TestLegacyTLSRuleUsesIdentifierBoundaries(t *testing.T) {
	database, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var legacy Rule
	for _, rule := range database.Rules {
		if rule.ID == "legacy-tls" {
			legacy = rule
			break
		}
	}
	for _, input := range []string{"ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1)", "ssl.PROTOCOL_TLSv1_1", "tls.VersionTLS10"} {
		if !legacy.Matches(input) {
			t.Errorf("legacy TLS rule did not match %q", input)
		}
	}
	for _, input := range []string{"ssl.PROTOCOL_TLSv1_2", "ssl.PROTOCOL_TLSv1_3", "tls.VersionTLS12", "tls.VersionTLS13"} {
		if legacy.Matches(input) {
			t.Errorf("current TLS constant was classified as legacy: %q", input)
		}
	}
}
