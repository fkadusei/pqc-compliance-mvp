package cryptodb

import "testing"

func TestClassicalBaselineRules(t *testing.T) {
	database, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if database.Version != "1.4.0" {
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
		if asymmetric && (!rule.QuantumRisk || rule.Status != "RED") || !asymmetric && (rule.QuantumRisk || rule.Status != "GREEN") {
			t.Errorf("rule %q has an incorrect independent PQC status: %+v", ruleID, rule)
		}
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
