package cryptodb

import "testing"

func TestJavaFactoryConfigurationIsStrict(t *testing.T) {
	base := "KeyGenerator.getInstance(<unresolved>); factory-observation"
	for _, fact := range []string{base + "; configured-key-size-bits=+512", base + "; configured-key-size-bits=65537", base + "; configured-key-size-bits=0512", base + "; configured-algorithm=SECRET-CANARY", base + "; configured-algorithm=AES; configured-algorithm=DES", base + "; configured-key-size-bits=256; configured-key-size-bits=512", base + "; configured-key-size-bits=256; unknown=secret", "OTHER; factory-observation; configured-key-size-bits=256"} {
		alg, bits := JavaFactoryConfiguration([]string{fact})
		if alg != "" || bits != 0 {
			t.Fatal("invalid metadata accepted")
		}
	}
	alg, bits := JavaFactoryConfiguration([]string{"KeyGenerator.getInstance(<configured>); factory-observation; configured-algorithm=AES; configured-key-size-bits=256"})
	if alg != "AES" || bits != 256 {
		t.Fatal("valid metadata rejected")
	}
	alg, bits = JavaFactoryConfiguration([]string{base + "; configured-algorithm=AES", base + "; configured-algorithm=DES"})
	if alg != "" || bits != 0 {
		t.Fatal("compound same-line metadata attributed")
	}
}
