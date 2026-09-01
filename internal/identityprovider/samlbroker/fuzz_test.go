package samlbroker

import "testing"

func FuzzInspectSAMLXML(f *testing.F) {
	f.Add([]byte("<x/>"))
	f.Add([]byte("<!DOCTYPE x [<!ENTITY y SYSTEM 'file:///tmp/canary'>]><x>&y;</x>"))
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="response"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="assertion"/></samlp:Response>`))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 1<<20 {
			t.Skip()
		}
		_, _ = inspectXML(input)
	})
}
