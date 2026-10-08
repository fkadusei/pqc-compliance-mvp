package jsonbound

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FuzzValidate guards the shared job/lease pre-parser locally. It does not
// make dormant report-1.7 issuance available or qualify a production parser.
func FuzzValidate(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"job_id":"job-001","source_context_capability":{"report_schema_version":"1.7.0"}}`),
		[]byte(`{"job_id":"job-001","job_id":"job-001"}`),
		[]byte(`{"lease_id":"lease-001","signers":[{"key_id":"ml-001"}]}`),
		[]byte{'{', '"', 0xff, '"', ':', '1', '}'},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 64<<10 {
			return
		}
		if Validate(body, 64<<10, 16, 20000) != nil {
			return
		}
		var value any
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("accepted JSON could not be decoded: %v", err)
		}
	})
}
