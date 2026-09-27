package execution

import (
	"encoding/json"
	"testing"
)

func TestPolicyReadRequestIsClosed(t *testing.T) {
	for _, s := range []string{
		`{"job_id":"job-1","lease_id":"lease-1","lease_attempt":1,"organization_id":"other"}`,
		`{"job_id":"job-1","job_id":"other","lease_id":"lease-1","lease_attempt":1}`,
		`{"Job_ID":"job-1","lease_id":"lease-1","lease_attempt":1}`,
		`{"job_id":"job-1","lease_id":"lease-1","lease_attempt":null}`,
		`{"job_id":"job-1","lease_id":"lease-1","lease_attempt":1} {}`,
	} {
		var r PolicyReadRequest
		if json.Unmarshal([]byte(s), &r) == nil {
			t.Fatal("ambiguous policy authority accepted")
		}
	}
	var r PolicyReadRequest
	if json.Unmarshal([]byte(`{"job_id":"job-1","lease_id":"lease-1","lease_attempt":1}`), &r) != nil {
		t.Fatal("valid request rejected")
	}
}
