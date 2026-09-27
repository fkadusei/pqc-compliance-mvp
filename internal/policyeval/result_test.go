package policyeval

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestResultDoesNotCopyRawReportContent(t *testing.T) {
	r := fixture()
	r.Report.Findings[0].Evidence = "REPORT_CONTENT_CANARY"
	r.Report.Findings[0].Location.File = "PRIVATE_LOCATION_CANARY"
	out, err := Evaluate(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	body, err := MarshalResult(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"REPORT_CONTENT_CANARY", "PRIVATE_LOCATION_CANARY"} {
		if bytes.Contains(body, []byte(v)) {
			t.Fatal("raw report content projected")
		}
	}
	doc, err := os.ReadFile("../../docs/schema/policy-evaluation.schema.json")
	if err != nil || !bytes.Equal(doc, resultSchema) {
		t.Fatal("output schema documentation drift")
	}
}
