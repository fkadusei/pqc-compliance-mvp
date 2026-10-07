package execution

import (
	"encoding/json"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/sourcecontext"
)

func TestReport17ContextCannotEnterExistingHostedResult(t *testing.T) {
	envelope := validResult()
	envelope.Report.SchemaVersion = "1.7.0"
	envelope.Report.Status = policy.Evaluate(envelope.Report.Findings, envelope.Report.Coverage, len(envelope.Report.Errors))
	assessment := policy.Overall(envelope.Report.Findings, envelope.Report.Coverage, len(envelope.Report.Errors))
	envelope.Report.Assessment = &assessment
	envelope.Report.Summary = map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	context, err := sourcecontext.BuildCandidate(envelope.Report)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Report.SourceContext = &context
	reportBody, err := json.Marshal(envelope.Report)
	if err != nil || report.ValidateJSON(reportBody) != nil {
		t.Fatal("receive-first report 1.7 contract was not independently valid")
	}
	if ValidateResult(envelope) == nil {
		t.Fatal("legacy result envelope admitted report 1.7 without governed capability")
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResult(body); err == nil {
		t.Fatal("legacy hosted result parser admitted report 1.7")
	}
}
