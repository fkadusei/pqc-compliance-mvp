package execution

import "testing"

func TestJobFailureReportUsesClosedSafeVocabulary(t *testing.T) {
	valid := JobFailureReport{ReportID: "failure-001", JobID: "job-001", LeaseID: "lease-001", LeaseAttempt: 1,
		Stage: FailureStageScan, Code: FailureScan, Retryable: true}
	if err := ValidateJobFailureReport(valid); err != nil {
		t.Fatal(err)
	}
	runtimeLimit := valid
	runtimeLimit.Stage, runtimeLimit.Code = FailureStageResource, FailureRuntimeExceeded
	if err := ValidateJobFailureReport(runtimeLimit); err != nil {
		t.Fatal(err)
	}
	invalid := []JobFailureReport{
		{},
		func() JobFailureReport { value := valid; value.Stage = "RUN_SHELL"; return value }(),
		func() JobFailureReport { value := valid; value.Code = "PRIVATE KEY /customer/repo"; return value }(),
		func() JobFailureReport { value := valid; value.LeaseAttempt = 0; return value }(),
		func() JobFailureReport { value := valid; value.Code = FailureRuntimeExceeded; return value }(),
		func() JobFailureReport { value := valid; value.Stage = FailureStageResource; return value }(),
	}
	for _, report := range invalid {
		if ValidateJobFailureReport(report) == nil {
			t.Fatalf("invalid failure report accepted: %+v", report)
		}
	}
}

func TestDeadLetterStateIsTerminalAndOnlyReachableFromRunning(t *testing.T) {
	if !JobDeadLettered.Terminal() || !CanTransition(JobRunning, JobDeadLettered) || CanTransition(JobQueued, JobDeadLettered) {
		t.Fatal("dead-letter state transition contract changed")
	}
}
