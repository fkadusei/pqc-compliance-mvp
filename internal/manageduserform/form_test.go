package manageduserform

import (
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestManagedUserFormContractIsBoundedAndPurposeSeparated(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	_, form, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	_, binding, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	record := Record{FormToken: form, FormBinding: binding, Intent: Intent{SchemaVersion: SchemaVersion,
		RequestID: "user-login-001", OrganizationID: "org-001", Kind: KindLogin,
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}}
	if err := ValidateRecord(record); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Record){
		"wrong form purpose":    func(value *Record) { value.FormToken = binding },
		"wrong binding purpose": func(value *Record) { value.FormBinding = form },
		"unknown kind":          func(value *Record) { value.Intent.Kind = "UNKNOWN" },
		"oversized ttl":         func(value *Record) { value.Intent.ExpiresAt = now.Add(MaximumTTL + time.Microsecond) },
		"local time":            func(value *Record) { value.Intent.RequestedAt = now.In(time.FixedZone("offset", 3600)) },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := record
			mutate(&candidate)
			if ValidateRecord(candidate) == nil {
				t.Fatal("invalid managed-user form accepted")
			}
		})
	}
}
