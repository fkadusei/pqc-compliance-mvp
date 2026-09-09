package webaccess

import (
	"strings"
	"testing"
	"time"
)

func TestRouteBoundLoginFormRequiresExactCompleteProviderAuthority(t *testing.T) {
	now := time.Date(2026, 9, 9, 12, 0, 0, 0, time.UTC)
	_, form, _ := IssueCorrelation(PurposeLocalForm)
	_, binding, _ := IssueCorrelation(PurposeLoginBinding)
	intent := LocalFormIntent{SchemaVersion: SchemaVersion, ProviderID: "corporate-ldap", RequestID: "directory-form",
		Kind: LocalFormLogin, ReturnRouteID: "directory-return", FormToken: form, LoginBinding: binding,
		ExpectedProviderVersion: 3, ExpectedBindingVersion: 2,
		ExpectedConfigurationDigest: "sha3-384:" + strings.Repeat("a", 96), RequestedAt: now, ExpiresAt: now.Add(time.Minute)}
	if ValidateLocalFormIntent(intent) != nil {
		t.Fatal("valid route-bound form rejected")
	}
	for name, mutate := range map[string]func(*LocalFormIntent){
		"provider version": func(value *LocalFormIntent) { value.ExpectedProviderVersion = 0 },
		"binding version":  func(value *LocalFormIntent) { value.ExpectedBindingVersion = 0 },
		"digest":           func(value *LocalFormIntent) { value.ExpectedConfigurationDigest = "sha256:" + strings.Repeat("a", 64) },
		"wrong kind":       func(value *LocalFormIntent) { value.Kind = LocalFormActivation },
	} {
		t.Run(name, func(t *testing.T) {
			changed := intent
			mutate(&changed)
			if ValidateLocalFormIntent(changed) == nil {
				t.Fatal("partial or substituted route binding accepted")
			}
		})
	}
}
