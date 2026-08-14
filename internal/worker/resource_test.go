package worker

import (
	"testing"
	"time"
)

func TestResourcePolicyRejectsUnsafeExpansionAndInvalidRelationships(t *testing.T) {
	valid := DefaultResourcePolicy()
	if err := valid.validate(); err != nil {
		t.Fatal(err)
	}
	invalid := []ResourcePolicy{
		{},
		func() ResourcePolicy { value := valid; value.MaxJobRuntime = 25 * time.Hour; return value }(),
		func() ResourcePolicy {
			value := valid
			value.MaxWorkspaceFiles = hardMaxWorkspaceFiles + 1
			return value
		}(),
		func() ResourcePolicy {
			value := valid
			value.MaxWorkspaceBytes = value.MaxWorkspaceFile - 1
			return value
		}(),
		func() ResourcePolicy {
			value := valid
			value.MaxOutboxBytes = value.MaxOutboxFileBytes - 1
			return value
		}(),
	}
	for _, policy := range invalid {
		if err := policy.validate(); err == nil {
			t.Fatalf("invalid policy accepted: %+v", policy)
		}
	}
}
