package platformhealth

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildSnapshotKeepsMissingStaleAndFreshDistinct(t *testing.T) {
	now := time.Date(2026, 8, 29, 22, 0, 0, 0, time.UTC)
	snapshot, err := BuildSnapshot(now, 10*time.Minute, now.Add(-time.Minute), now.Add(-11*time.Minute))
	if err != nil || snapshot.Worker.State != StateFresh || snapshot.Collector.State != StateStale ||
		!snapshot.Worker.ObservedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	unknown, err := BuildSnapshot(now, 10*time.Minute, time.Time{}, time.Time{})
	if err != nil || unknown.Worker.State != StateUnknown || !unknown.Worker.ObservedAt.IsZero() {
		t.Fatalf("unknown=%+v error=%v", unknown, err)
	}
	body, _ := json.Marshal(unknown)
	if strings.Contains(string(body), "observed_at") || strings.Contains(string(body), "0001-01-01") {
		t.Fatalf("unknown snapshot fabricated an observation time: %s", body)
	}
}

func TestSnapshotRejectsFutureUnknownAndUnboundedAuthority(t *testing.T) {
	now := time.Date(2026, 8, 29, 22, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		window time.Duration
		seen   time.Time
	}{
		"short window": {time.Second, now},
		"long window":  {time.Hour, now},
		"future":       {10 * time.Minute, now.Add(time.Second)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := BuildSnapshot(now, test.window, test.seen, time.Time{}); err == nil {
				t.Fatal("invalid authority accepted")
			}
		})
	}
	value, _ := BuildSnapshot(now, 10*time.Minute, time.Time{}, time.Time{})
	value.Worker.ObservedAt = now
	if ValidateSnapshot(value) == nil {
		t.Fatal("unknown state with observation accepted")
	}
}

func TestValidateSnapshotAtRejectsReplayAndSubstitutedFreshLabel(t *testing.T) {
	now := time.Date(2026, 8, 29, 22, 0, 0, 0, time.UTC)
	snapshot, _ := BuildSnapshot(now, DefaultFreshnessWindow, now.Add(-time.Minute), time.Time{})
	if err := ValidateSnapshotAt(snapshot, now.Add(5*time.Second), DefaultFreshnessWindow); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSnapshotAt(snapshot, now.Add(MaximumSnapshotAge+time.Second), DefaultFreshnessWindow); err == nil {
		t.Fatal("replayed snapshot accepted")
	}
	substituted, _ := BuildSnapshot(now, DefaultFreshnessWindow, now.Add(-11*time.Minute), time.Time{})
	substituted.Worker.State = StateFresh
	if err := ValidateSnapshotAt(substituted, now, DefaultFreshnessWindow); err == nil {
		t.Fatal("substituted fresh label accepted")
	}
}
