package localmanaged

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testBlocklist(t *testing.T) *BlocklistSnapshot {
	t.Helper()
	entries := []string{"correct horse battery staple", "password password password"}
	digest, err := CanonicalBlocklistDigest(entries)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := NewBlocklistSnapshot(BlocklistDescriptor{SchemaVersion: SchemaVersion, Adapter: "test-reviewed",
		ProfileVersion: BlocklistProfileVersion, Version: "2026-08-30", ContentDigest: digest, EntryCount: len(entries)}, entries)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestProductionVerifierIsDistinctStrictAndRedacted(t *testing.T) {
	service, err := newService(testBlocklist(t), 1, bytes.NewReader(bytes.Repeat([]byte{0x5a}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	password, _ := NewPassword([]byte("Long unique passphrase for production 2026"))
	defer password.Destroy()
	record, err := service.Create(context.Background(), password, "admin.one")
	if err != nil || ValidateVerifierRecord(record) != nil {
		t.Fatalf("create verifier: record=%v error=%v", record, err)
	}
	if record.ProfileVersion == "argon2id-rfc9106-evaluation-v1" || record.MemoryKiB != 64*1024 ||
		record.Iterations != 3 || record.Parallelism != 4 {
		t.Fatalf("production profile was substituted: %+v", record)
	}
	if strings.Contains(fmt.Sprintf("%v %#v %v %#v", password, password, record, record), "Long unique") ||
		strings.Contains(fmt.Sprintf("%v %#v", record, record), fmt.Sprintf("%x", record.Digest)) {
		t.Fatal("password or verifier formatter exposed material")
	}
	matched, err := service.Verify(context.Background(), password, record)
	if err != nil || !matched {
		t.Fatalf("valid password did not verify: matched=%v error=%v", matched, err)
	}
	wrong, _ := NewPassword([]byte("A different long production passphrase"))
	defer wrong.Destroy()
	matched, err = service.Verify(context.Background(), wrong, record)
	if err != nil || matched {
		t.Fatalf("wrong password result: matched=%v error=%v", matched, err)
	}
	changed := record.DefensiveCopy()
	changed.MemoryKiB--
	if _, err := service.Verify(context.Background(), password, changed); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("downgraded verifier accepted: %v", err)
	}
	copy := record.DefensiveCopy()
	copy.Digest[0] ^= 0xff
	if copy.Digest[0] == record.Digest[0] {
		t.Fatal("defensive copy shares verifier material")
	}
}

func TestPasswordPolicyUsesLengthUnicodeAndExactBlocklistWithoutCompositionRules(t *testing.T) {
	service, _ := newService(testBlocklist(t), 1, bytes.NewReader(bytes.Repeat([]byte{0x33}, 64)))
	tests := []struct {
		name     string
		value    string
		username string
		want     error
	}{
		{name: "minimum length", value: "123456789012345", username: "admin.one"},
		{name: "spaces and lowercase", value: "a calm phrase with spaces", username: "admin.one"},
		{name: "unicode nfc", value: "sécurisé phrase longue 2026", username: "admin.one"},
		{name: "too short", value: "short password", username: "admin.one", want: ErrInvalidContract},
		{name: "reviewed blocklist", value: "correct horse battery staple", username: "admin.one", want: ErrPasswordBlocked},
		{name: "username", value: "admin.one", username: "admin.one", want: ErrInvalidContract},
		{name: "service username", value: "pqcscan-administrator.verylong", username: "administrator.verylong", want: ErrPasswordBlocked},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			password, err := NewPassword([]byte(test.value))
			if err != nil {
				if test.want == nil {
					t.Fatal(err)
				}
				return
			}
			defer password.Destroy()
			_, err = service.Create(context.Background(), password, test.username)
			if test.want == nil && err != nil {
				t.Fatal(err)
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
		})
	}
}

func TestBlocklistSnapshotIsCanonicalBoundedAndDefensive(t *testing.T) {
	entries := []string{"Password Password Password", "correct horse battery staple"}
	digest, _ := CanonicalBlocklistDigest(entries)
	snapshot, err := NewBlocklistSnapshot(BlocklistDescriptor{SchemaVersion: SchemaVersion, Adapter: "reviewed-file",
		ProfileVersion: BlocklistProfileVersion, Version: "v1", ContentDigest: digest, EntryCount: 2}, entries)
	if err != nil {
		t.Fatal(err)
	}
	entries[0] = "replacement value that must not be accepted"
	password, _ := NewPassword([]byte("Password Password Password"))
	defer password.Destroy()
	service, _ := newService(snapshot, 1, bytes.NewReader(bytes.Repeat([]byte{0x7f}, 32)))
	if _, err := service.Create(context.Background(), password, "admin.one"); !errors.Is(err, ErrPasswordBlocked) {
		t.Fatalf("snapshot shared caller entries: %v", err)
	}
	bad := snapshot.descriptor
	bad.ContentDigest = strings.Replace(digest, "a", "b", 1)
	if _, err := NewBlocklistSnapshot(bad, []string{"Password Password Password", "correct horse battery staple"}); err == nil {
		t.Fatal("changed blocklist digest accepted")
	}
	if _, err := CanonicalBlocklistDigest([]string{"se\u0301curise\u0301 phrase longue", "sécurisé phrase longue"}); err == nil {
		t.Fatal("normalization duplicate accepted")
	}
}

type blockingReader struct {
	started chan struct{}
	release chan struct{}
}

func (reader *blockingReader) Read(value []byte) (int, error) {
	select {
	case <-reader.started:
	default:
		close(reader.started)
	}
	<-reader.release
	for index := range value {
		value[index] = 0x42
	}
	return len(value), nil
}

func TestConcurrencyCeilingAndCancellationCloseBeforeArgon2(t *testing.T) {
	random := &blockingReader{started: make(chan struct{}), release: make(chan struct{})}
	service, _ := newService(testBlocklist(t), 1, random)
	password, _ := NewPassword([]byte("A unique bounded production password"))
	defer password.Destroy()
	first := make(chan error, 1)
	go func() {
		_, err := service.Create(context.Background(), password, "admin.one")
		first <- err
	}()
	<-random.started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := service.Create(ctx, password, "admin.two"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bounded wait error=%v", err)
	}
	close(random.release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(testBlocklist(t), MaximumConcurrentVerifications+1); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unsafe concurrency accepted: %v", err)
	}
}

func TestPasswordConfirmationUsesExactRedactedComparison(t *testing.T) {
	left, _ := NewPassword([]byte("a confirmed production password 2026"))
	right, _ := NewPassword([]byte("a confirmed production password 2026"))
	different, _ := NewPassword([]byte("a different production password 2026"))
	defer left.Destroy()
	defer right.Destroy()
	defer different.Destroy()
	if !PasswordsEqual(left, right) || PasswordsEqual(left, different) || PasswordsEqual(nil, right) {
		t.Fatal("password confirmation comparison is not exact")
	}
}

func FuzzPasswordConstruction(f *testing.F) {
	f.Add([]byte("a calm and sufficiently long passphrase"))
	f.Add([]byte("short"))
	f.Fuzz(func(t *testing.T, value []byte) {
		password, err := NewPassword(value)
		if err != nil {
			return
		}
		if fmt.Sprint(password) != "[REDACTED]" {
			t.Fatal("password formatter is not redacted")
		}
		password.Destroy()
	})
}
