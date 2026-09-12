package directory

import (
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	ldap "github.com/example/pqcscan/internal/thirdparty/go-ldap-v3"
)

func TestActiveDirectoryBinaryIdentifierCanonicalization(t *testing.T) {
	guid, err := canonicalObjectGUID(mustDecodeHex(t, "b7d64105d074bb408cdcc0ae6fb3ceb0"))
	if err != nil || guid != "0541d6b7-74d0-40bb-8cdc-c0ae6fb3ceb0" {
		t.Fatalf("GUID=%q error=%v", guid, err)
	}
	sid, err := canonicalObjectSID(mustDecodeHex(t, "0105000000000005150000002a77b0bd31a039664b5c971050010000"))
	if err != nil || sid != "S-1-5-21-3182458666-1715052593-278355019-336" {
		t.Fatalf("SID=%q error=%v", sid, err)
	}
	for name, value := range map[string][]byte{
		"short GUID": make([]byte, 15), "zero GUID": make([]byte, 16), "short SID": make([]byte, 8),
		"wrong revision":    mustDecodeHex(t, "020100000000000500000000"),
		"count mismatch":    mustDecodeHex(t, "010200000000000500000000"),
		"zero subauthority": mustDecodeHex(t, "0100000000000005"),
	} {
		t.Run(name, func(t *testing.T) {
			if len(value) == 16 {
				if _, err := canonicalObjectGUID(value); err == nil {
					t.Fatal("invalid GUID accepted")
				}
				return
			}
			if _, err := canonicalObjectSID(value); err == nil {
				t.Fatal("invalid SID accepted")
			}
		})
	}
}

func TestActiveDirectoryTokenGroupsAreBoundedSortedAndUnique(t *testing.T) {
	first := mustDecodeHex(t, "0105000000000005150000002a77b0bd31a039664b5c971050010000")
	second := mustDecodeHex(t, "0105000000000005150000002a77b0bd31a039664b5c971051010000")
	groups, err := canonicalTokenGroupSIDs([][]byte{second, first}, 2)
	want := []string{"S-1-5-21-3182458666-1715052593-278355019-336", "S-1-5-21-3182458666-1715052593-278355019-337"}
	if err != nil || !reflect.DeepEqual(groups, want) {
		t.Fatalf("groups=%v error=%v", groups, err)
	}
	for name, values := range map[string][][]byte{
		"overflow": {first, second}, "duplicate": {first, first}, "malformed": {{1, 2, 3}},
	} {
		t.Run(name, func(t *testing.T) {
			limit := uint16(2)
			if name == "overflow" {
				limit = 1
			}
			if _, err := canonicalTokenGroupSIDs(values, limit); err == nil {
				t.Fatal("unsafe tokenGroups accepted")
			}
		})
	}
}

func TestActiveDirectoryAccountStateFailsClosed(t *testing.T) {
	entry := ldap.NewEntry("CN=Alice,CN=Users,DC=pqcscan,DC=test", map[string][]string{
		"userAccountControl":                 {"512"},
		"msDS-User-Account-Control-Computed": {"0"},
	})
	enabled, err := activeDirectoryAccountEnabled(entry)
	if err != nil || !enabled {
		t.Fatalf("enabled=%t error=%v", enabled, err)
	}
	for name, attributes := range map[string]map[string][]string{
		"disabled": {"userAccountControl": {"514"}, "msDS-User-Account-Control-Computed": {"0"}},
		"locked":   {"userAccountControl": {"512"}, "msDS-User-Account-Control-Computed": {"16"}},
		"expired":  {"userAccountControl": {"512"}, "msDS-User-Account-Control-Computed": {"8388608"}},
		"machine":  {"userAccountControl": {"4096"}, "msDS-User-Account-Control-Computed": {"0"}},
	} {
		t.Run(name, func(t *testing.T) {
			enabled, err := activeDirectoryAccountEnabled(ldap.NewEntry("CN=Alice,CN=Users,DC=pqcscan,DC=test", attributes))
			if err != nil || enabled {
				t.Fatalf("enabled=%t error=%v", enabled, err)
			}
		})
	}
	for name, attributes := range map[string]map[string][]string{
		"missing": {}, "duplicate": {"userAccountControl": {"512", "514"}},
		"noncanonical": {"userAccountControl": {"0512"}}, "overflow": {"userAccountControl": {"4294967296"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := activeDirectoryAccountEnabled(ldap.NewEntry("CN=Alice,CN=Users,DC=pqcscan,DC=test", attributes)); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestNonUniqueDirectoryResultDoesNotMirrorUntrustedCount(t *testing.T) {
	if result := nonUniqueEntries(0); result != nil {
		t.Fatalf("zero result=%v", result)
	}
	if result := nonUniqueEntries(1 << 30); len(result) != 2 {
		t.Fatalf("multiple result length=%d", len(result))
	}
}

func FuzzActiveDirectoryBinaryIdentifiers(f *testing.F) {
	f.Add(mustDecodeHex(f, "b7d64105d074bb408cdcc0ae6fb3ceb0"))
	f.Add(mustDecodeHex(f, "0105000000000005150000002a77b0bd31a039664b5c971050010000"))
	f.Fuzz(func(t *testing.T, value []byte) {
		if guid, err := canonicalObjectGUID(value); err == nil && ValidateStableIdentifier(StableObjectGUID, guid) != nil {
			t.Fatal("accepted GUID is not canonical")
		}
		if sid, err := canonicalObjectSID(value); err == nil && ValidateStableIdentifier(StableObjectSID, sid) != nil {
			t.Fatal("accepted SID is not canonical")
		}
	})
}

type testingFatal interface {
	Helper()
	Fatal(...any)
}

func mustDecodeHex(t testingFatal, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
