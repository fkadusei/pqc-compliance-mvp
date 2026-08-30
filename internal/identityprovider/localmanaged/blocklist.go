package localmanaged

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"sort"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/contentdigest"
	"golang.org/x/text/unicode/norm"
)

type BlocklistSnapshot struct {
	descriptor BlocklistDescriptor
	entries    map[[blocklistIndexBytes]byte]struct{}
}

const blocklistIndexBytes = 48

var blocklistIndexDomain = []byte("pqcscan:production-local-password:blocklist-index:v1\x00")

// CanonicalBlocklistDigest produces the algorithm-labelled identity used to
// bind a reviewed immutable blocklist snapshot. Password candidates are never
// included in this digest operation.
func CanonicalBlocklistDigest(entries []string) (string, error) {
	normalized, err := normalizeBlocklist(entries)
	if err != nil {
		return "", err
	}
	defer func() {
		for index := range normalized {
			normalized[index] = ""
		}
	}()
	var canonical bytes.Buffer
	for _, entry := range normalized {
		if err := binary.Write(&canonical, binary.BigEndian, uint32(len(entry))); err != nil {
			return "", ErrUnavailable
		}
		_, _ = canonical.WriteString(entry)
	}
	digest, err := contentdigest.Compute(canonical.Bytes(), contentdigest.SHA3_384)
	zero(canonical.Bytes())
	if err != nil {
		return "", ErrUnavailable
	}
	return digest, nil
}

func NewBlocklistSnapshot(descriptor BlocklistDescriptor, entries []string) (*BlocklistSnapshot, error) {
	if validateBlocklistDescriptor(descriptor) != nil {
		return nil, ErrInvalidContract
	}
	normalized, err := normalizeBlocklist(entries)
	if err != nil || descriptor.EntryCount != len(normalized) {
		return nil, ErrInvalidContract
	}
	digest, err := CanonicalBlocklistDigest(normalized)
	if err != nil || digest != descriptor.ContentDigest {
		for index := range normalized {
			normalized[index] = ""
		}
		return nil, ErrInvalidContract
	}
	entryIndex := make(map[[blocklistIndexBytes]byte]struct{}, len(normalized))
	for index := range normalized {
		entryBytes := []byte(normalized[index])
		entryIndex[blocklistIndex(entryBytes)] = struct{}{}
		zero(entryBytes)
		normalized[index] = ""
	}
	return &BlocklistSnapshot{descriptor: descriptor, entries: entryIndex}, nil
}

func (snapshot *BlocklistSnapshot) Descriptor() (BlocklistDescriptor, error) {
	if snapshot == nil || validateBlocklistDescriptor(snapshot.descriptor) != nil || len(snapshot.entries) != snapshot.descriptor.EntryCount {
		return BlocklistDescriptor{}, ErrInvalidContract
	}
	return snapshot.descriptor, nil
}

func (snapshot *BlocklistSnapshot) blocked(normalized []byte, username string) bool {
	usernameBytes := []byte(username)
	serviceUsernameBytes := []byte("pqcscan-" + username)
	defer zero(usernameBytes)
	defer zero(serviceUsernameBytes)
	if bytes.Equal(normalized, usernameBytes) || bytes.Equal(normalized, serviceUsernameBytes) {
		return true
	}
	digest := blocklistIndex(normalized)
	_, blocked := snapshot.entries[digest]
	zero(digest[:])
	return blocked
}

func blocklistIndex(value []byte) [blocklistIndexBytes]byte {
	hash := sha3.New384()
	_, _ = hash.Write(blocklistIndexDomain)
	_, _ = hash.Write(value)
	var digest [blocklistIndexBytes]byte
	hash.Sum(digest[:0])
	return digest
}

func normalizeBlocklist(entries []string) ([]string, error) {
	if len(entries) == 0 || len(entries) > MaximumBlocklistEntries {
		return nil, ErrInvalidContract
	}
	set := make(map[string]struct{}, len(entries))
	total := 0
	for _, entry := range entries {
		if entry == "" || len(entry) > MaximumPasswordBytes || !utf8.ValidString(entry) {
			return nil, ErrInvalidContract
		}
		normalized := norm.NFC.String(entry)
		if normalized == "" {
			return nil, ErrInvalidContract
		}
		for _, value := range normalized {
			if unicode.IsControl(value) {
				return nil, ErrInvalidContract
			}
		}
		total += len(normalized)
		if total > MaximumBlocklistBytes {
			return nil, ErrInvalidContract
		}
		set[normalized] = struct{}{}
	}
	if len(set) != len(entries) {
		return nil, ErrInvalidContract
	}
	normalized := make([]string, 0, len(set))
	for entry := range set {
		normalized = append(normalized, entry)
	}
	sort.Strings(normalized)
	return normalized, nil
}
