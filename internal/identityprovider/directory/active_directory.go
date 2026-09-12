package directory

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"

	ldap "github.com/example/pqcscan/internal/thirdparty/go-ldap-v3"
)

const (
	adAccountDisabled        = 0x00000002
	adAccountLocked          = 0x00000010
	adNormalAccount          = 0x00000200
	adInterdomainTrust       = 0x00000800
	adWorkstationTrust       = 0x00001000
	adServerTrust            = 0x00002000
	adAccountPasswordExpired = 0x00800000
)

// canonicalObjectGUID converts the binary Active Directory wire encoding into
// the canonical lowercase UUID form used by the directory contract. The first
// three GUID fields are little-endian on the LDAP wire; the final eight bytes
// retain their network order.
func canonicalObjectGUID(value []byte) (string, error) {
	if len(value) != 16 {
		return "", ErrInvalidContract
	}
	identifier := fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(value[0:4]), binary.LittleEndian.Uint16(value[4:6]),
		binary.LittleEndian.Uint16(value[6:8]), value[8], value[9], value[10], value[11],
		value[12], value[13], value[14], value[15])
	if !validStableID(StableObjectGUID, identifier) {
		return "", ErrInvalidContract
	}
	return identifier, nil
}

// canonicalObjectSID converts the binary SID wire encoding into the canonical
// decimal S-1-... form. It rejects trailing bytes, unsupported revisions and
// oversized sub-authority lists instead of accepting ambiguous identifiers.
func canonicalObjectSID(value []byte) (string, error) {
	if len(value) < 12 || value[0] != 1 || value[1] < 1 || value[1] > 15 || len(value) != 8+4*int(value[1]) {
		return "", ErrInvalidContract
	}
	authority := uint64(0)
	for _, item := range value[2:8] {
		authority = authority<<8 | uint64(item)
	}
	var identifier strings.Builder
	identifier.WriteString("S-1-")
	identifier.WriteString(strconv.FormatUint(authority, 10))
	for offset := 8; offset < len(value); offset += 4 {
		identifier.WriteByte('-')
		identifier.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(value[offset:offset+4])), 10))
	}
	if !validStableID(StableObjectSID, identifier.String()) {
		return "", ErrInvalidContract
	}
	return identifier.String(), nil
}

func activeDirectoryAccountEnabled(entry *ldap.Entry) (bool, error) {
	if entry == nil {
		return false, ErrInvalidContract
	}
	flags, err := oneCanonicalUint32(entry.GetEqualFoldAttributeValues("userAccountControl"))
	if err != nil {
		return false, err
	}
	computed, err := oneCanonicalUint32(entry.GetEqualFoldAttributeValues("msDS-User-Account-Control-Computed"))
	if err != nil {
		return false, err
	}
	return flags&adNormalAccount != 0 && flags&(adAccountDisabled|adInterdomainTrust|adWorkstationTrust|adServerTrust) == 0 &&
		computed&(adAccountLocked|adAccountPasswordExpired) == 0, nil
}

func oneCanonicalUint32(values []string) (uint32, error) {
	if len(values) != 1 || !canonicalDecimal(values[0], 32) {
		return 0, ErrInvalidContract
	}
	parsed, err := strconv.ParseUint(values[0], 10, 32)
	if err != nil {
		return 0, ErrInvalidContract
	}
	return uint32(parsed), nil
}

func canonicalTokenGroupSIDs(values [][]byte, maximum uint16) ([]string, error) {
	if maximum < 1 || maximum > MaximumGroups || len(values) > int(maximum) {
		return nil, ErrInvalidContract
	}
	groups := make([]string, 0, len(values))
	for _, value := range values {
		identifier, err := canonicalObjectSID(value)
		if err != nil {
			return nil, err
		}
		groups = append(groups, identifier)
	}
	sort.Strings(groups)
	for index := 1; index < len(groups); index++ {
		if groups[index-1] == groups[index] {
			return nil, ErrInvalidContract
		}
	}
	return groups, nil
}

// searchActiveDirectoryUserLocked exercises AD-shaped binary identity and
// transitive tokenGroups behavior on an already verified TLS connection. It is
// deliberately not exposed by NewLDAPTransport: a future production AD bind
// adapter must independently provide the channel-binding evidence required by
// Provider before this result can authorize a login.
func (connection *ldapConnection) searchActiveDirectoryUserLocked(request SearchRequest) ([]Entry, error) {
	search := ldap.NewSearchRequest(request.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2,
		int(connection.config.OperationTimeoutSeconds), false, request.Filter,
		[]string{"objectGUID", "userAccountControl", "msDS-User-Account-Control-Computed"}, nil)
	search.EnforceSizeLimit = true
	result, err := connection.client.Search(search)
	if err != nil || len(result.Referrals) != 0 || !connection.securityStateLocked().Encrypted {
		return nil, ErrUnavailable
	}
	if len(result.Entries) != 1 {
		return nonUniqueEntries(len(result.Entries)), nil
	}
	rawEntry := result.Entries[0]
	if rawEntry == nil || !validDN(rawEntry.DN) {
		return nil, ErrUnavailable
	}
	identifiers := rawEntry.GetEqualFoldRawAttributeValues("objectGUID")
	if len(identifiers) != 1 {
		return nil, ErrUnavailable
	}
	stableID, err := canonicalObjectGUID(identifiers[0])
	if err != nil {
		return nil, ErrUnavailable
	}
	enabled, err := activeDirectoryAccountEnabled(rawEntry)
	if err != nil {
		return nil, ErrUnavailable
	}
	groups := []string(nil)
	if enabled {
		groups, err = connection.searchActiveDirectoryTokenGroupsLocked(rawEntry.DN)
		if err != nil {
			return nil, err
		}
	}
	return []Entry{{DN: rawEntry.DN, StableID: stableID, GroupStableIDs: groups, Enabled: enabled}}, nil
}

func (connection *ldapConnection) searchActiveDirectoryTokenGroupsLocked(memberDN string) ([]string, error) {
	parsedMember, err := ldap.ParseDN(memberDN)
	if err != nil {
		return nil, ErrUnavailable
	}
	request := ldap.NewSearchRequest(memberDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1,
		int(connection.config.OperationTimeoutSeconds), false, "(objectClass=*)", []string{"tokenGroups"}, nil)
	request.EnforceSizeLimit = true
	result, err := connection.client.Search(request)
	if err != nil || len(result.Referrals) != 0 || len(result.Entries) != 1 || result.Entries[0] == nil ||
		!connection.securityStateLocked().Encrypted {
		return nil, ErrUnavailable
	}
	returnedDN, err := ldap.ParseDN(result.Entries[0].DN)
	if err != nil || !parsedMember.EqualFold(returnedDN) {
		return nil, ErrUnavailable
	}
	groups, err := canonicalTokenGroupSIDs(result.Entries[0].GetEqualFoldRawAttributeValues("tokenGroups"), connection.config.MaximumGroups)
	if err != nil {
		return nil, ErrUnavailable
	}
	return groups, nil
}
