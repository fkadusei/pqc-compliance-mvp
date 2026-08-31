// Package recoveryissuance defines the bearer-free recovery handoff lifecycle.
package recoveryissuance

import (
	"errors"
	"regexp"
)

const SchemaVersion = "1.0.0"

type Outcome string

const (
	OutcomeNone    Outcome = ""
	OutcomeSuccess Outcome = "SUCCESS"
	OutcomeFailed  Outcome = "FAILED"
	OutcomeExpired Outcome = "EXPIRED"
)

type State string

const (
	Authorized        State = "AUTHORIZED"
	FilePublished     State = "FILE_PUBLISHED"
	RecoveryActivated State = "RECOVERY_ACTIVATED"
	Retrieved         State = "RETRIEVED"
	CleanupRequired   State = "CLEANUP_REQUIRED"
	Deleted           State = "DELETED"
	Closed            State = "CLOSED"
)

type Record struct {
	SchemaVersion    string
	OrganizationID   string
	RequestID        string
	AccountID        string
	State            State
	Version          uint64
	Outcome          Outcome
	CapabilityDigest string
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{96}$`)

func ValidateRecord(record Record) error {
	if record.SchemaVersion != SchemaVersion || record.OrganizationID == "" || record.RequestID == "" ||
		record.AccountID == "" || !digestPattern.MatchString(record.CapabilityDigest) || record.Version == 0 || !knownState(record.State) || !validOutcome(record) {
		return errors.New("recovery issuance: invalid record")
	}
	return nil
}

func validOutcome(record Record) bool {
	switch record.State {
	case Closed:
		return record.Outcome == OutcomeSuccess || record.Outcome == OutcomeFailed || record.Outcome == OutcomeExpired
	case CleanupRequired:
		return record.Outcome == OutcomeFailed || record.Outcome == OutcomeExpired
	case Deleted:
		return record.Outcome == OutcomeNone || record.Outcome == OutcomeFailed || record.Outcome == OutcomeExpired
	default:
		return record.Outcome == OutcomeNone
	}
}

func ValidateTransition(current, next Record) error {
	if ValidateRecord(current) != nil || ValidateRecord(next) != nil || next.SchemaVersion != current.SchemaVersion ||
		current.OrganizationID == "" || current.RequestID == "" || current.AccountID == "" ||
		next.OrganizationID != current.OrganizationID || next.RequestID != current.RequestID || next.AccountID != current.AccountID || next.CapabilityDigest != current.CapabilityDigest {
		return errors.New("recovery issuance: invalid authority")
	}
	if current == next {
		return nil
	}
	want := map[State]State{Authorized: FilePublished, FilePublished: RecoveryActivated,
		RecoveryActivated: Retrieved, Retrieved: Deleted, Deleted: Closed}[current.State]
	if (current.State == Authorized || current.State == FilePublished || current.State == RecoveryActivated) && next.State == CleanupRequired {
		want = CleanupRequired
	}
	if current.State == CleanupRequired {
		want = Deleted
	}
	if want == "" || next.State != want || next.Version != current.Version+1 {
		return errors.New("recovery issuance: invalid transition")
	}
	return nil
}

func knownState(state State) bool {
	return state == Authorized || state == FilePublished || state == RecoveryActivated || state == Retrieved || state == CleanupRequired || state == Deleted || state == Closed
}
