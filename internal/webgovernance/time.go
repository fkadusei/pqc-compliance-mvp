package webgovernance

import "time"

// A canonical time is needed only to reuse the identity contract while
// validating immutable operator configuration. It is never returned as login
// evidence or used for session decisions.
func canonicalFixtureTime() time.Time {
	return time.Unix(1, 0).UTC()
}
