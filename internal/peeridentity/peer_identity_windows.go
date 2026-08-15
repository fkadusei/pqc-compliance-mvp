//go:build windows

package peeridentity

// Windows is an intentional fail-closed extension point. The Unix verifier is
// unavailable there. A future named-pipe verifier will satisfy Verifier using
// Windows access-token SIDs; it must not emulate Unix UID/GID credentials.
func peerCredentialsSupported() bool { return false }

func readPeerCredentials(_ int) (peerCredentials, error) {
	return peerCredentials{}, ErrPeerUnavailable
}
