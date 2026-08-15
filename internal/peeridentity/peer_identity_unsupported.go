//go:build !linux && !darwin && !freebsd && !windows

package peeridentity

func peerCredentialsSupported() bool { return false }

func readPeerCredentials(_ int) (peerCredentials, error) {
	return peerCredentials{}, ErrPeerUnavailable
}
