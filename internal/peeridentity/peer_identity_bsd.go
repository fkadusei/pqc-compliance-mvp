//go:build darwin || freebsd

package peeridentity

import (
	"errors"

	"golang.org/x/sys/unix"
)

func peerCredentialsSupported() bool { return true }

func readPeerCredentials(fileDescriptor int) (peerCredentials, error) {
	credentials, err := unix.GetsockoptXucred(fileDescriptor, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return peerCredentials{}, err
	}
	if credentials.Ngroups < 1 {
		return peerCredentials{}, errors.New("peer identity: primary group unavailable")
	}
	return peerCredentials{uid: credentials.Uid, gid: credentials.Groups[0]}, nil
}
