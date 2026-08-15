//go:build linux

package peeridentity

import "golang.org/x/sys/unix"

func peerCredentialsSupported() bool { return true }

func readPeerCredentials(fileDescriptor int) (peerCredentials, error) {
	credentials, err := unix.GetsockoptUcred(fileDescriptor, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return peerCredentials{}, err
	}
	return peerCredentials{uid: credentials.Uid, gid: credentials.Gid}, nil
}
