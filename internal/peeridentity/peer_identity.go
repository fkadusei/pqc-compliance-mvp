package peeridentity

import (
	"errors"
	"net"
	"syscall"
)

const AdapterUnixPeerCredentialsV1 = "unix_peer_credentials_v1"

var (
	ErrPeerUnauthorized = errors.New("peer identity: unauthorized peer")
	ErrPeerUnavailable  = errors.New("peer identity: operating-system peer credentials unavailable")
)

// UnixPeerPolicy identifies the only local operating-system account authorized
// to use one side of a Unix-domain socket. Both the UID and primary GID must
// match. Logical runner/job authorization remains a separate control-plane
// decision.
type UnixPeerPolicy struct {
	ExpectedUID uint32
	ExpectedGID uint32
}

// Verifier admits or rejects a connection before application data is trusted.
// Implementations must return closed failures without embedding observed peer
// identifiers in errors or logs.
type Verifier interface {
	Verify(net.Conn) error
}

type UnixPeerVerifier struct {
	policy UnixPeerPolicy
}

func NewUnixPeerVerifier(policy UnixPeerPolicy) (*UnixPeerVerifier, error) {
	if !peerCredentialsSupported() {
		return nil, ErrPeerUnavailable
	}
	return &UnixPeerVerifier{policy: policy}, nil
}

func (verifier *UnixPeerVerifier) Verify(connection net.Conn) error {
	if verifier == nil || connection == nil {
		return ErrPeerUnauthorized
	}
	if connection.LocalAddr() == nil || connection.RemoteAddr() == nil ||
		connection.LocalAddr().Network() != "unix" || connection.RemoteAddr().Network() != "unix" {
		return ErrPeerUnauthorized
	}
	syscallConnection, ok := connection.(syscall.Conn)
	if !ok {
		return ErrPeerUnavailable
	}
	raw, err := syscallConnection.SyscallConn()
	if err != nil {
		return ErrPeerUnavailable
	}
	var credentials peerCredentials
	var credentialErr error
	if err := raw.Control(func(fileDescriptor uintptr) {
		credentials, credentialErr = readPeerCredentials(int(fileDescriptor))
	}); err != nil || credentialErr != nil {
		return ErrPeerUnavailable
	}
	if credentials.uid != verifier.policy.ExpectedUID || credentials.gid != verifier.policy.ExpectedGID {
		return ErrPeerUnauthorized
	}
	return nil
}

type authenticatedListener struct {
	net.Listener
	verifier Verifier
}

// NewAuthenticatedListener wraps a listener so unauthorized connections are
// closed before net/http can read request bytes. Accept continues waiting for a
// valid peer, preventing identity failures from stopping the broker service.
func NewAuthenticatedListener(listener net.Listener, verifier Verifier) (net.Listener, error) {
	if listener == nil || verifier == nil {
		return nil, errors.New("peer identity: listener and verifier are required")
	}
	return &authenticatedListener{Listener: listener, verifier: verifier}, nil
}

func (listener *authenticatedListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := listener.verifier.Verify(connection); err != nil {
			_ = connection.Close()
			continue
		}
		return connection, nil
	}
}

type peerCredentials struct {
	uid uint32
	gid uint32
}

var _ Verifier = (*UnixPeerVerifier)(nil)
