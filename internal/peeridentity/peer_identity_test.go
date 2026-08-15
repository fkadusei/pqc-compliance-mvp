//go:build linux || darwin || freebsd

package peeridentity

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestUnixPeerVerifierAuthenticatesExactOperatingSystemIdentity(t *testing.T) {
	client, server := unixConnectionPair(t)
	policy := UnixPeerPolicy{ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())}
	verifier, err := NewUnixPeerVerifier(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(client); err != nil {
		t.Fatalf("client rejected: %v", err)
	}
	if err := verifier.Verify(server); err != nil {
		t.Fatalf("server rejected: %v", err)
	}
}

func TestUnixPeerVerifierRejectsIdentityMismatchWithoutDisclosingObservedIdentity(t *testing.T) {
	client, _ := unixConnectionPair(t)
	verifier, err := NewUnixPeerVerifier(UnixPeerPolicy{
		ExpectedUID: uint32(os.Geteuid()) + 1,
		ExpectedGID: uint32(os.Getegid()),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = verifier.Verify(client)
	if !errors.Is(err, ErrPeerUnauthorized) || err.Error() != ErrPeerUnauthorized.Error() {
		t.Fatalf("unexpected closed identity error: %v", err)
	}
}

func TestUnixPeerVerifierRejectsNonUnixConnections(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	verifier, err := NewUnixPeerVerifier(UnixPeerPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Verify(client); !errors.Is(err, ErrPeerUnauthorized) {
		t.Fatalf("non-Unix connection error=%v", err)
	}
}

func TestAuthenticatedListenerDropsRejectedConnectionAndContinues(t *testing.T) {
	base, socket := privateUnixListener(t)
	var attempts atomic.Int32
	listener, err := NewAuthenticatedListener(base, verifierFunc(func(net.Conn) error {
		if attempts.Add(1) == 1 {
			return ErrPeerUnauthorized
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	errorsChannel := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			errorsChannel <- err
			return
		}
		accepted <- connection
	}()
	first, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = first.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := first.Read(make([]byte, 1)); err == nil {
		t.Fatal("rejected connection remained open")
	}
	_ = first.Close()
	second, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	select {
	case connection := <-accepted:
		_ = connection.Close()
	case err := <-errorsChannel:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("authenticated listener did not continue after rejecting a peer")
	}
	if attempts.Load() != 2 {
		t.Fatalf("verification attempts=%d", attempts.Load())
	}
}

type verifierFunc func(net.Conn) error

func (verify verifierFunc) Verify(connection net.Conn) error { return verify(connection) }

func unixConnectionPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, socket := privateUnixListener(t)
	accepted := make(chan net.Conn, 1)
	errorsChannel := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			errorsChannel <- err
			return
		}
		accepted <- connection
	}()
	client, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var server net.Conn
	select {
	case server = <-accepted:
	case err := <-errorsChannel:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("Unix connection was not accepted")
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func privateUnixListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-peer-identity-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "peer.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.RemoveAll(directory)
	})
	return listener, socket
}
