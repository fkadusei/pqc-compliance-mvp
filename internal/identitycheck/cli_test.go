package identitycheck

import (
	"bytes"
	"strings"
	"testing"
)

func TestIdentityChecksFailClosedWithoutLeakingArguments(t *testing.T) {
	canary := "PQC_PRIVATE_KEY_CANARY_DO_NOT_LOG"
	for name, run := range map[string]func() error{
		"client": func() error {
			return Client(t.Context(), []string{"--certificate-file", canary}, &bytes.Buffer{}, &bytes.Buffer{})
		},
		"broker": func() error {
			return Broker(t.Context(), []string{"--client-certificate-file", canary}, &bytes.Buffer{}, &bytes.Buffer{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run()
			if err == nil || strings.Contains(err.Error(), canary) {
				t.Fatalf("identity check did not fail closed safely: %v", err)
			}
		})
	}
}

func TestIdentityChecksRejectTrailingArguments(t *testing.T) {
	client := []string{"--certificate-file", "cert", "--private-key-file", "key", "--ca-file", "ca",
		"--server-name", "api.example", "--spiffe-id", "spiffe://pqcscan.example/client", "extra"}
	if err := Client(t.Context(), client, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("client identity check accepted trailing authority")
	}
	broker := []string{"--client-certificate-file", "cert", "--client-private-key-file", "key", "--client-ca-file", "ca",
		"--control-plane-name", "api.example", "--client-spiffe-id", "spiffe://pqcscan.example/broker",
		"--server-certificate-file", "cert", "--server-private-key-file", "key", "--server-ca-file", "ca",
		"--server-name", "broker.example", "--server-spiffe-id", "spiffe://pqcscan.example/broker", "extra"}
	if err := Broker(t.Context(), broker, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("broker identity check accepted trailing authority")
	}
}
