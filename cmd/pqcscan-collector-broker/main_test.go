package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/appsigning"
)

func TestCollectorBrokerVersionAndUsage(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) != app.Version {
		t.Fatalf("output=%q error=%v", output.String(), err)
	}
	if err := run(t.Context(), nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing command accepted")
	}
}

func TestLoadConfigIsStrictBoundedAndStable(t *testing.T) {
	body := `{
  "schema_version":"2.0.0",
  "listen_address":"0.0.0.0:8444",
  "maximum_concurrent_requests":4,
  "server_tls":{"certificate_file":"tls.crt","private_key_file":"tls.key","client_ca_file":"ca.pem","workload_identity_file":"identities.json","lifecycle":{}},
  "control_plane":{"base_url":"https://api.example:8443","certificate_file":"tls.crt","private_key_file":"tls.key","server_ca_file":"ca.pem","server_name":"api.example","expected_spiffe_id":"spiffe://pqcscan.example/control-plane/api","request_timeout_seconds":30,"lifecycle":{}},
  "signing":{"adapter":"development_rsa_file","development_key_file":"app.pem"},
  "github":{"api_base_url":"https://api.github.com","api_version":"2022-11-28","allow_plaintext_loopback":false,"request_timeout_seconds":30,"app_client_id":"12345","repositories":[]}
}`
	path := filepath.Join(t.TempDir(), "collector-broker.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(path)
	if err != nil || config.ListenAddress != "0.0.0.0:8444" {
		t.Fatalf("config=%+v error=%v", config, err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(body, `"schema_version":"2.0.0"`, `"schema_version":"2.0.0","private_key":"canary"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("unknown secret-bearing field accepted or leaked: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("writable configuration accepted")
	}
}

func TestProductionMTLSExampleUsesImportedAWSKMSWithoutKeyFile(t *testing.T) {
	config, err := loadConfig(filepath.Join("..", "..", "config", "collector-broker.mtls.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.SchemaVersion != "2.0.0" || config.Signing.Adapter != appsigning.AdapterAWSKMSImportedRSA ||
		config.Signing.AWSKMS == nil || config.Signing.DevelopmentKeyFile != "" ||
		config.Signing.AWSKMS.Region != "us-east-1" || config.Signing.AWSKMS.PublicKeySHA256 == "" {
		t.Fatalf("production example lost imported KMS boundary: %+v", config.Signing)
	}
}

func TestCollectorBrokerLifecycleAndListenBounds(t *testing.T) {
	for _, value := range []lifecycleConfig{{ReloadIntervalSeconds: -1}, {RefreshBeforeSeconds: 86401}, {MaxStalenessSeconds: 86401}} {
		if _, err := tlsLifecycle(value); err == nil {
			t.Fatalf("invalid lifecycle accepted: %+v", value)
		}
	}
	config, err := tlsLifecycle(lifecycleConfig{})
	if err != nil || config.ReloadInterval != 30*time.Second || config.RefreshBefore != 5*time.Minute || config.MaxStaleness != 2*time.Minute {
		t.Fatalf("lifecycle=%+v error=%v", config, err)
	}
	for _, value := range []string{"localhost:8444", ":8444", "0.0.0.0", "unix:///tmp/broker"} {
		if validateListen(value) == nil {
			t.Fatalf("ambiguous listener accepted: %q", value)
		}
	}
	if err := validateListen("0.0.0.0:8444"); err != nil {
		t.Fatal(err)
	}
}
