package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "collector broker probe failed")
		os.Exit(1)
	}
}

func run() error {
	endpoint := flag.String("endpoint", "", "broker credential endpoint")
	certificateFile := flag.String("certificate", "", "collector client certificate")
	privateKeyFile := flag.String("private-key", "", "collector client private key")
	serverCAFile := flag.String("server-ca", "", "broker server CA")
	serverName := flag.String("server-name", "", "exact broker server DNS name")
	organizationID := flag.String("organization", "", "expected organization")
	collectorID := flag.String("collector", "", "expected collector")
	waitFile := flag.String("wait-file", "", "optional trigger file to await after identity load")
	expectTransportFailure := flag.Bool("expect-transport-failure", false, "require the fresh TLS connection to fail")
	flag.Parse()
	if flag.NArg() != 0 || *endpoint == "" || *certificateFile == "" || *privateKeyFile == "" ||
		*serverCAFile == "" || *serverName == "" || *organizationID == "" || *collectorID == "" {
		return errors.New("invalid arguments")
	}
	certificate, err := tls.LoadX509KeyPair(*certificateFile, *privateKeyFile)
	if err != nil {
		return errors.New("client identity unavailable")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return errors.New("client identity unavailable")
	}
	if *waitFile != "" {
		fmt.Printf("probe_identity_loaded:%s\n", leaf.SerialNumber.Text(16))
		deadline := time.Now().Add(30 * time.Second)
		for {
			if _, statErr := os.Stat(*waitFile); statErr == nil {
				break
			} else if !errors.Is(statErr, os.ErrNotExist) || time.Now().After(deadline) {
				return errors.New("revocation trigger unavailable")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	caPEM, err := os.ReadFile(*serverCAFile)
	if err != nil {
		return errors.New("server trust unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("server trust invalid")
	}
	now := time.Now().UTC()
	authority := discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: *organizationID, CollectorID: *collectorID, IntegrationID: "github-local",
		ScopeID: "live-csi-scope", RunID: "run-live-csi-broker-probe", AssetID: "live-csi-asset",
		RepositoryID: "example/live-csi", Ref: "refs/heads/main", AuthorizedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	body, err := json.Marshal(discovery.CollectorCredentialAuthorization{SchemaVersion: discovery.CollectorAuthoritySchemaVersion, Authority: authority})
	if err != nil {
		return errors.New("request unavailable")
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{ // #nosec G402 -- exact TLS 1.3 test transport.
		MinVersion: tls.VersionTLS13, ServerName: *serverName, RootCAs: roots, Certificates: []tls.Certificate{certificate}}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequest(http.MethodPost, *endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("request unavailable")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if *expectTransportFailure {
		if err == nil {
			response.Body.Close()
			return errors.New("revoked identity reached the application")
		}
		fmt.Println("revocation_transport_denied")
		return nil
	}
	if err != nil {
		return errors.New("request failed")
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(encoded) > 4096 || response.StatusCode != http.StatusForbidden {
		return errors.New("unexpected response")
	}
	var payload struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(encoded, &payload) != nil || payload.Error != "not_authorized" {
		return errors.New("unexpected response")
	}
	fmt.Println("broker_mtls_authorization_denied")
	return nil
}
