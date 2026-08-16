// Package identitycheck implements the secret-safe workload identity preflight
// shared by the real controller, collector, and collector-broker binaries.
package identitycheck

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/example/pqcscan/internal/transporttls"
)

func Client(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("identity-check", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	certificate := flags.String("certificate-file", "", "mounted client certificate")
	key := flags.String("private-key-file", "", "mounted client private key")
	ca := flags.String("ca-file", "", "mounted peer trust bundle")
	serverName := flags.String("server-name", "", "exact peer DNS name")
	spiffeID := flags.String("spiffe-id", "", "exact local client SPIFFE ID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || missing(*certificate, *key, *ca, *serverName, *spiffeID) {
		return errors.New("identity-check requires certificate-file, private-key-file, ca-file, server-name, and spiffe-id")
	}
	if err := transporttls.CheckClientFiles(ctx, transporttls.FileClientSource{CertificateFile: *certificate,
		PrivateKeyFile: *key, ServerCAFile: *ca, ServerName: *serverName}, *spiffeID); err != nil {
		return err
	}
	fmt.Fprintln(output, "workload identity ready")
	return nil
}

func Broker(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("identity-check", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	clientCertificate := flags.String("client-certificate-file", "", "mounted broker client certificate")
	clientKey := flags.String("client-private-key-file", "", "mounted broker client private key")
	clientCA := flags.String("client-ca-file", "", "mounted client peer trust bundle")
	controlPlaneName := flags.String("control-plane-name", "", "exact control-plane DNS name")
	clientSPIFFEID := flags.String("client-spiffe-id", "", "exact local broker client SPIFFE ID")
	serverCertificate := flags.String("server-certificate-file", "", "mounted broker server certificate")
	serverKey := flags.String("server-private-key-file", "", "mounted broker server private key")
	serverCA := flags.String("server-ca-file", "", "mounted server client trust bundle")
	serverName := flags.String("server-name", "", "exact local broker DNS name")
	serverSPIFFEID := flags.String("server-spiffe-id", "", "exact local broker server SPIFFE ID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || missing(*clientCertificate, *clientKey, *clientCA,
		*controlPlaneName, *clientSPIFFEID, *serverCertificate, *serverKey, *serverCA, *serverName, *serverSPIFFEID) {
		return errors.New("identity-check requires complete broker client and server identity arguments")
	}
	if err := transporttls.CheckClientFiles(ctx, transporttls.FileClientSource{CertificateFile: *clientCertificate,
		PrivateKeyFile: *clientKey, ServerCAFile: *clientCA, ServerName: *controlPlaneName}, *clientSPIFFEID); err != nil {
		return err
	}
	if err := transporttls.CheckServerFiles(ctx, transporttls.FileServerSource{CertificateFile: *serverCertificate,
		PrivateKeyFile: *serverKey, ClientCAFile: *serverCA}, *serverSPIFFEID, *serverName); err != nil {
		return err
	}
	fmt.Fprintln(output, "workload identities ready")
	return nil
}

func missing(values ...string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == "" || strings.TrimSpace(value) != value {
			return true
		}
	}
	return false
}
