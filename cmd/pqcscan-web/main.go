package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/app"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(output, app.Version)
		return nil
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-web run --config FILE | pqcscan-web version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "web configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-web run --config FILE")
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	secrets, err := loadRuntimeSecrets(config)
	if err != nil {
		return err
	}
	runtime, err := buildRuntime(ctx, config, secrets)
	if err != nil {
		return err
	}
	defer runtime.Close()
	listener, err := net.Listen("tcp4", config.ListenAddress)
	if err != nil {
		return errors.New("pqcscan-web runtime: listener unavailable")
	}
	defer listener.Close()
	server := &http.Server{Handler: runtime.handler, TLSConfig: runtime.tlsConfig, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	serverErrors := make(chan error, 1)
	go func() {
		fmt.Fprintf(output, "pqcscan-web %s evaluation listening on %s\n", app.Version, config.PublicOrigin)
		serverErrors <- server.Serve(tls.NewListener(listener, runtime.tlsConfig))
	}()
	select {
	case err := <-serverErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("pqcscan-web runtime: serving failed")
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return errors.New("pqcscan-web runtime: shutdown failed")
		}
		return nil
	}
}
