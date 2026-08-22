package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "provider denial server failed")
		os.Exit(1)
	}
}

func run() error {
	listenAddress := flag.String("listen", "", "explicit loopback listen address")
	flag.Parse()
	if flag.NArg() != 0 || *listenAddress == "" {
		return errors.New("invalid arguments")
	}
	listener, err := net.Listen("tcp4", *listenAddress)
	if err != nil {
		return errors.New("listen unavailable")
	}
	defer listener.Close()
	if address, ok := listener.Addr().(*net.TCPAddr); !ok || !address.IP.IsLoopback() {
		return errors.New("loopback listener required")
	}
	var accepted atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("GET /count", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(writer).Encode(map[string]int64{"requests": accepted.Load()})
	})
	mux.HandleFunc("POST /app/installations/123456/access_tokens", func(writer http.ResponseWriter, request *http.Request) {
		if !validJWT(request.Header.Get("Authorization"), time.Now().UTC()) ||
			request.Header.Get("Content-Type") != "application/json" || !validTokenRequest(request.Body) {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		accepted.Add(1)
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte(`{"error":"provider_unavailable"}`))
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 8192}
	fmt.Println("provider_denial_server_ready")
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func validJWT(authorization string, now time.Time) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorization, prefix) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(authorization, prefix), ".")
	if len(parts) != 3 || parts[2] == "" {
		return false
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}
	var claims struct {
		Issuer   string `json:"iss"`
		IssuedAt int64  `json:"iat"`
		Expires  int64  `json:"exp"`
	}
	if decodeStrict(headerBytes, &header) != nil || decodeStrict(claimsBytes, &claims) != nil ||
		header.Algorithm != "RS256" || header.Type != "JWT" || claims.Issuer != "123456" ||
		claims.IssuedAt > now.Add(time.Minute).Unix() || claims.Expires <= now.Unix() ||
		claims.Expires-claims.IssuedAt > int64(10*time.Minute/time.Second) {
		return false
	}
	return true
}

func validTokenRequest(body io.ReadCloser) bool {
	defer body.Close()
	encoded, err := io.ReadAll(io.LimitReader(body, 4097))
	if err != nil || len(encoded) > 4096 {
		return false
	}
	var payload struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	if decodeStrict(encoded, &payload) != nil || len(payload.RepositoryIDs) != 1 || payload.RepositoryIDs[0] != 654321 ||
		len(payload.Permissions) != 1 || payload.Permissions["contents"] != "read" {
		return false
	}
	return true
}

func decodeStrict(encoded []byte, destination any) error {
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}
