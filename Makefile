.PHONY: build test fuzz demo portfolio-test
build:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan ./cmd/pqcscan
test:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./...
fuzz:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/detector -run '^$$' -fuzz FuzzPythonAnalyzer -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/detector -run '^$$' -fuzz FuzzCStyleAnalyzers -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/repository -run '^$$' -fuzz FuzzPrivateKeyBodyNeverReported -fuzztime 20s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/certificate -run '^$$' -fuzz FuzzPublicPEMParser -fuzztime 10s
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./internal/scanner/manifest -run '^$$' -fuzz FuzzManifestParsers -fuzztime 10s
demo: build
	./bin/pqcscan scan --overwrite --output examples/output testdata/repositories
portfolio-test: build
	./scripts/test-portfolio.sh $(PORTFOLIO)
