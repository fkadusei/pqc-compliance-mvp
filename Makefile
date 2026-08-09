.PHONY: build test demo portfolio-test
build:
	env GOCACHE=$(CURDIR)/.cache/go-build go build -o bin/pqcscan ./cmd/pqcscan
test:
	env GOCACHE=$(CURDIR)/.cache/go-build go test ./...
demo: build
	./bin/pqcscan scan --output examples/output testdata/repositories
portfolio-test: build
	./scripts/test-portfolio.sh $(PORTFOLIO)
