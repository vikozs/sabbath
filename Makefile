BINARY := sabbath
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test vet fmt install snapshot clean
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) ./cmd/sabbath
test:
	go test ./...
vet:
	go vet ./...
fmt:
	gofmt -l -w .
install: build
	install -m 0755 $(BINARY) $(HOME)/bin/$(BINARY)
snapshot:
	goreleaser release --snapshot --clean --skip=publish
clean:
	rm -rf dist $(BINARY)
