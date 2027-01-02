VERSION := 1.1.0
GO      ?= go
LDFLAGS := -s -w
GOFLAGS := -trimpath

.PHONY: build release linux windows windows-legacy test vet clean

build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/serverguard .

release: test linux windows
	cd dist && sha256sum serverguard-* > SHA256SUMS

linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/serverguard-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/serverguard-linux-arm64 .

# Windows Server 2016, 2019, 2022, 2025 (any Go >= 1.21)
windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/serverguard-windows-amd64.exe .

# Windows Server 2012 / 2012 R2 (and also 2016-2025): Go 1.20 is the last
# toolchain that supports them. Usage: make windows-legacy GO=/path/to/go1.20.14/bin/go
windows-legacy:
	@$(GO) version | grep -q 'go1\.20' || { echo "Go 1.20.x required (set GO=...)"; exit 1; }
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o dist/serverguard-windows-2012.exe .

test: vet
	$(GO) test ./...

vet:
	$(GO) vet ./...
	GOOS=windows GOARCH=amd64 $(GO) vet ./...

clean:
	rm -rf dist
