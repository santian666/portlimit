VERSION ?= 1.0.4
LDFLAGS := -s -w -X portlimit/internal/daemon.Version=$(VERSION)

.PHONY: all test vet build-amd64 build-arm64 clean

all: build-amd64 build-arm64

test:
	go test -v ./...

vet:
	GOOS=linux GOARCH=amd64 go vet ./...

build-amd64:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/portlimit-linux-amd64 ./cmd/portlimit

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/portlimit-linux-arm64 ./cmd/portlimit

clean:
	rm -rf dist
