VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= ghcr.io/sudharsanomprakash/kexray

.PHONY: build test test-live demo image
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o kexray ./cmd/kexray
test:
	go vet ./...
	go test ./...
# Live capture test needs CAP_NET_RAW.
test-live:
	sudo -E env "PATH=$$PATH" go test -run TestLiveLoopback -v ./internal/capture/
demo: build
	./kexray demo
image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .
