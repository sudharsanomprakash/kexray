VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= ghcr.io/sudharsanomprakash/kexray

.PHONY: build test test-live demo image dist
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
# Release archives for every platform, plus SHA-256 checksums, in dist/.
dist:
	rm -rf dist && mkdir -p dist
	for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do \
	  os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o dist/kexray$$ext ./cmd/kexray || exit 1; \
	  tar czf dist/kexray_$(VERSION)_$${os}_$${arch}.tar.gz -C dist kexray$$ext -C .. LICENSE README.md || exit 1; \
	  rm dist/kexray$$ext; \
	done
	cd dist && sha256sum *.tar.gz > checksums.txt
