GO ?= go
CGO_ENABLED ?= 0
export GOFLAGS
LDFLAGS ?=
BIN_DIR ?= bin
.PHONY: build test test-race vet fmt
build:
	mkdir -p "$(BIN_DIR)" && CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -buildvcs=false -ldflags="$(LDFLAGS) -buildid= -B none" -o "$(BIN_DIR)/workspace-publisher" ./cmd/workspace-publisher
test: ; $(GO) test -cover ./...
test-race: ; $(GO) test -race -cover ./...
vet: ; $(GO) vet ./...
fmt: ; gofmt -w .
