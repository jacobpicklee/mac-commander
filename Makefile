# Mac Commander. `make` builds the daemon; `make test` runs every package's tests.
VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X maccommander/internal/app.Version=$(VERSION)
BIN := bin

.PHONY: all build check test vet fmt dev clean cert install uninstall purge

all: build

build:
	@mkdir -p $(BIN)
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN)/commanderd ./cmd/commanderd

test:
	go test ./...

vet:
	go vet ./...

# Everything a change must pass.
check:
	@files=$$(gofmt -l cmd internal web); [ -z "$$files" ] || { echo "not formatted (run make fmt):" $$files >&2; exit 1; }
	go vet ./...
	go test ./...

fmt:
	gofmt -w cmd internal web

# Runs the daemon against a throwaway data folder (never the real one).
dev: build
	@mkdir -p build/dev
	MC_ROOT=$(CURDIR)/build/dev $(BIN)/commanderd -v

clean:
	rm -rf $(BIN) build

# Install as a LaunchAgent (~/Applications/MacCommander, no admin rights). Set
# MC_DISCORD_ENABLE=1 to let the installed daemon connect the Discord bot.
# A stable self-signed code-signing identity (D10), so macOS keeps grants across rebuilds.
cert:
	@packaging/cert.sh

install: build cert
	sh packaging/install.sh $(BIN)/commanderd $(VERSION)

uninstall:
	sh packaging/uninstall.sh

purge:
	sh packaging/uninstall.sh --purge
