//go:build tools

// Package internal pins modules that components import, so `go mod tidy` keeps them
// while those components are being written in parallel. Never built.
package internal

import (
	_ "github.com/coder/websocket"
	_ "github.com/modelcontextprotocol/go-sdk/mcp"
	_ "golang.org/x/crypto/argon2"
	_ "golang.org/x/sys/unix"
)
