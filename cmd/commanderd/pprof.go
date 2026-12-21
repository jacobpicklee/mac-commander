package main

import (
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"strings"
)

// startPprof serves net/http/pprof on MC_PPROF (loopback only), for memory tuning in
// development. Off unless the variable is set.
func startPprof() {
	addr := os.Getenv("MC_PPROF")
	if addr == "" || !strings.HasPrefix(addr, "127.0.0.1:") {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return
	}
	go http.Serve(ln, mux)
}
