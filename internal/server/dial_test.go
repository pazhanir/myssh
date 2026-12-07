package server

import (
	"context"
	"io"
	"log"
	"net"
	"testing"
)

func TestDialUpstreamNonTransparent(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, _ = io.WriteString(c, "ok")
			_ = c.Close()
		}
	}()

	conn, err := dialUpstream(context.Background(), ln.Addr().String(), "203.0.113.10", false, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("dialUpstream: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("got %q, want ok", string(buf[:n]))
	}
}
