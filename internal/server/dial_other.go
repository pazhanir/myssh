//go:build !linux

package server

import (
	"context"
	"log"
	"net"
	"time"
)

func dialUpstream(ctx context.Context, targetAddr, _ string, transparent bool, logger *log.Logger) (net.Conn, error) {
	if transparent && logger != nil {
		logger.Printf("transparent mode is only supported on Linux; using normal local dial")
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", targetAddr)
}
