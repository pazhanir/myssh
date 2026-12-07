//go:build linux

package server

import (
	"context"
	"log"
	"net"
	"syscall"
	"time"
)

const ipv6Transparent = 75 // IPV6_TRANSPARENT on Linux

func dialUpstream(ctx context.Context, targetAddr, clientIP string, transparent bool, logger *log.Logger) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	if !transparent {
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	ip := net.ParseIP(clientIP)
	targetTCP, err := net.ResolveTCPAddr("tcp", targetAddr)
	if ip == nil || err != nil || targetTCP == nil {
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	targetIsV4 := targetTCP.IP != nil && targetTCP.IP.To4() != nil
	clientIsV4 := ip.To4() != nil
	if targetIsV4 != clientIsV4 {
		if logger != nil {
			logger.Printf("transparent dial skipped (IP family mismatch client=%s target=%s)", clientIP, targetAddr)
		}
		return d.DialContext(ctx, "tcp", targetAddr)
	}

	td := &net.Dialer{
		Timeout:   5 * time.Second,
		LocalAddr: &net.TCPAddr{IP: ip, Port: 0},
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if clientIsV4 {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
				} else {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_IPV6, ipv6Transparent, 1)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return td.DialContext(ctx, "tcp", targetAddr)
}
