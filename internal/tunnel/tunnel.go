package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"myssh/internal/server"
	"myssh/internal/trust"
	"myssh/internal/wsconn"
)

type Options struct {
	Host         string
	Port         string
	Path         string
	Token        string
	KnownTLSPath string
	ExpectedPin  string
	DialTimeout  time.Duration
	PingInterval time.Duration
}

// Dial establishes a pinned TLS + WebSocket tunnel to mysshd and returns a net.Conn.
func Dial(ctx context.Context, opts Options) (net.Conn, context.CancelFunc, error) {
	if opts.Port == "" {
		opts.Port = "443"
	}
	if opts.Path == "" {
		opts.Path = "/ws"
	}
	if !strings.HasPrefix(opts.Path, "/") {
		opts.Path = "/" + opts.Path
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}
	if opts.PingInterval == 0 {
		opts.PingInterval = wsconn.DefaultPingInterval
	}

	targetAddr := net.JoinHostPort(opts.Host, opts.Port)

	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: opts.DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			// Raw IP connections have no DNS domain for WebPKI validation;
			// VerifyPeerCertificate enforces strict SPKI pinning instead.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return trust.VerifyAndPinSPKI(opts.KnownTLSPath, targetAddr, opts.ExpectedPin, rawCerts)
			},
		},
	}

	wsURL := (&url.URL{
		Scheme: "wss",
		Host:   targetAddr,
		Path:   opts.Path,
	}).String()

	headers := http.Header{}
	if opts.Token != "" {
		headers.Set(server.TokenHeader, opts.Token)
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer dialCancel()

	ws, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr},
		HTTPHeader: headers,
	})
	if err != nil {
		tr.CloseIdleConnections()
		if resp != nil {
			return nil, nil, fmt.Errorf("websocket dial %s (HTTP %d): %w", wsURL, resp.StatusCode, err)
		}
		return nil, nil, fmt.Errorf("websocket dial %s: %w", wsURL, err)
	}

	nc, cancel := wsconn.Wrap(ctx, ws, opts.PingInterval)
	cleanup := func() {
		cancel()
		_ = nc.Close()
		tr.CloseIdleConnections()
	}
	return nc, cleanup, nil
}

// RelayStdio pumps bytes between stdin/stdout and conn without blocking on stdin
// after the remote tunnel side closes.
func RelayStdio(ctx context.Context, conn net.Conn, stdin io.Reader, stdout io.Writer) error {
	errCh := make(chan error, 2)
	var localClosing atomic.Bool

	// Server -> stdout: when this completes, the SSH server has disconnected.
	go func() {
		_, err := io.Copy(stdout, conn)
		errCh <- err
	}()

	// stdin -> Server: when local ssh closes stdin, close the tunnel cleanly.
	go func() {
		_, err := io.Copy(conn, stdin)
		if err == nil || errors.Is(err, io.EOF) {
			localClosing.Store(true)
		}
		_ = conn.Close()
		errCh <- err
	}()

	select {
	case <-ctx.Done():
		localClosing.Store(true)
		_ = conn.Close()
		return nil
	case err := <-errCh:
		if localClosing.Load() && (err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "context canceled")) {
			_ = conn.Close()
			return nil
		}
		localClosing.Store(true)
		_ = conn.Close()
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
}
