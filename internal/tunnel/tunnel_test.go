package tunnel_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myssh/internal/server"
	"myssh/internal/token"
	"myssh/internal/trust"
	"myssh/internal/tunnel"
)

func startMockSSHD(t *testing.T, dialed *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock sshd: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "SSH-2.0-MockSSHD\r\n")
				buf := make([]byte, 1024)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(bytes.ToUpper(buf[:n]))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTestBridgeWithConfig(t *testing.T, dir string, cfgMutator func(*server.Config)) (string, string) {
	t.Helper()
	cert, spki, err := trust.LoadOrCreateCert(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateCert: %v", err)
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	cfg := server.Config{
		ListenAddr:   listenAddr,
		Path:         "/ws",
		TLSCert:      cert,
		RatePerMin:   60,
		Burst:        20,
		PingInterval: 5 * time.Second,
		Logger:       log.New(io.Discard, "", 0),
	}
	cfgMutator(&cfg)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.ListenAndServe(ctx, cfg)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("server shutdown error: %v", err)
		}
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return listenAddr, spki
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("bridge did not become ready on %s", listenAddr)
	return "", ""
}

func startTestBridge(t *testing.T, dir, targetAddr, tok string) (string, string) {
	return startTestBridgeWithConfig(t, dir, func(cfg *server.Config) {
		cfg.TargetAddr = targetAddr
		cfg.Token = tok
	})
}

func TestEndToEndBridgeAndPinning(t *testing.T) {
	var dialed atomic.Int32
	sshdAddr := startMockSSHD(t, &dialed)

	tok, err := token.Generate()
	if err != nil {
		t.Fatalf("token.Generate: %v", err)
	}

	srvDir := t.TempDir()
	listenAddr, spki := startTestBridge(t, srvDir, sshdAddr, tok)
	host, port, _ := net.SplitHostPort(listenAddr)

	knownTLS := filepath.Join(t.TempDir(), "known_tls")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Wrong token must fail with 404 and NEVER touch upstream sshd.
	_, _, err = tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         "/ws",
		Token:        "wrong-token",
		KnownTLSPath: knownTLS,
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected HTTP 404 on wrong token, got: %v", err)
	}
	if dialed.Load() != 0 {
		t.Fatalf("expected 0 upstream dials on unauthorized request, got %d", dialed.Load())
	}

	// 2. Valid token connects, silently pins TLS SPKI, and relays SSH-like stream.
	conn, cleanup, err := tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         "/ws",
		Token:        tok,
		KnownTLSPath: knownTLS,
	})
	if err != nil {
		t.Fatalf("tunnel.Dial failed: %v", err)
	}

	bannerBuf := make([]byte, 64)
	n, err := conn.Read(bannerBuf)
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if got := string(bannerBuf[:n]); !strings.HasPrefix(got, "SSH-2.0-MockSSHD") {
		t.Fatalf("unexpected banner: %q", got)
	}

	if _, err := io.WriteString(conn, "hello tunnel\n"); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	n, err = conn.Read(bannerBuf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if got := string(bannerBuf[:n]); got != "HELLO TUNNEL\n" {
		t.Fatalf("unexpected echoed payload: %q", got)
	}
	cleanup()

	if dialed.Load() != 1 {
		t.Fatalf("expected 1 upstream dial, got %d", dialed.Load())
	}

	pinnedBytes, err := os.ReadFile(knownTLS)
	if err != nil {
		t.Fatalf("read known_tls: %v", err)
	}
	if !strings.Contains(string(pinnedBytes), spki) {
		t.Fatalf("expected known_tls %q to contain %q", string(pinnedBytes), spki)
	}

	// 3. Second connection with matching pinned cert succeeds; mismatched --tls-pin fails.
	conn2, cleanup2, err := tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         "/ws",
		Token:        tok,
		KnownTLSPath: knownTLS,
	})
	if err != nil {
		t.Fatalf("second tunnel.Dial failed: %v", err)
	}
	cleanup2()
	_ = conn2

	// Simulate rotated/MITM cert by starting a second server with a fresh keypair on the same known_tls key.
	srvDir2 := t.TempDir()
	_, _, err = trust.LoadOrCreateCert(filepath.Join(srvDir2, "tls.crt"), filepath.Join(srvDir2, "tls.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateCert 2: %v", err)
	}
	if err := trust.VerifyAndPinSPKI(knownTLS, listenAddr, "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", [][]byte{{0x01}}); err == nil {
		t.Fatal("expected error on invalid pin/cert")
	}

	// Explicit wrong --tls-pin must fail.
	_, _, err = tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         "/ws",
		Token:        tok,
		KnownTLSPath: knownTLS,
		ExpectedPin:  "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if err == nil || !strings.Contains(err.Error(), "SPKI mismatch") {
		t.Fatalf("expected SPKI mismatch error, got: %v", err)
	}
}

func TestEnrollAndUseToken(t *testing.T) {
	var dialed atomic.Int32
	sshdAddr := startMockSSHD(t, &dialed)

	srvDir := t.TempDir()
	enrolledStore, err := token.NewEnrolledStore(filepath.Join(srvDir, "tokens"))
	if err != nil {
		t.Fatal(err)
	}

	listenAddr, _ := startTestBridgeWithConfig(t, srvDir, func(cfg *server.Config) {
		cfg.TargetAddr = sshdAddr
		cfg.Enrolled = enrolledStore
		cfg.EnrollSecret = "TeamSetup@2026"
		cfg.EnrollMaxUses = 1
	})
	host, port, _ := net.SplitHostPort(listenAddr)
	knownTLS := filepath.Join(t.TempDir(), "known_tls")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong setup password -> HTTP 403
	_, err = tunnel.Enroll(ctx, tunnel.EnrollOptions{
		Host:         host,
		Port:         port,
		Secret:       "bad-secret",
		Label:        "bob@mac",
		KnownTLSPath: knownTLS,
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403 for bad enroll secret, got: %v", err)
	}

	// Correct setup password -> receives valid token
	tok, err := tunnel.Enroll(ctx, tunnel.EnrollOptions{
		Host:         host,
		Port:         port,
		Secret:       "TeamSetup@2026",
		Label:        "alice@mac",
		KnownTLSPath: knownTLS,
	})
	if err != nil || tok == "" {
		t.Fatalf("Enroll failed: %v", err)
	}

	// MaxUses=1 reached -> 2nd enrollment rejected with 404
	_, err = tunnel.Enroll(ctx, tunnel.EnrollOptions{
		Host:         host,
		Port:         port,
		Secret:       "TeamSetup@2026",
		Label:        "carol@mac",
		KnownTLSPath: knownTLS,
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected HTTP 404 after max uses exhausted, got: %v", err)
	}

	// Enrolled token works for WebSocket SSH tunnel
	conn, cleanup, err := tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         "/ws",
		Token:        tok,
		KnownTLSPath: knownTLS,
	})
	if err != nil {
		t.Fatalf("tunnel.Dial with enrolled token failed: %v", err)
	}
	defer cleanup()

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "SSH-2.0-MockSSHD") {
		t.Fatalf("expected SSH banner via enrolled token, got %q (err=%v)", string(buf[:n]), err)
	}
}
