package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"myssh/internal/server"
	"myssh/internal/token"
	"myssh/internal/trust"
	"myssh/internal/wsconn"
)

var version = "dev"

func defaultStateDir() string {
	if os.Geteuid() == 0 {
		return "/etc/myssh"
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".myssh"
	}
	return filepath.Join(home, ".myssh")
}

func envDuration(key string) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			return d
		}
	}
	return 0
}

func envInt(key string) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			return n
		}
	}
	return 0
}

func main() {
	stateDir := defaultStateDir()

	listenAddr := flag.String("listen", ":8443", "TLS listen address")
	targetAddr := flag.String("target", "127.0.0.1:22", "Upstream sshd TCP address")
	wsPath := flag.String("path", "/ws", "WebSocket endpoint path")
	certDir := flag.String("cert-dir", stateDir, "Directory for tls.crt, tls.key, token, and tokens")
	tokenFlag := flag.String("token", os.Getenv("MYSSHD_TOKEN"), "Pre-shared auth token (or MYSSHD_TOKEN)")
	tokenFile := flag.String("token-file", "", "Path to token file (defaults to <cert-dir>/token)")
	tokensFile := flag.String("tokens-file", "", "Path to enrolled tokens file (defaults to <cert-dir>/tokens)")
	enrollSecret := flag.String("enroll-secret", os.Getenv("MYSSHD_ENROLL_SECRET"), "Setup password for `myssh init` enrollment (or MYSSHD_ENROLL_SECRET)")
	enrollSecretFile := flag.String("enroll-secret-file", "", "Path to enrollment setup password file (defaults to <cert-dir>/enroll-secret)")
	enrollTTL := flag.Duration("enroll-ttl", envDuration("MYSSHD_ENROLL_TTL"), "Optional enrollment window duration (0 = no expiry)")
	enrollUses := flag.Int("enroll-uses", envInt("MYSSHD_ENROLL_USES"), "Optional max enrollments allowed (0 = unlimited)")
	tls13Only := flag.Bool("tls13-only", false, "Require TLS 1.3 minimum")
	transparent := flag.Bool("transparent", false, "Use Linux IP_TRANSPARENT to preserve client IP to sshd (requires CAP_NET_ADMIN + policy routing)")
	rateLimit := flag.Int("rate-limit", 20, "Max connection attempts per minute per IP")
	burst := flag.Int("burst", 10, "Per-IP burst size")
	showToken := flag.Bool("show-token", false, "Print active auth token on startup")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mysshd %s\n", version)
		return
	}

	logger := log.New(os.Stderr, "[mysshd] ", log.LstdFlags)

	certPath := filepath.Join(*certDir, "tls.crt")
	keyPath := filepath.Join(*certDir, "tls.key")
	tlsCert, spki, err := trust.LoadOrCreateCert(certPath, keyPath)
	if err != nil {
		logger.Fatalf("TLS setup failed: %v", err)
	}

	tok := strings.TrimSpace(*tokenFlag)
	tokPath := *tokenFile
	if tokPath == "" {
		tokPath = filepath.Join(*certDir, "token")
	}
	created := false
	if tok == "" {
		tok, created, err = token.LoadOrCreate(tokPath)
		if err != nil {
			logger.Fatalf("token setup failed: %v", err)
		}
	}

	enrolledPath := *tokensFile
	if enrolledPath == "" {
		enrolledPath = filepath.Join(*certDir, "tokens")
	}
	enrolledStore, err := token.NewEnrolledStore(enrolledPath)
	if err != nil {
		logger.Fatalf("enrolled tokens store failed: %v", err)
	}

	secret := strings.TrimSpace(*enrollSecret)
	if secret == "" {
		sf := *enrollSecretFile
		if sf == "" {
			sf = filepath.Join(*certDir, "enroll-secret")
		}
		if data, err := os.ReadFile(sf); err == nil {
			secret = strings.TrimSpace(string(data))
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.Fatalf("read enroll secret file: %v", err)
		}
	}

	minTLS := uint16(tls.VersionTLS12)
	if *tls13Only {
		minTLS = tls.VersionTLS13
	}

	logger.Printf("listening=%s target=%s path=%s tls_spki=%s", *listenAddr, *targetAddr, *wsPath, spki)
	if created || *showToken {
		logger.Printf("auth_token=%s (saved in %s)", tok, tokPath)
	} else {
		logger.Printf("auth_token loaded from %s (pass --show-token to print)", tokPath)
	}
	if secret != "" {
		logger.Printf("enroll=enabled path=/enroll ttl=%s max_uses=%d store=%s", *enrollTTL, *enrollUses, enrolledPath)
	} else {
		logger.Printf("enroll=disabled (set MYSSHD_ENROLL_SECRET or %s to enable `myssh init`)", filepath.Join(*certDir, "enroll-secret"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := server.Config{
		ListenAddr:    *listenAddr,
		TargetAddr:    *targetAddr,
		Token:         tok,
		Enrolled:      enrolledStore,
		EnrollSecret:  secret,
		EnrollTTL:     *enrollTTL,
		EnrollMaxUses: *enrollUses,
		Path:          *wsPath,
		TLSCert:       tlsCert,
		MinTLS:        minTLS,
		Transparent:   *transparent,
		RatePerMin:    *rateLimit,
		Burst:         *burst,
		PingInterval:  wsconn.DefaultPingInterval,
		Logger:        logger,
	}

	if err := server.ListenAndServe(ctx, cfg); err != nil {
		logger.Fatalf("server exited with error: %v", err)
	}
}
