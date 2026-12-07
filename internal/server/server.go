package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"myssh/internal/ratelimit"
	"myssh/internal/token"
	"myssh/internal/wsconn"
)

const TokenHeader = "X-MySSH-Token"

type Config struct {
	ListenAddr    string
	TargetAddr    string
	Token         string
	Enrolled      *token.EnrolledStore
	EnrollSecret  string
	EnrollTTL     time.Duration
	EnrollMaxUses int
	EnrollPath    string
	Path          string
	TLSCert       tls.Certificate
	MinTLS        uint16
	Transparent   bool
	RatePerMin    int
	Burst         int
	PingInterval  time.Duration
	Logger        *log.Logger
}

type Bridge struct {
	cfg           Config
	baseCtx       context.Context
	limiter       *ratelimit.IPLimiter
	enrollLimiter *ratelimit.IPLimiter
	enrollMu      sync.Mutex
	enrollStart   time.Time
	enrollUsed    int
}

func NewBridge(baseCtx context.Context, cfg Config) *Bridge {
	if cfg.Path == "" {
		cfg.Path = "/ws"
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	cfg.Path = strings.TrimRight(cfg.Path, "/")
	if cfg.Path == "" {
		cfg.Path = "/ws"
	}
	if cfg.EnrollPath == "" {
		cfg.EnrollPath = "/enroll"
	}
	if !strings.HasPrefix(cfg.EnrollPath, "/") {
		cfg.EnrollPath = "/" + cfg.EnrollPath
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = wsconn.DefaultPingInterval
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	return &Bridge{
		cfg:           cfg,
		baseCtx:       baseCtx,
		limiter:       ratelimit.NewIPLimiter(cfg.RatePerMin, cfg.Burst),
		enrollLimiter: ratelimit.NewIPLimiter(2, 5), // strict brute-force limit on /enroll
		enrollStart:   time.Now(),
	}
}

func (b *Bridge) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := extractIP(r.RemoteAddr)

		if r.URL.Path == b.cfg.EnrollPath {
			b.handleEnroll(w, r, clientIP)
			return
		}

		if !b.limiter.Allow(clientIP) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		if !b.authorized(r) {
			http.NotFound(w, r)
			return
		}

		dialCtx, dialCancel := context.WithTimeout(r.Context(), 5*time.Second)
		targetConn, err := dialUpstream(dialCtx, b.cfg.TargetAddr, clientIP, b.cfg.Transparent, b.cfg.Logger)
		dialCancel()
		if err != nil {
			b.cfg.Logger.Printf("bridge dial failed client=%s target=%s err=%v", clientIP, b.cfg.TargetAddr, err)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}

		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			_ = targetConn.Close()
			b.cfg.Logger.Printf("ws accept failed client=%s err=%v", clientIP, err)
			return
		}

		wsNetConn, cancel := wsconn.Wrap(b.baseCtx, ws, b.cfg.PingInterval)
		defer cancel()

		start := time.Now()
		b.cfg.Logger.Printf("session open client=%s target=%s", clientIP, b.cfg.TargetAddr)
		relayErr := wsconn.Relay(b.baseCtx, wsNetConn, targetConn)
		if relayErr != nil {
			b.cfg.Logger.Printf("session close client=%s dur=%s err=%v", clientIP, time.Since(start).Round(time.Millisecond), relayErr)
		} else {
			b.cfg.Logger.Printf("session close client=%s dur=%s", clientIP, time.Since(start).Round(time.Millisecond))
		}
	})
}

type enrollRequest struct {
	Secret string `json:"secret"`
	Label  string `json:"label"`
}

type enrollResponse struct {
	Token string `json:"token"`
}

func (b *Bridge) handleEnroll(w http.ResponseWriter, r *http.Request, clientIP string) {
	if b.cfg.EnrollSecret == "" || b.cfg.Enrolled == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !b.enrollLimiter.Allow(clientIP) {
		b.cfg.Logger.Printf("enroll rate-limited client=%s", clientIP)
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	if b.cfg.EnrollTTL > 0 && time.Since(b.enrollStart) > b.cfg.EnrollTTL {
		http.NotFound(w, r)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req enrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !token.Equal(req.Secret, b.cfg.EnrollSecret) {
		b.cfg.Logger.Printf("enroll denied client=%s", clientIP)
		http.Error(w, "invalid setup password", http.StatusForbidden)
		return
	}

	b.enrollMu.Lock()
	if b.cfg.EnrollTTL > 0 && time.Since(b.enrollStart) > b.cfg.EnrollTTL {
		b.enrollMu.Unlock()
		http.NotFound(w, r)
		return
	}
	if b.cfg.EnrollMaxUses > 0 && b.enrollUsed >= b.cfg.EnrollMaxUses {
		b.enrollMu.Unlock()
		http.NotFound(w, r)
		return
	}
	tok, err := b.cfg.Enrolled.Issue(req.Label)
	if err == nil {
		b.enrollUsed++
	}
	b.enrollMu.Unlock()

	if err != nil {
		b.cfg.Logger.Printf("enroll issue failed client=%s err=%v", clientIP, err)
		http.Error(w, "enrollment failed", http.StatusInternalServerError)
		return
	}

	b.cfg.Logger.Printf("enroll ok client=%s label=%q", clientIP, req.Label)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(enrollResponse{Token: tok})
}

func (b *Bridge) authorized(r *http.Request) bool {
	var cand string
	if r.URL.Path == b.cfg.Path {
		cand = r.Header.Get(TokenHeader)
	} else {
		prefix := b.cfg.Path + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			return false
		}
		cand = strings.TrimPrefix(r.URL.Path, prefix)
	}
	if token.Equal(cand, b.cfg.Token) {
		return true
	}
	return b.cfg.Enrolled != nil && b.cfg.Enrolled.Validate(cand)
}

func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// ListenAndServe starts the TLS WebSocket bridge and shuts down gracefully when ctx is cancelled.
func ListenAndServe(ctx context.Context, cfg Config) error {
	minTLS := cfg.MinTLS
	if minTLS == 0 {
		minTLS = tls.VersionTLS12
	}

	bridge := NewBridge(ctx, cfg)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           bridge.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cfg.TLSCert},
			MinVersion:   minTLS,
		},
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, srv.TLSConfig)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(tlsLn)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
