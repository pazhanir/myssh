package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"myssh/internal/trust"
)

type EnrollOptions struct {
	Host         string
	Port         string
	EnrollPath   string
	Secret       string
	Label        string
	KnownTLSPath string
	ExpectedPin  string
	DialTimeout  time.Duration
}

// Enroll exchanges a server setup password over pinned TLS for a unique client token.
func Enroll(ctx context.Context, opts EnrollOptions) (string, error) {
	if opts.Port == "" {
		opts.Port = "8443"
	}
	if opts.EnrollPath == "" {
		opts.EnrollPath = "/enroll"
	}
	if !strings.HasPrefix(opts.EnrollPath, "/") {
		opts.EnrollPath = "/" + opts.EnrollPath
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 15 * time.Second
	}

	targetAddr := net.JoinHostPort(opts.Host, opts.Port)

	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: opts.DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return trust.VerifyAndPinSPKI(opts.KnownTLSPath, targetAddr, opts.ExpectedPin, rawCerts)
			},
		},
	}
	defer tr.CloseIdleConnections()

	payload, err := json.Marshal(struct {
		Secret string `json:"secret"`
		Label  string `json:"label"`
	}{
		Secret: opts.Secret,
		Label:  opts.Label,
	})
	if err != nil {
		return "", err
	}

	endpoint := (&url.URL{
		Scheme: "https",
		Host:   targetAddr,
		Path:   opts.EnrollPath,
	}).String()

	reqCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", fmt.Errorf("enroll request to %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = resp.Status
		}
		return "", fmt.Errorf("enrollment failed (HTTP %d): %s", resp.StatusCode, msg)
	}

	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode enroll response: %w", err)
	}
	if strings.TrimSpace(out.Token) == "" {
		return "", fmt.Errorf("server returned empty token")
	}
	return strings.TrimSpace(out.Token), nil
}
