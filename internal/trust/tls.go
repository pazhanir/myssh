package trust

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var knownMu sync.Mutex

// SPKIFingerprint returns the sha256:<base64> digest of a certificate's SubjectPublicKeyInfo.
func SPKIFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + base64.StdEncoding.EncodeToString(sum[:])
}

// LoadOrCreateCert loads a persistent TLS keypair from disk or generates a new
// self-signed ECDSA P-256 certificate, returning the certificate and its SPKI fingerprint.
func LoadOrCreateCert(certPath, keyPath string) (tls.Certificate, string, error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return tls.Certificate{}, "", fmt.Errorf("load TLS keypair: %w", err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				return tls.Certificate{}, "", fmt.Errorf("parse leaf certificate: %w", err)
			}
			return pair, SPKIFingerprint(leaf), nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate ECDSA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().Add(-time.Hour)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "mysshd"},
		NotBefore:    now,
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("marshal EC key: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("mkdir cert dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("mkdir key dir: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", fmt.Errorf("write key: %w", err)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse generated keypair: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("parse generated leaf: %w", err)
	}
	return pair, SPKIFingerprint(leaf), nil
}

// VerifyAndPinSPKI validates the peer's leaf certificate SPKI fingerprint against
// expectedPin (if non-empty) or a silent TOFU pin store at knownPath.
func VerifyAndPinSPKI(knownPath, targetKey, expectedPin string, rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return errors.New("server presented no TLS certificate")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse server certificate: %w", err)
	}
	actual := SPKIFingerprint(leaf)

	if expectedPin != "" {
		if !strings.HasPrefix(expectedPin, "sha256:") {
			expectedPin = "sha256:" + expectedPin
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedPin)) != 1 {
			return fmt.Errorf("TLS SPKI mismatch for %s: got %s, expected %s", targetKey, actual, expectedPin)
		}
		return nil
	}

	knownMu.Lock()
	defer knownMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(knownPath), 0o700); err != nil {
		return fmt.Errorf("create trust dir: %w", err)
	}

	pinned, found, err := lookupPin(knownPath, targetKey)
	if err != nil {
		return err
	}
	if found {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(pinned)) != 1 {
			return fmt.Errorf(
				"REMOTE TLS PUBLIC KEY CHANGED for %s!\nPinned: %s\nActual: %s\nIf the server certificate was intentionally rotated, remove the entry in %s",
				targetKey, pinned, actual, knownPath,
			)
		}
		return nil
	}

	f, err := os.OpenFile(knownPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open known_tls: %w", err)
	}
	defer f.Close()

	if _, err := fmt.Fprintf(f, "%s %s\n", targetKey, actual); err != nil {
		return fmt.Errorf("write known_tls: %w", err)
	}
	return nil
}

func lookupPin(knownPath, targetKey string) (string, bool, error) {
	f, err := os.Open(knownPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read known_tls: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == targetKey {
			return fields[1], true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", false, fmt.Errorf("scan known_tls: %w", err)
	}
	return "", false, nil
}
