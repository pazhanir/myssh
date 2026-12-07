package token

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Generate returns a 256-bit URL-safe random token.
func Generate() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// LoadOrCreate reads a token from path or creates and persists a new one with 0600 mode.
func LoadOrCreate(path string) (string, bool, error) {
	if data, err := os.ReadFile(path); err == nil {
		tok := strings.TrimSpace(string(data))
		if tok == "" {
			return "", false, fmt.Errorf("token file %s is empty", path)
		}
		return tok, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("read token file: %w", err)
	}

	tok, err := Generate()
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, fmt.Errorf("mkdir token dir: %w", err)
	}
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("write token file: %w", err)
	}
	return tok, true, nil
}

// HostTokenPath returns the per-host token file path under baseDir/tokens/.
func HostTokenPath(baseDir, host string) string {
	r := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "..", "_")
	safe := r.Replace(strings.TrimSpace(host))
	if safe == "" {
		safe = "default"
	}
	return filepath.Join(baseDir, "tokens", safe)
}

// SaveHostToken writes a per-host enrolled token with 0600 permissions.
func SaveHostToken(baseDir, host, tok string) (string, error) {
	p := HostTokenPath(baseDir, host)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", fmt.Errorf("mkdir tokens dir: %w", err)
	}
	if err := os.WriteFile(p, []byte(strings.TrimSpace(tok)+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write host token: %w", err)
	}
	return p, nil
}

// ResolveClientForHost resolves the client auth token from flag, MYSSH_TOKEN env,
// tokenFile, baseDir/tokens/<host>, or baseDir/token.
func ResolveClientForHost(flagVal, tokenFile, baseDir, host string) (string, error) {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(os.Getenv("MYSSH_TOKEN")); v != "" {
		return v, nil
	}
	if tokenFile != "" {
		return readNonEmpty(tokenFile)
	}

	if host != "" && baseDir != "" {
		hostPath := HostTokenPath(baseDir, host)
		if tok, err := readNonEmpty(hostPath); err == nil {
			return tok, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}

	defaultPath := filepath.Join(baseDir, "token")
	if tok, err := readNonEmpty(defaultPath); err == nil {
		return tok, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if host != "" {
		return "", fmt.Errorf("no token for %s; run: myssh init %s", host, host)
	}
	return "", fmt.Errorf("no client token found in %s", defaultPath)
}

func readNonEmpty(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return tok, nil
}

// Equal performs constant-time comparison between two tokens.
func Equal(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// EnrolledStore manages SHA-256 hashes of per-client tokens issued via /enroll.
type EnrolledStore struct {
	mu     sync.RWMutex
	path   string
	hashes [][]byte // raw 32-byte SHA-256 digests
}

// NewEnrolledStore loads an enrolled-tokens file (or initializes an empty store if missing).
func NewEnrolledStore(path string) (*EnrolledStore, error) {
	s := &EnrolledStore{path: path}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open enrolled tokens: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		digest, err := hex.DecodeString(fields[0])
		if err != nil || len(digest) != sha256.Size {
			continue
		}
		s.hashes = append(s.hashes, digest)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan enrolled tokens: %w", err)
	}
	return s, nil
}

// Issue creates a new 256-bit token, persists its SHA-256 hash, and returns the plaintext token.
func (s *EnrolledStore) Issue(label string) (string, error) {
	tok, err := Generate()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(tok))
	cleanLabel := sanitizeLabel(label)
	ts := time.Now().UTC().Format(time.RFC3339)

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return "", fmt.Errorf("mkdir tokens dir: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return "", fmt.Errorf("open enrolled tokens for append: %w", err)
	}
	defer f.Close()

	if _, err := fmt.Fprintf(f, "%s %s %s\n", hex.EncodeToString(sum[:]), ts, cleanLabel); err != nil {
		return "", fmt.Errorf("write enrolled token: %w", err)
	}

	digestCopy := make([]byte, sha256.Size)
	copy(digestCopy, sum[:])
	s.hashes = append(s.hashes, digestCopy)
	return tok, nil
}

// Validate checks candidate against all enrolled token hashes in constant time.
func (s *EnrolledStore) Validate(candidate string) bool {
	if s == nil || candidate == "" {
		return false
	}
	sum := sha256.Sum256([]byte(candidate))

	s.mu.RLock()
	defer s.mu.RUnlock()

	var match int
	for _, h := range s.hashes {
		match |= subtle.ConstantTimeCompare(sum[:], h)
	}
	return match == 1
}

func sanitizeLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == ' ' || r == '\t' {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "client"
	}
	return s
}
