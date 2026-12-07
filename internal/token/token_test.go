package token

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrolledStorePersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens")
	s1, err := NewEnrolledStore(path)
	if err != nil {
		t.Fatalf("NewEnrolledStore: %v", err)
	}

	tok, err := s1.Issue("alice@macbook")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !s1.Validate(tok) {
		t.Fatal("expected freshly issued token to validate")
	}
	if s1.Validate("wrong-token") {
		t.Fatal("expected wrong token to fail")
	}

	// Reload from disk to verify SHA-256 persistence (no plaintext stored).
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read tokens file: %v", err)
	}
	if strings.Contains(string(raw), tok) {
		t.Fatal("tokens file should store SHA-256 hash, not plaintext token")
	}

	s2, err := NewEnrolledStore(path)
	if err != nil {
		t.Fatalf("reload NewEnrolledStore: %v", err)
	}
	if !s2.Validate(tok) {
		t.Fatal("expected reloaded store to validate persisted token")
	}
}

func TestResolveClientForHostPrecedence(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "token"), []byte("shared-tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveHostToken(baseDir, "178.105.61.209", "host-tok"); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MYSSH_TOKEN", "")
	got, err := ResolveClientForHost("", "", baseDir, "178.105.61.209")
	if err != nil || got != "host-tok" {
		t.Fatalf("expected host-tok, got %q (err=%v)", got, err)
	}

	got, err = ResolveClientForHost("", "", baseDir, "10.0.0.2")
	if err != nil || got != "shared-tok" {
		t.Fatalf("expected shared-tok fallback, got %q (err=%v)", got, err)
	}

	t.Setenv("MYSSH_TOKEN", "env-tok")
	got, err = ResolveClientForHost("", "", baseDir, "178.105.61.209")
	if err != nil || got != "env-tok" {
		t.Fatalf("expected env-tok, got %q (err=%v)", got, err)
	}

	got, err = ResolveClientForHost("flag-tok", "", baseDir, "178.105.61.209")
	if err != nil || got != "flag-tok" {
		t.Fatalf("expected flag-tok, got %q (err=%v)", got, err)
	}
}
