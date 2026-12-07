package shim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveShimBinDirHomebrewCellar(t *testing.T) {
	root := t.TempDir()
	cellarBin := filepath.Join(root, "Cellar", "myssh", "0.1.1", "bin")
	optLibexec := filepath.Join(root, "opt", "myssh", "libexec", "bin")
	if err := os.MkdirAll(cellarBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(optLibexec, 0o755); err != nil {
		t.Fatal(err)
	}
	selfExe := filepath.Join(cellarBin, "myssh")
	if err := os.WriteFile(selfExe, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(optLibexec, "ssh"), []byte("shim"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveShimBinDir(selfExe, filepath.Join(root, "fallback"))
	if err != nil {
		t.Fatalf("ResolveShimBinDir: %v", err)
	}
	if got != optLibexec {
		t.Fatalf("got %q, want %q", got, optLibexec)
	}
}

func TestResolveShimBinDirFallbackCreatesSymlinks(t *testing.T) {
	root := t.TempDir()
	rawBin := filepath.Join(root, "downloads", "myssh")
	if err := os.MkdirAll(filepath.Dir(rawBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	fb := filepath.Join(root, ".local", "bin")
	got, err := ResolveShimBinDir(rawBin, fb)
	if err != nil {
		t.Fatalf("ResolveShimBinDir fallback: %v", err)
	}
	if got != fb {
		t.Fatalf("got %q, want %q", got, fb)
	}
	for _, name := range []string{"ssh", "scp", "sftp"} {
		target, err := os.Readlink(filepath.Join(fb, name))
		if err != nil || target != rawBin {
			t.Fatalf("expected symlink %s -> %s, got %q (err=%v)", name, rawBin, target, err)
		}
	}
}

func TestPathHasDirBeforeSystem(t *testing.T) {
	d := "/opt/homebrew/opt/myssh/libexec/bin"
	if !PathHasDirBeforeSystem(d+":/usr/bin:/bin", d) {
		t.Fatal("expected true when shim dir is before /usr/bin")
	}
	if PathHasDirBeforeSystem("/usr/bin:"+d+":/bin", d) {
		t.Fatal("expected false when /usr/bin comes before shim dir")
	}
	if PathHasDirBeforeSystem("/usr/bin:/bin", d) {
		t.Fatal("expected false when shim dir is absent")
	}
}

func TestEnsurePathInProfileIdempotent(t *testing.T) {
	profile := filepath.Join(t.TempDir(), ".zshrc")
	if err := os.WriteFile(profile, []byte("export FOO=bar\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	shimDir := "/opt/homebrew/opt/myssh/libexec/bin"
	added, err := EnsurePathInProfile(profile, shimDir)
	if err != nil || !added {
		t.Fatalf("first EnsurePathInProfile: added=%v err=%v", added, err)
	}

	added2, err := EnsurePathInProfile(profile, shimDir)
	if err != nil || added2 {
		t.Fatalf("second EnsurePathInProfile should be no-op: added=%v err=%v", added2, err)
	}

	data, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	want := `export PATH="/opt/homebrew/opt/myssh/libexec/bin:$PATH"`
	if strings.Count(string(data), want) != 1 {
		t.Fatalf("unexpected profile contents:\n%s", string(data))
	}
}
