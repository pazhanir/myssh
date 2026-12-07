package shim

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ResolveShimBinDir finds the directory containing the ssh/scp/sftp symlinks
// for selfExe, preferring Homebrew's opt/myssh/libexec/bin when installed via Homebrew,
// or creating symlinks in fallbackDir (~/.local/bin) if none exist yet.
func ResolveShimBinDir(selfExe, fallbackDir string) (string, error) {
	binDir := filepath.Dir(selfExe)

	// 1. Homebrew Cellar layout: <prefix>/Cellar/myssh/<ver>/bin/myssh
	//    Prefer stable <prefix>/opt/myssh/libexec/bin symlink so upgrades keep working.
	parent1 := filepath.Dir(binDir)        // <prefix>/Cellar/myssh/<ver>
	parent2 := filepath.Dir(parent1)       // <prefix>/Cellar/myssh
	parent3 := filepath.Dir(parent2)       // <prefix>/Cellar
	if filepath.Base(parent3) == "Cellar" {
		prefix := filepath.Dir(parent3)
		optLibexec := filepath.Join(prefix, "opt", "myssh", "libexec", "bin")
		if hasExecutable(filepath.Join(optLibexec, "ssh")) {
			return optLibexec, nil
		}
	}

	// 2. Generic <prefix>/bin/myssh with sibling <prefix>/libexec/bin/ssh
	siblingLibexec := filepath.Join(parent1, "libexec", "bin")
	if hasExecutable(filepath.Join(siblingLibexec, "ssh")) {
		return siblingLibexec, nil
	}

	// 3. Direct symlinks beside myssh (e.g. ~/.local/bin/ssh -> myssh)
	if hasExecutable(filepath.Join(binDir, "ssh")) {
		return binDir, nil
	}

	// 4. Fallback: create ssh/scp/sftp symlinks in fallbackDir (~/.local/bin)
	if fallbackDir == "" {
		return "", errors.New("no shim directory found")
	}
	if err := os.MkdirAll(fallbackDir, 0o755); err != nil {
		return "", fmt.Errorf("create fallback shim dir: %w", err)
	}
	for _, name := range []string{"ssh", "scp", "sftp"} {
		link := filepath.Join(fallbackDir, name)
		_ = os.Remove(link)
		if err := os.Symlink(selfExe, link); err != nil {
			return "", fmt.Errorf("create %s symlink: %w", link, err)
		}
	}
	return fallbackDir, nil
}

func hasExecutable(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir() && info.Mode()&0o111 != 0
}

// PathHasDirBeforeSystem reports whether dir appears in pathEnv before /usr/bin.
func PathHasDirBeforeSystem(pathEnv, dir string) bool {
	cleanDir := filepath.Clean(dir)
	for _, entry := range filepath.SplitList(pathEnv) {
		c := filepath.Clean(entry)
		if c == cleanDir {
			return true
		}
		if c == "/usr/bin" {
			return false
		}
	}
	return false
}

// DetectShellProfile chooses the user's primary interactive shell rc file.
func DetectShellProfile(homeDir, shellEnv string) string {
	base := filepath.Base(shellEnv)
	switch base {
	case "zsh":
		return filepath.Join(homeDir, ".zshrc")
	case "bash":
		bashrc := filepath.Join(homeDir, ".bashrc")
		bashProfile := filepath.Join(homeDir, ".bash_profile")
		if runtime.GOOS == "darwin" {
			if _, err := os.Stat(bashrc); errors.Is(err, os.ErrNotExist) {
				if _, err2 := os.Stat(bashProfile); err2 == nil {
					return bashProfile
				}
			}
		}
		return bashrc
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(homeDir, ".zshrc")
	}
	return filepath.Join(homeDir, ".profile")
}

// EnsurePathInProfile idempotently appends `export PATH="<shimDir>:$PATH"` to profilePath.
func EnsurePathInProfile(profilePath, shimDir string) (bool, error) {
	existing, err := os.ReadFile(profilePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read %s: %w", profilePath, err)
	}
	if strings.Contains(string(existing), shimDir) {
		return false, nil
	}

	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		return false, fmt.Errorf("mkdir %s: %w", filepath.Dir(profilePath), err)
	}

	f, err := os.OpenFile(profilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", profilePath, err)
	}
	defer f.Close()

	prefix := "\n"
	if len(existing) == 0 || strings.HasSuffix(string(existing), "\n") {
		prefix = ""
	}
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n\n") {
		prefix += "\n"
	}

	if _, err := fmt.Fprintf(f, "%s# Added by myssh\nexport PATH=\"%s:$PATH\"\n", prefix, strings.ReplaceAll(shimDir, `"`, `\"`)); err != nil {
		return false, fmt.Errorf("write %s: %w", profilePath, err)
	}
	return true, nil
}
