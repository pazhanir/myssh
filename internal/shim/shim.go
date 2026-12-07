package shim

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const DefaultTunnelPort = "8443"

// ResolvedConfig holds the fields extracted from `ssh -G`.
type ResolvedConfig struct {
	HostName  string
	Port      string
	User      string
	ProxyJump string
}

// FindRealBinary locates the real system binary (e.g., ssh, scp, sftp) in PATH
// while skipping selfExe (and any symlinks pointing to selfExe) to prevent recursion.
func FindRealBinary(name, selfExe string) (string, error) {
	selfInfo, selfErr := os.Stat(selfExe)

	isSelf := func(candidate string) bool {
		if selfErr == nil {
			if info, err := os.Stat(candidate); err == nil && os.SameFile(selfInfo, info) {
				return true
			}
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil && resolved == selfExe {
			return true
		}
		return false
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		if isSelf(cand) {
			continue
		}
		return cand, nil
	}

	for _, fallback := range []string{filepath.Join("/usr/bin", name), filepath.Join("/bin", name)} {
		info, err := os.Stat(fallback)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 && !isSelf(fallback) {
			return fallback, nil
		}
	}

	return "", fmt.Errorf("could not locate real %q binary in PATH", name)
}

// ShouldBypassProbe returns true for informational/local ssh invocations (e.g. -V, -G, -Q, no args).
func ShouldBypassProbe(args []string) bool {
	if len(args) == 0 {
		return true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return i == len(args)-1
		}
		if a == "-V" || a == "-G" || a == "-Q" || a == "-?" || a == "--help" {
			return true
		}
		if strings.HasPrefix(a, "-Q") && len(a) > 2 {
			return true
		}
	}
	return false
}

// ResolveConfig runs `<realSSH> -G <args...>` to evaluate ~/.ssh/config read-only.
func ResolveConfig(ctx context.Context, realSSH string, args []string) (ResolvedConfig, error) {
	gArgs := make([]string, 0, len(args)+1)
	gArgs = append(gArgs, "-G")
	gArgs = append(gArgs, args...)

	cmd := exec.CommandContext(ctx, realSSH, gArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return ResolvedConfig{}, fmt.Errorf("ssh -G failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	var cfg ResolvedConfig
	sc := bufio.NewScanner(&stdout)
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "hostname":
			cfg.HostName = val
		case "port":
			cfg.Port = val
		case "user":
			cfg.User = val
		case "proxyjump":
			if val != "" && val != "none" {
				cfg.ProxyJump = val
			}
		}
	}
	if cfg.HostName == "" {
		return ResolvedConfig{}, errors.New("ssh -G did not return hostname")
	}
	if cfg.Port == "" {
		cfg.Port = "22"
	}
	return cfg, nil
}

// ResolveTunnelPort chooses the WebSocket tunnel port with precedence:
// flagPort > MYSSH_PORT env > <mysshDir>/ports (per-host) > <mysshDir>/port > DefaultTunnelPort.
func ResolveTunnelPort(host, flagPort, mysshDir string) string {
	if p := strings.TrimSpace(flagPort); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("MYSSH_PORT")); p != "" {
		return p
	}
	if mysshDir != "" && host != "" {
		if p, ok := lookupHostPort(filepath.Join(mysshDir, "ports"), host); ok {
			return p
		}
	}
	if mysshDir != "" {
		if data, err := os.ReadFile(filepath.Join(mysshDir, "port")); err == nil {
			if p := strings.TrimSpace(string(data)); p != "" {
				return p
			}
		}
	}
	return DefaultTunnelPort
}

func lookupHostPort(path, host string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == host {
			return fields[1], true
		}
	}
	return "", false
}

// ProbeSSH performs a fast direct TCP connect + SSH banner check on host:port.
func ProbeSSH(ctx context.Context, host, port string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, port)
	conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if n >= 4 && bytes.HasPrefix(buf[:n], []byte("SSH-")) {
		return true
	}
	return err == nil && n > 0
}

// ShellQuote wraps s in POSIX single quotes if needed.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildProxyCommand constructs the OpenSSH ProxyCommand string invoking selfExe --tunnel.
func BuildProxyCommand(selfExe, tunnelPort, wsPath, tokenFile, knownTLS, tlsPin string) string {
	parts := []string{ShellQuote(selfExe), "--tunnel"}
	if wsPath != "" && wsPath != "/ws" {
		parts = append(parts, "--path", ShellQuote(wsPath))
	}
	if tokenFile != "" {
		parts = append(parts, "--token-file", ShellQuote(tokenFile))
	}
	if knownTLS != "" {
		parts = append(parts, "--known-tls", ShellQuote(knownTLS))
	}
	if tlsPin != "" {
		parts = append(parts, "--tls-pin", ShellQuote(tlsPin))
	}
	parts = append(parts, "%h", ShellQuote(tunnelPort))
	return strings.Join(parts, " ")
}

// BuildJumpProxyCommand builds a ProxyCommand that tunnels the first ProxyJump hop
// via myssh --tunnel and forwards to the target with -W %h:%p.
func BuildJumpProxyCommand(realSSH, firstHop, restHops, tunnelCmd string) string {
	parts := []string{
		ShellQuote(realSSH),
		"-o", ShellQuote("ProxyCommand=" + tunnelCmd),
	}
	if restHops != "" {
		parts = append(parts, "-J", ShellQuote(restHops))
	}
	parts = append(parts, "-W", "%h:%p", ShellQuote(firstHop))
	return strings.Join(parts, " ")
}

// WrapperOptions holds myssh-specific overrides stripped before invoking real ssh.
type WrapperOptions struct {
	Mode       string // "", "ws", "direct"
	SubMode    string // "", "scp", "sftp"
	TunnelPort string
	WSPath     string
	TokenFile  string
	KnownTLS   string
	TLSPin     string
	Debug      bool
	SSHArgs    []string
}

// ParseWrapperArgs extracts myssh-specific flags without disturbing OpenSSH arguments
// (including flags after `--` or after the destination host).
func ParseWrapperArgs(args []string) (WrapperOptions, error) {
	var opts WrapperOptions
	opts.Debug = os.Getenv("MYSSH_DEBUG") == "1"

	modeEnv := strings.ToLower(strings.TrimSpace(os.Getenv("MYSSH_MODE")))
	if modeEnv == "ws" || modeEnv == "direct" {
		opts.Mode = modeEnv
	}

	readVal := func(i *int, flagName, inline string, hasInline bool) (string, error) {
		if hasInline {
			return inline, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s requires a value", flagName)
		}
		*i++
		return args[*i], nil
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			opts.SSHArgs = append(opts.SSHArgs, args[i:]...)
			break
		}
		name, inline, hasInline := strings.Cut(a, "=")
		switch name {
		case "--ws", "--force-tunnel":
			opts.Mode = "ws"
		case "--direct":
			opts.Mode = "direct"
		case "--scp":
			opts.SubMode = "scp"
		case "--sftp":
			opts.SubMode = "sftp"
		case "--myssh-debug":
			opts.Debug = true
		case "--tunnel-port":
			v, err := readVal(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.TunnelPort = v
		case "--ws-path":
			v, err := readVal(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.WSPath = v
		case "--token-file":
			v, err := readVal(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.TokenFile = v
		case "--known-tls":
			v, err := readVal(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.KnownTLS = v
		case "--tls-pin":
			v, err := readVal(&i, name, inline, hasInline)
			if err != nil {
				return opts, err
			}
			opts.TLSPin = v
		default:
			opts.SSHArgs = append(opts.SSHArgs, a)
		}
	}
	return opts, nil
}

// HasFlag reports whether flagName (e.g. "-S") appears before "--" in args.
func HasFlag(args []string, flagName string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == flagName || strings.HasPrefix(a, flagName) && len(flagName) == 2 {
			return true
		}
	}
	return false
}
