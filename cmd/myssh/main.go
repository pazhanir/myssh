package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"myssh/internal/shim"
	"myssh/internal/token"
	"myssh/internal/tunnel"
	"myssh/internal/wsconn"
)

var version = "dev"

func defaultMySSHDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".myssh"
	}
	return filepath.Join(home, ".myssh")
}

func resolveSelfExe() string {
	exe, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		return real
	}
	return exe
}

func probeTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("MYSSH_PROBE_TIMEOUT")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return 700 * time.Millisecond
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--tunnel":
			runTunnel(os.Args[2:])
			return
		case "init":
			runInit(os.Args[2:])
			return
		case "enable":
			runEnable(os.Args[2:])
			return
		case "version", "--myssh-version":
			fmt.Printf("myssh %s\n", version)
			return
		}
	}
	runShim(filepath.Base(os.Args[0]), resolveSelfExe(), os.Args[1:])
}

func runInit(args []string) {
	baseDir := defaultMySSHDir()
	selfExe := resolveSelfExe()

	fs := flag.NewFlagSet("init", flag.ExitOnError)
	portFlag := fs.String("port", "", "Tunnel port override (defaults to ~/.myssh/ports, ~/.myssh/port, or 8443)")
	fs.StringVar(portFlag, "p", "", "Tunnel port override (shorthand)")
	knownTLS := fs.String("known-tls", filepath.Join(baseDir, "known_tls"), "Path to pinned TLS SPKI file")
	tlsPin := fs.String("tls-pin", os.Getenv("MYSSH_TLS_PIN"), "Expected server TLS SPKI sha256 pin")
	labelFlag := fs.String("label", defaultEnrollLabel(), "Client device label recorded on server")
	secretStdin := fs.Bool("secret-stdin", false, "Read setup password from stdin")
	noPath := fs.Bool("no-path", false, "Skip automatically adding myssh shim to shell PATH profile")
	_ = fs.Parse(args)

	pos := fs.Args()
	if len(pos) != 1 {
		fmt.Fprintln(os.Stderr, "usage: myssh init [-p port] [--label name] <host[:port] | ssh-alias>")
		os.Exit(2)
	}

	target := pos[0]
	if _, after, ok := strings.Cut(target, "@"); ok {
		target = after
	}

	host := target
	inlinePort := ""
	if h, p, err := net.SplitHostPort(target); err == nil {
		host = h
		inlinePort = p
	} else if realSSH, err := shim.FindRealBinary("ssh", selfExe); err == nil {
		if cfg, err := shim.ResolveConfig(context.Background(), realSSH, []string{target}); err == nil && cfg.HostName != "" {
			host = cfg.HostName
		}
	}

	portChoice := *portFlag
	if portChoice == "" {
		portChoice = inlinePort
	}
	port := shim.ResolveTunnelPort(host, portChoice, baseDir)

	secret, err := readSetupPassword(*secretStdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh init: %v\n", err)
		os.Exit(1)
	}
	if secret == "" {
		fmt.Fprintln(os.Stderr, "myssh init: setup password cannot be empty")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	tok, err := tunnel.Enroll(ctx, tunnel.EnrollOptions{
		Host:         host,
		Port:         port,
		Secret:       secret,
		Label:        *labelFlag,
		KnownTLSPath: *knownTLS,
		ExpectedPin:  *tlsPin,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh init: %v\n", err)
		os.Exit(1)
	}

	savedPath, err := token.SaveHostToken(baseDir, host, tok)
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh init: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Enrolled %s:%s (token saved to %s)\n", host, port, savedPath)

	if !*noPath {
		if err := configureShellPath(selfExe, true); err != nil {
			fmt.Fprintf(os.Stderr, "myssh init: warning: could not configure PATH automatically: %v\n", err)
		}
	}
}

func runEnable(args []string) {
	fs := flag.NewFlagSet("enable", flag.ExitOnError)
	_ = fs.Parse(args)

	if err := configureShellPath(resolveSelfExe(), false); err != nil {
		fmt.Fprintf(os.Stderr, "myssh enable: %v\n", err)
		os.Exit(1)
	}
}

func configureShellPath(selfExe string, quietIfAlreadyActive bool) error {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return fmt.Errorf("cannot determine home directory")
	}

	fallbackDir := filepath.Join(home, ".local", "bin")
	shimDir, err := shim.ResolveShimBinDir(selfExe, fallbackDir)
	if err != nil {
		return err
	}

	if shim.PathHasDirBeforeSystem(os.Getenv("PATH"), shimDir) {
		if !quietIfAlreadyActive {
			fmt.Printf("PATH already includes %s ahead of /usr/bin\n", shimDir)
		}
		return nil
	}

	profile := shim.DetectShellProfile(home, os.Getenv("SHELL"))
	added, err := shim.EnsurePathInProfile(profile, shimDir)
	if err != nil {
		return err
	}
	if added {
		fmt.Printf("Added %s to %s\n", shimDir, profile)
	} else if !quietIfAlreadyActive {
		fmt.Printf("%s is already configured in %s\n", shimDir, profile)
	}
	fmt.Printf("Reload your shell to activate: source %s\n", profile)
	return nil
}

func defaultEnrollLabel() string {
	uName := "user"
	if u, err := user.Current(); err == nil && u.Username != "" {
		uName = u.Username
	}
	hName := "host"
	if h, err := os.Hostname(); err == nil && h != "" {
		hName = h
	}
	return uName + "@" + hName
}

func readSetupPassword(fromStdin bool) (string, error) {
	if !fromStdin {
		if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
			defer tty.Close()
			_, _ = fmt.Fprint(tty, "Enter setup password: ")
			raw, err := term.ReadPassword(int(tty.Fd()))
			_, _ = fmt.Fprintln(tty)
			if err != nil {
				return "", fmt.Errorf("read password: %w", err)
			}
			return strings.TrimSpace(string(raw)), nil
		}
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "Enter setup password: ")
			raw, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return "", fmt.Errorf("read password: %w", err)
			}
			return strings.TrimSpace(string(raw)), nil
		}
	}

	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", fmt.Errorf("read password from stdin: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func runTunnel(args []string) {
	baseDir := defaultMySSHDir()

	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	wsPath := fs.String("path", "/ws", "WebSocket endpoint path")
	tokenFlag := fs.String("token", "", "Auth token (defaults to MYSSH_TOKEN, ~/.myssh/tokens/<host>, or ~/.myssh/token)")
	tokenFile := fs.String("token-file", "", "Path to auth token file")
	knownTLS := fs.String("known-tls", filepath.Join(baseDir, "known_tls"), "Path to pinned TLS SPKI file")
	tlsPin := fs.String("tls-pin", os.Getenv("MYSSH_TLS_PIN"), "Expected server TLS SPKI sha256 pin")
	_ = fs.Parse(args)

	pos := fs.Args()
	if len(pos) < 1 || len(pos) > 2 {
		fmt.Fprintln(os.Stderr, "usage: myssh --tunnel [flags] <host> [port]")
		os.Exit(2)
	}
	host := pos[0]
	port := ""
	if len(pos) == 2 {
		port = pos[1]
	}
	port = shim.ResolveTunnelPort(host, port, baseDir)

	tok, err := token.ResolveClientForHost(*tokenFlag, *tokenFile, baseDir, host)
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh: %v\n", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	conn, cleanup, err := tunnel.Dial(ctx, tunnel.Options{
		Host:         host,
		Port:         port,
		Path:         *wsPath,
		Token:        tok,
		KnownTLSPath: *knownTLS,
		ExpectedPin:  *tlsPin,
		PingInterval: wsconn.DefaultPingInterval,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	if err := tunnel.RelayStdio(ctx, conn, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "myssh: relay error: %v\n", err)
		os.Exit(1)
	}
}

func runShim(invokedAs, selfExe string, args []string) {
	baseDir := defaultMySSHDir()
	opts, err := shim.ParseWrapperArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh: %v\n", err)
		os.Exit(2)
	}

	subMode := opts.SubMode
	if subMode == "" {
		switch invokedAs {
		case "scp", "sftp":
			subMode = invokedAs
		}
	}

	propagateEnv(opts)

	if subMode == "scp" || subMode == "sftp" {
		realBin, err := shim.FindRealBinary(subMode, selfExe)
		if err != nil {
			fmt.Fprintf(os.Stderr, "myssh: %v\n", err)
			os.Exit(1)
		}
		finalArgs := make([]string, 0, len(opts.SSHArgs)+3)
		finalArgs = append(finalArgs, subMode)
		if !shim.HasFlag(opts.SSHArgs, "-S") {
			finalArgs = append(finalArgs, "-S", selfExe)
		}
		finalArgs = append(finalArgs, opts.SSHArgs...)
		execBinary(realBin, finalArgs)
		return
	}

	realSSH, err := shim.FindRealBinary("ssh", selfExe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "myssh: %v\n", err)
		os.Exit(1)
	}

	execDirect := func() {
		execBinary(realSSH, append([]string{"ssh"}, opts.SSHArgs...))
	}

	if opts.Mode == "direct" || shim.ShouldBypassProbe(opts.SSHArgs) {
		if opts.Debug {
			fmt.Fprintf(os.Stderr, "[myssh] direct mode / bypass probe\n")
		}
		execDirect()
		return
	}

	ctx := context.Background()
	cfg, err := shim.ResolveConfig(ctx, realSSH, opts.SSHArgs)
	if err != nil {
		if opts.Debug {
			fmt.Fprintf(os.Stderr, "[myssh] ssh -G skipped (%v), falling back to direct ssh\n", err)
		}
		execDirect()
		return
	}

	timeout := probeTimeout()

	if cfg.ProxyJump != "" {
		firstHop, restHops, _ := strings.Cut(cfg.ProxyJump, ",")
		jumpCfg, jErr := shim.ResolveConfig(ctx, realSSH, []string{firstHop})
		if jErr == nil {
			reachable := opts.Mode != "ws" && shim.ProbeSSH(ctx, jumpCfg.HostName, jumpCfg.Port, timeout)
			if opts.Debug {
				fmt.Fprintf(os.Stderr, "[myssh] jump probe %s:%s reachable=%v\n", jumpCfg.HostName, jumpCfg.Port, reachable)
			}
			if reachable {
				execDirect()
				return
			}
			tPort := shim.ResolveTunnelPort(jumpCfg.HostName, opts.TunnelPort, baseDir)
			tunnelCmd := shim.BuildProxyCommand(selfExe, tPort, opts.WSPath, opts.TokenFile, opts.KnownTLS, opts.TLSPin)
			jumpProxy := shim.BuildJumpProxyCommand(realSSH, firstHop, restHops, tunnelCmd)
			finalArgs := append([]string{"ssh", "-o", "ProxyJump=none", "-o", "ProxyCommand=" + jumpProxy}, opts.SSHArgs...)
			execBinary(realSSH, finalArgs)
			return
		}
	}

	reachable := opts.Mode != "ws" && shim.ProbeSSH(ctx, cfg.HostName, cfg.Port, timeout)
	if opts.Debug {
		fmt.Fprintf(os.Stderr, "[myssh] probe %s:%s reachable=%v\n", cfg.HostName, cfg.Port, reachable)
	}
	if reachable {
		execDirect()
		return
	}

	tPort := shim.ResolveTunnelPort(cfg.HostName, opts.TunnelPort, baseDir)
	proxyCmd := shim.BuildProxyCommand(selfExe, tPort, opts.WSPath, opts.TokenFile, opts.KnownTLS, opts.TLSPin)
	if opts.Debug {
		fmt.Fprintf(os.Stderr, "[myssh] using tunnel port=%s\n", tPort)
	}
	finalArgs := append([]string{"ssh", "-o", "ProxyCommand=" + proxyCmd}, opts.SSHArgs...)
	execBinary(realSSH, finalArgs)
}

func propagateEnv(opts shim.WrapperOptions) {
	if opts.Mode != "" {
		_ = os.Setenv("MYSSH_MODE", opts.Mode)
	}
	if opts.TunnelPort != "" {
		_ = os.Setenv("MYSSH_PORT", opts.TunnelPort)
	}
	if opts.TLSPin != "" {
		_ = os.Setenv("MYSSH_TLS_PIN", opts.TLSPin)
	}
	if opts.Debug {
		_ = os.Setenv("MYSSH_DEBUG", "1")
	}
}

func execBinary(binPath string, argv []string) {
	if err := syscall.Exec(binPath, argv, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "myssh: exec %s failed: %v\n", binPath, err)
		os.Exit(1)
	}
}
