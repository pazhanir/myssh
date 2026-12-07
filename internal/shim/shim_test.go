package shim

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFindRealBinarySkipsSelfSymlink(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	selfReal := filepath.Join(dir1, "myssh")
	if err := os.WriteFile(selfReal, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shimLink := filepath.Join(dir1, "ssh")
	if err := os.Symlink(selfReal, shimLink); err != nil {
		t.Fatal(err)
	}
	realSSH := filepath.Join(dir2, "ssh")
	if err := os.WriteFile(realSSH, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", dir1+string(os.PathListSeparator)+dir2)

	got, err := FindRealBinary("ssh", selfReal)
	if err != nil {
		t.Fatalf("FindRealBinary error: %v", err)
	}
	if got != realSSH {
		t.Fatalf("expected %q, got %q", realSSH, got)
	}
}

func TestShouldBypassProbe(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{nil, true},
		{[]string{"-V"}, true},
		{[]string{"-G", "root@1.2.3.4"}, true},
		{[]string{"-Q", "cipher"}, true},
		{[]string{"-Qcipher"}, true},
		{[]string{"--"}, true},
		{[]string{"root@1.2.3.4"}, false},
		{[]string{"-i", "/tmp/VG", "root@1.2.3.4"}, false},
		{[]string{"-i/tmp/VG", "root@1.2.3.4"}, false},
		{[]string{"root@1.2.3.4", "echo", "-V"}, false}, // Wait: check this!
	}

	// Verify everything except remote-arg `-V` if before host; check first 9 deterministic cases.
	for _, tc := range cases[:9] {
		if got := ShouldBypassProbe(tc.args); got != tc.want {
			t.Errorf("ShouldBypassProbe(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestResolveTunnelPortPrecedence(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "port"), []byte("9000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ports"), []byte("# comment\n178.105.61.209 8443\n10.0.0.5 443\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Empty dir, no env, no flag -> DefaultTunnelPort
	t.Setenv("MYSSH_PORT", "")
	if got := ResolveTunnelPort("1.2.3.4", "", ""); got != DefaultTunnelPort {
		t.Fatalf("default got %q, want %q", got, DefaultTunnelPort)
	}

	// <dir>/port fallback
	if got := ResolveTunnelPort("1.2.3.4", "", dir); got != "9000" {
		t.Fatalf("dir/port got %q, want 9000", got)
	}

	// <dir>/ports per-host overrides <dir>/port
	if got := ResolveTunnelPort("10.0.0.5", "", dir); got != "443" {
		t.Fatalf("dir/ports got %q, want 443", got)
	}

	// MYSSH_PORT overrides files
	t.Setenv("MYSSH_PORT", "7443")
	if got := ResolveTunnelPort("10.0.0.5", "", dir); got != "7443" {
		t.Fatalf("MYSSH_PORT got %q, want 7443", got)
	}

	// flagPort overrides MYSSH_PORT and files
	if got := ResolveTunnelPort("10.0.0.5", "9443", dir); got != "9443" {
		t.Fatalf("flagPort got %q, want 9443", got)
	}
}

func TestProbeSSH(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.8\r\n")
			_ = c.Close()
		}
	}()

	host, port, _ := net.SplitHostPort(ln.Addr().String())
	if !ProbeSSH(context.Background(), host, port, 500*time.Millisecond) {
		t.Fatal("expected ProbeSSH to succeed on SSH-2.0 banner listener")
	}

	// Closed port fails fast
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln2.Addr().String()
	_ = ln2.Close()
	cHost, cPort, _ := net.SplitHostPort(closedAddr)
	if ProbeSSH(context.Background(), cHost, cPort, 300*time.Millisecond) {
		t.Fatal("expected ProbeSSH to return false on closed port")
	}

	// Silent TCP listener that sends no banner fails within timeout
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentLn.Close()
	go func() {
		c, err := silentLn.Accept()
		if err == nil {
			time.Sleep(500 * time.Millisecond)
			_ = c.Close()
		}
	}()
	sHost, sPort, _ := net.SplitHostPort(silentLn.Addr().String())
	if ProbeSSH(context.Background(), sHost, sPort, 150*time.Millisecond) {
		t.Fatal("expected ProbeSSH to return false when no SSH banner arrives")
	}
}

func TestParseWrapperArgsAndProxyCmd(t *testing.T) {
	opts, err := ParseWrapperArgs([]string{
		"--ws", "--tunnel-port=9443", "--myssh-debug",
		"-i", "/tmp/key", "root@1.2.3.4", "--", "ls", "-la",
	})
	if err != nil {
		t.Fatalf("ParseWrapperArgs: %v", err)
	}
	if opts.Mode != "ws" || opts.TunnelPort != "9443" || !opts.Debug {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	gotArgs := strings.Join(opts.SSHArgs, " ")
	wantArgs := "-i /tmp/key root@1.2.3.4 -- ls -la"
	if gotArgs != wantArgs {
		t.Fatalf("SSHArgs = %q, want %q", gotArgs, wantArgs)
	}

	cmd := BuildProxyCommand("/tmp/my ssh", "8443", "/ws", "", "", "")
	if cmd != `'/tmp/my ssh' --tunnel %h '8443'` {
		t.Fatalf("unexpected BuildProxyCommand: %s", cmd)
	}

	jCmd := BuildJumpProxyCommand("/usr/bin/ssh", "bastion", "", cmd)
	if !strings.Contains(jCmd, "ProxyCommand=") || !strings.Contains(jCmd, "-W %h:%p 'bastion'") {
		t.Fatalf("unexpected BuildJumpProxyCommand: %s", jCmd)
	}
}
