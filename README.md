# myssh — Dual-Path SSH Tunnel & Drop-In Shim

Transparently keeps stock OpenSSH working when port `22` is open, and tunnels SSH over TLS 1.3 + WebSockets (with `HTTP_PROXY`/`HTTPS_PROXY` support) when port `22` is blocked—without modifying `~/.ssh/config` or needing a DNS domain.

## How It Works

1. **Client (`myssh`, symlinked as `ssh`, `scp`, `sftp` ahead of `/usr/bin` in `$PATH`):**
   - Resolves host aliases, keys, users, and `ProxyJump` read-only via `/usr/bin/ssh -G`.
   - Probes `HostName:Port` for an `SSH-` banner (700ms timeout).
   - If reachable: `exec`s `/usr/bin/ssh` directly.
   - If blocked: `exec`s `/usr/bin/ssh -o ProxyCommand="myssh --tunnel %h <port>" ...`.
2. **Server (`mysshd` on the VM):**
   - Listens with TLS 1.3 (persistent self-signed ECDSA P-256 cert) + WebSocket endpoint `/ws`.
   - Enforces per-IP rate limiting and constant-time token auth (`X-MySSH-Token` or `/ws/<token>`) before dialing local `sshd`.
   - Supports one-time device enrollment (`POST /enroll` via `myssh init`) issuing unique per-laptop 256-bit tokens (stored as SHA-256 hashes in `/etc/myssh/tokens`).
   - Client silently pins the server's TLS SPKI SHA-256 fingerprint in `~/.myssh/known_tls` (keeping `sshpass` non-interactive), while OpenSSH enforces `~/.ssh/known_hosts` end-to-end.

## Installation

### macOS (Homebrew)
```sh
brew install pazhanir/tap/myssh
myssh init <vm-ip>      # enrolls AND automatically adds the shim PATH to ~/.zshrc
source ~/.zshrc
```
*(Or run `myssh enable` to configure `~/.zshrc` without enrolling yet.)*

### Ubuntu / Debian VM (APT)
```sh
echo "deb [trusted=yes] https://pazhanir.github.io/myssh stable main" | sudo tee /etc/apt/sources.list.d/myssh.list
sudo apt-get update && sudo apt-get install -y mysshd
```
*(Or if `APT_GPG_PRIVATE_KEY` is configured on releases, use `signed-by=/usr/share/keyrings/myssh.gpg` from `https://pazhanir.github.io/myssh/myssh.gpg`.)*

### Universal Script (`curl | sh`)
```sh
# Client (macOS / Linux):
curl -fsSL https://raw.githubusercontent.com/pazhanir/myssh/main/install.sh | sh

# Server (Linux VM):
curl -fsSL https://raw.githubusercontent.com/pazhanir/myssh/main/install.sh | sudo sh -s -- --server
```

## Quick Start

1. **On the VM:**
   * `apt install mysshd` automatically generates a setup password in `/etc/myssh/enroll-secret` (or set `MYSSHD_ENROLL_SECRET` in `/etc/default/mysshd` / `cloud-init`).
   * Customize `LISTEN_ADDR` / `TARGET_ADDR` in `/etc/default/mysshd` if `sshd` isn't on `127.0.0.1:22`, then `sudo systemctl restart mysshd`.
2. **On your laptop (once per VM):**
   ```sh
   myssh init <vm-ip>
   ```
   Enter the setup password when prompted. A unique token is saved to `~/.myssh/tokens/<vm-ip>` (`0600`).
3. **Everyday usage:**
   ```sh
   ssh root@<vm-ip>
   sshpass -p "password" ssh root@<vm-ip>
   scp ./file root@<vm-ip>:/tmp/
   ```

## Port & Mode Overrides

* **Tunnel port precedence:** `--tunnel-port <port>` → `MYSSH_PORT` → `~/.myssh/ports` (`<host> <port>`) → `~/.myssh/port` → `8443`
* **Mode overrides:** `--ws` / `MYSSH_MODE=ws` (skip `:22` probe), `--direct` / `MYSSH_MODE=direct`
* **Debug logging:** `--myssh-debug` or `MYSSH_DEBUG=1`
