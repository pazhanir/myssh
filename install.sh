#!/usr/bin/env bash
set -euo pipefail

# Universal installer for myssh (client) and mysshd (Linux server).
# Usage:
#   Client: curl -fsSL https://raw.githubusercontent.com/pazhanir/myssh/main/install.sh | sh
#   Server: curl -fsSL https://raw.githubusercontent.com/pazhanir/myssh/main/install.sh | sudo sh -s -- --server

REPO="pazhanir/myssh"
MODE="client"
VERSION="${MYSSH_VERSION:-latest}"
INSTALL_DIR="${MYSSH_INSTALL_DIR:-$HOME/.local/bin}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) MODE="server"; shift ;;
    --client) MODE="client"; shift ;;
    --version) VERSION="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $RAW_ARCH" >&2; exit 1 ;;
esac

if [[ "$VERSION" == "latest" ]]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "$VERSION" ]]; then
    echo "Failed to resolve latest release tag from GitHub" >&2
    exit 1
  fi
fi
VER_NO_V="${VERSION#v}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

curl -fsSL "https://github.com/$REPO/releases/download/$VERSION/checksums.txt" -o "$TMPDIR/checksums.txt"

verify_sha() {
  local file="$1"
  local expected
  expected="$(awk -v f="$file" '$2 == f {print $1}' "$TMPDIR/checksums.txt")"
  if [[ -z "$expected" ]]; then
    echo "Checksum not found for $file" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$expected  $TMPDIR/$file" | sha256sum -c - >/dev/null
  else
    local actual
    actual="$(shasum -a 256 "$TMPDIR/$file" | awk '{print $1}')"
    if [[ "$actual" != "$expected" ]]; then
      echo "Checksum mismatch for $file" >&2
      exit 1
    fi
  fi
}

if [[ "$MODE" == "server" ]]; then
  if [[ "$OS" != "linux" ]]; then
    echo "mysshd server is only supported on Linux" >&2
    exit 1
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Please run --server as root (e.g. sudo sh -s -- --server)" >&2
    exit 1
  fi

  if command -v apt-get >/dev/null 2>&1; then
    DEB="mysshd_${VER_NO_V}_${ARCH}.deb"
    curl -fsSL "https://github.com/$REPO/releases/download/$VERSION/$DEB" -o "$TMPDIR/$DEB"
    verify_sha "$DEB"
    apt-get install -y "$TMPDIR/$DEB"
    exit 0
  fi

  TARBALL="mysshd_${VER_NO_V}_linux_${ARCH}.tar.gz"
  curl -fsSL "https://github.com/$REPO/releases/download/$VERSION/$TARBALL" -o "$TMPDIR/$TARBALL"
  verify_sha "$TARBALL"
  tar -xzf "$TMPDIR/$TARBALL" -C "$TMPDIR"
  install -m 755 "$TMPDIR/mysshd" /usr/bin/mysshd
  echo "Installed /usr/bin/mysshd ($VERSION). Configure systemd unit from deploy/deb/mysshd.service."
  exit 0
fi

TARBALL="myssh_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
curl -fsSL "https://github.com/$REPO/releases/download/$VERSION/$TARBALL" -o "$TMPDIR/$TARBALL"
verify_sha "$TARBALL"
tar -xzf "$TMPDIR/$TARBALL" -C "$TMPDIR"

mkdir -p "$INSTALL_DIR" "$HOME/.myssh"
chmod 700 "$HOME/.myssh"
install -m 755 "$TMPDIR/myssh" "$INSTALL_DIR/myssh"
ln -sf myssh "$INSTALL_DIR/ssh"
ln -sf myssh "$INSTALL_DIR/scp"
ln -sf myssh "$INSTALL_DIR/sftp"

echo "Installed myssh ($VERSION) and ssh/scp/sftp shims into $INSTALL_DIR"
echo "Add to ~/.zshrc or ~/.bashrc:"
echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
echo "Then enroll against your VM:"
echo "  myssh init <vm-ip>"
