#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${1:-$HOME/.local/bin}"

mkdir -p "$INSTALL_DIR" "$HOME/.myssh"
chmod 700 "$HOME/.myssh"

if [[ ! -x "$ROOT_DIR/bin/myssh" ]]; then
  (cd "$ROOT_DIR" && go build -o bin/myssh ./cmd/myssh)
fi

install -m 755 "$ROOT_DIR/bin/myssh" "$INSTALL_DIR/myssh"
ln -sf myssh "$INSTALL_DIR/ssh"
ln -sf myssh "$INSTALL_DIR/scp"
ln -sf myssh "$INSTALL_DIR/sftp"

echo "Installed myssh, ssh, scp, sftp into $INSTALL_DIR"
echo "Make sure $INSTALL_DIR appears before /usr/bin in PATH:"
echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
