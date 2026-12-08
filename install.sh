#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="$HOME/.local/bin"

mkdir -p "$BIN_DIR"

# Map: "<repo filename>:<command name in ~/.local/bin>"
LINKS=(
  "init_home_layout.py:init-home-layout"
  "portage_audit.py:portage-audit"
  "setup-gentoo-git-ssh.sh:setup-gentoo-git-ssh"
  "ntfy-run:ntfy-run"
  "ntfy-send:ntfy-send"
  "ntfy-watch-emerge:ntfy-watch-emerge"
)

echo "Linking scripts from $SCRIPT_DIR into $BIN_DIR..."

for entry in "${LINKS[@]}"; do
  src_name="${entry%%:*}"
  cmd_name="${entry##*:}"
  src_path="$SCRIPT_DIR/$src_name"
  dest_path="$BIN_DIR/$cmd_name"

  if [[ ! -f "$src_path" ]]; then
    echo "[WARN] Missing source file, skipping: $src_path" >&2
    continue
  fi

  chmod +x "$src_path"
  ln -sfn "$src_path" "$dest_path"
  echo "[LINK] $cmd_name -> $src_path"
done

# Verify ~/.local/bin is on PATH
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo
    echo "[NOTE] $BIN_DIR is not currently in your PATH."
    echo "       Add this to ~/.bashrc (or log out/in after running init-home-layout):"
    echo "       export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac

# Remind about machine-local ntfy configuration (kept out of Git)
NTFY_ENV="$HOME/.config/ntfy/env"
if [[ ! -f "$NTFY_ENV" ]]; then
  echo
  echo "[NOTE] $NTFY_ENV does not exist yet."
  echo "       Create it on this machine before using ntfy-send, ntfy-run, or ntfy-watch-emerge."
fi

echo
echo "Done."