#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PAYLOADS="$ROOT/payloads"

info() { printf '\033[1;34m[*]\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$1"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$1"; }

info "zseeker-red installer (Kali-first)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)' \
  || { echo "python 3.9+ required"; exit 1; }

if grep -qi kali /etc/os-release 2>/dev/null; then
  ok "Kali detected - will use apt packages where available"
else
  warn "Non-Kali system - apt fallback may be limited; upstream fallbacks will be used"
fi

info "Installing zseeker (editable)"
cd "$ROOT"

# remove broken old shim that points to system python (causes ModuleNotFoundError under sudo)
if [[ -f "$HOME/.local/bin/zseeker" ]] && ! head -1 "$HOME/.local/bin/zseeker" | grep -q "pipx/venvs"; then
  warn "Removing broken zseeker shim from ~/.local/bin (system-python stub)"
  rm -f "$HOME/.local/bin/zseeker"
fi
# remove stale pip --user editable install if present (conflicts with pipx)
python3 -m pip uninstall -y zseeker-red --break-system-packages >/dev/null 2>&1 || true

if command -v pipx >/dev/null 2>&1; then
  pipx install -e . --force
  ZSEEKER_BIN="$(command -v zseeker || true)"
  if [[ -z "$ZSEEKER_BIN" && -x "$HOME/.local/share/pipx/venvs/zseeker-red/bin/zseeker" ]]; then
    ZSEEKER_BIN="$HOME/.local/share/pipx/venvs/zseeker-red/bin/zseeker"
  fi
  # make sudo zseeker work (sudo drops ~/.local/bin from PATH)
  if [[ -n "$ZSEEKER_BIN" ]]; then
    if [[ "$(id -u)" -eq 0 ]]; then
      ln -sf "$ZSEEKER_BIN" /usr/local/bin/zseeker && ok "Linked zseeker -> /usr/local/bin/zseeker (sudo works)"
    elif command -v sudo >/dev/null 2>&1; then
      sudo ln -sf "$ZSEEKER_BIN" /usr/local/bin/zseeker && ok "Linked zseeker -> /usr/local/bin/zseeker (sudo works)"         || warn "Could not link /usr/local/bin/zseeker. Run: sudo ln -sf \"$ZSEEKER_BIN\" /usr/local/bin/zseeker"
    else
      warn "No sudo; add to PATH or run: $ZSEEKER_BIN"
    fi
  fi
else
  warn "pipx not found; falling back to pip --user (sudo may not see it)"
  python3 -m pip install --user -e .
  warn "If 'sudo zseeker' fails, run: sudo env \"PATH=$PATH\" zseeker ..."
fi

# Ensure local bin is visible for this shell hint
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  warn "Add to PATH if needed: export PATH=\"\$HOME/.local/bin:\$PATH\""
fi

info "Resolving tool dependencies (Kali/apt first)"
if command -v zseeker >/dev/null 2>&1; then
  zseeker deps install --yes || warn "Some deps failed; run: zseeker deps check"
else
  python3 -m zseeker deps install --yes || warn "Some deps failed; run: python3 -m zseeker deps check"
fi

info "Fetching payloads (not vendored in git)"
mkdir -p "$PAYLOADS"
if [[ ! -f "$PAYLOADS/linpeas.sh" ]]; then
  curl -fsSL -o "$PAYLOADS/linpeas.sh" \
    https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh \
    && chmod +x "$PAYLOADS/linpeas.sh" \
    && ok "linpeas.sh downloaded" \
    || warn "linpeas download failed (fetch manually)"
else
  ok "linpeas.sh present"
fi

if [[ ! -f "$PAYLOADS/winPEASx64.exe" ]]; then
  curl -fsSL -o "$PAYLOADS/winPEASx64.exe" \
    https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe \
    && ok "winPEASx64.exe downloaded" \
    || warn "winPEAS download failed (optional)"
else
  ok "winPEASx64.exe present"
fi

echo
ok "Done."
echo "Try:"
echo "  zseeker deps check"
echo "  sudo zseeker <TARGET_IP> --profile quick --web --report"
