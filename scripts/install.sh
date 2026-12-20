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
if command -v pipx >/dev/null 2>&1; then
  pipx install -e . 2>/dev/null || python3 -m pip install --user -e .
else
  python3 -m pip install --user -e .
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
