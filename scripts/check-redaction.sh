#!/usr/bin/env bash
# Fails if any post or draft contains something that must never be published:
# CTF flags, IP addresses, VPN configs, private keys, or home-lab names.
#
# Optional: list your own secrets (cracked passwords, lab hostnames), one per line,
# in .redact-local at the repo root. That file is gitignored and never pushed.
#
# Usage: scripts/check-redaction.sh [files...]   (default: _posts _drafts)
set -u
cd "$(dirname "$0")/.."

targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(_posts _drafts about.md index.md)

patterns=(
  '[A-Za-z0-9_]{2,10}\{[^}]{4,}\}'            # flag formats: THM{...} HTB{...} flag{...}
  '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b'            # any IPv4 address
  'BEGIN [A-Z ]*PRIVATE KEY'                    # private keys
  '<ca>|<cert>|<key>|remote [a-z0-9.-]+ [0-9]+' # OpenVPN config fragments
  '\.ovpn\b'
  '(?i)tailscale|tailnet|mullvad|pi-?hole'      # home-lab services
  '(?i)dell ?490|dell ?5810'                    # home-lab machines
)

status=0
for p in "${patterns[@]}"; do
  if grep -rnIP --include='*.md' --include='*.html' -e "$p" "${targets[@]}" 2>/dev/null; then
    echo "  ^ matches redaction pattern: $p"
    status=1
  fi
done

if [ -f .redact-local ]; then
  while IFS= read -r secret; do
    [ -z "$secret" ] && continue
    case "$secret" in \#*) continue ;; esac
    if grep -rnIF -i -e "$secret" "${targets[@]}" 2>/dev/null; then
      echo "  ^ matches an entry in .redact-local"
      status=1
    fi
  done < .redact-local
fi

if [ $status -eq 0 ]; then
  echo "Redaction check passed."
else
  echo "Redaction check FAILED. Remove the lines above before publishing."
fi
exit $status
