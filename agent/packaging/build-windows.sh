#!/usr/bin/env bash
# Builds dist/packages/siem-agent-windows-<arch>-<version>.zip: siem-agent.exe
# plus install.ps1 / uninstall.ps1 / config.yaml. Run from agent/.
set -euo pipefail

VERSION="${VERSION:-dev}"
ARCH="${ARCH:-amd64}"
STAGE="dist/windows-${ARCH}"

rm -rf "$STAGE"
mkdir -p "$STAGE" dist/packages
# The AMSI provider DLL (internal/amsi/provider, MinGW-w64: apt
# gcc-mingw-w64-x86-64), signed like the exe below, is embedded in the agent
# (-tags amsidll), which writes it out when the group policy amsi_provider is on.
bash internal/amsi/provider/build.sh
sign() { # sign <file>: Authenticode with osslsigncode when the certificate is set
  [ -n "${WINDOWS_SIGNING_CERT:-}" ] || return 0
  local pfx; pfx="$(mktemp)"
  printf '%s' "$WINDOWS_SIGNING_CERT" | base64 -d > "$pfx"
  local try
  for try in 1 2 3; do
    if osslsigncode sign -pkcs12 "$pfx" -pass "${WINDOWS_SIGNING_PASSWORD:-}" -h sha256 \
        -ts "${WINDOWS_SIGNING_TIMESTAMP_URL:-http://timestamp.digicert.com}" -n "SIEM Agent" \
        -in "$1" -out "$1.signed"; then
      mv "$1.signed" "$1"; rm -f "$pfx"; echo "signed $1"; return 0
    fi
    sleep $((5 * try))
  done
  rm -f "$pfx"; echo "signing $1 failed" >&2; exit 1
}
sign internal/amsi/provider/siem_amsi.dll
CGO_ENABLED=0 GOOS=windows GOARCH="$ARCH" go build -tags amsidll \
  -ldflags="-s -w -X main.Version=${VERSION} -X main.UpdateKeys=${UPDATE_KEYS:-}" \
  -o "$STAGE/siem-agent.exe" ./cmd/agent/

# Authenticode, like build-msi.ps1 (sign-windows.ps1 has the variables):
# Smart App Control blocks an unsigned exe. Needs osslsigncode.
if [ -n "${WINDOWS_SIGNING_CERT:-}" ]; then
  pfx="$(mktemp)"
  trap 'rm -f "$pfx"' EXIT
  printf '%s' "$WINDOWS_SIGNING_CERT" | base64 -d > "$pfx"
  ok=""
  for try in 1 2 3; do
    if osslsigncode sign -pkcs12 "$pfx" -pass "${WINDOWS_SIGNING_PASSWORD:-}" -h sha256 \
        -ts "${WINDOWS_SIGNING_TIMESTAMP_URL:-http://timestamp.digicert.com}" -n "SIEM Agent" \
        -in "$STAGE/siem-agent.exe" -out "$STAGE/siem-agent.signed.exe"; then
      ok=1; break
    fi
    sleep $((5 * try))
  done
  [ -n "$ok" ] || { echo "signing siem-agent.exe failed" >&2; exit 1; }
  mv "$STAGE/siem-agent.signed.exe" "$STAGE/siem-agent.exe"
  echo "signed $STAGE/siem-agent.exe"
elif [ -n "${REQUIRE_SIGNING:-}" ]; then
  echo "WINDOWS_SIGNING_CERT not set and REQUIRE_SIGNING is" >&2; exit 1
else
  echo "warning: WINDOWS_SIGNING_CERT not set: siem-agent.exe left unsigned (Smart App Control will block it)" >&2
fi
cp packaging/windows/install.ps1 packaging/windows/uninstall.ps1 packaging/windows/config.yaml "$STAGE/"

OUT="$(pwd)/dist/packages/siem-agent-windows-${ARCH}-${VERSION}.zip"
rm -f "$OUT"
(cd "$STAGE" && zip -q -r "$OUT" .)
echo "built $OUT"
