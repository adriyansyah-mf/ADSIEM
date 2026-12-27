#!/usr/bin/env bash
# Builds siem_amsi.dll (the AMSI provider) with MinGW-w64, next to this
# script, for go build -tags amsidll to embed. Run anywhere. On Linux it
# needs x86_64-w64-mingw32-gcc (apt gcc-mingw-w64-x86-64); on Windows a
# MinGW gcc on PATH.
set -euo pipefail
cd "$(dirname "$0")"
CC="${CC:-}"
if [ -z "$CC" ]; then
  for c in x86_64-w64-mingw32-gcc gcc; do
    if command -v "$c" >/dev/null && "$c" -dumpmachine 2>/dev/null | grep -q mingw; then
      CC="$c"; break
    fi
  done
fi
if [ -z "$CC" ]; then
  echo "build.sh: no MinGW-w64 gcc (Linux: apt install gcc-mingw-w64-x86-64; Windows: MinGW gcc on PATH)" >&2
  exit 1
fi
"$CC" -O2 -Wall -Wextra -Werror -shared -s -static-libgcc \
  -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va \
  -o siem_amsi.dll siem_amsi.c siem_amsi.def -lole32 -ladvapi32
echo "built $(pwd)/siem_amsi.dll"
