#!/usr/bin/env bash
# Builds siem_amsi.dll (the AMSI provider) with MinGW-w64, next to this
# script, for go build -tags amsidll to embed. Run anywhere.
set -euo pipefail
cd "$(dirname "$0")"
CC="${CC:-x86_64-w64-mingw32-gcc}"
command -v "$CC" >/dev/null || CC=gcc
"$CC" -O2 -Wall -Wextra -Werror -shared -s -static-libgcc \
  -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va \
  -o siem_amsi.dll siem_amsi.c siem_amsi.def -lole32
echo "built $(pwd)/siem_amsi.dll"
