#!/usr/bin/env bash
# Build the Pixel 3 XL (crosshatch) GhostLock temporary-root binary.
#
# Requirements:
#   - Android NDK r27c (or another NDK with aarch64-linux-android24-clang)
#   - Linux/macOS host (on Windows, run the same clang.cmd command manually)
set -euo pipefail

: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to your Android NDK directory}"

HERE="$(cd "$(dirname "$0")" && pwd)"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) HOST=windows-x86_64 ;;
  Darwin) HOST=darwin-x86_64 ;;
  *) HOST=linux-x86_64 ;;
esac

CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$HOST/bin/aarch64-linux-android24-clang"
if [ ! -x "$CC" ]; then
  # Windows NDK ships .cmd wrappers
  CC="$CC.cmd"
fi

"$CC" -O2 -pthread -I"$HERE" -o "$HERE/p3x" "$HERE/p3x.c"
echo "Built $HERE/p3x"
