#!/bin/sh
# Build + run the nppcrypt macOS round-trip test (native arch).
# Requires the static libs to have been built first:
#   cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
set -e
cd "$(dirname "$0")/.."
SRC=src
clang++ -std=c++17 -O2 -mmacosx-version-min=11.0 \
  -DCRYPTOPP_DISABLE_ASM=1 -DCRYPTOPP_ENABLE_NAMESPACE_WEAK=1 -DNDEBUG \
  -I"$SRC" -I"$SRC/cryptopp" \
  test/roundtrip.cpp \
  "$SRC/crypt.cpp" "$SRC/crypt_help.cpp" "$SRC/cryptheader.cpp" "$SRC/exception.cpp" \
  build/libnppcrypt_deps.a build/libcryptopp.a \
  -o build/roundtrip_test
exec ./build/roundtrip_test
