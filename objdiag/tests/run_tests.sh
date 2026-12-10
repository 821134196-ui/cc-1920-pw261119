#!/usr/bin/env bash
# Build targets (normal + stripped) and run the full verification suite.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BUILD="$ROOT/build"
OUT="$BUILD/tests"
mkdir -p "$OUT"

CXX="${CXX:-g++}"
SYSROOT_FLAG=()
[[ -n "${OBJDIAG_SYSROOT:-}" ]] && SYSROOT_FLAG=(--sysroot="$OBJDIAG_SYSROOT")
CXXFLAGS=(-std=c++17 -O2 -g -Wall -Wextra -Wpedantic
          -I"$ROOT/include" -I"$ROOT/src" -I"$HERE" "${SYSROOT_FLAG[@]}")

echo "[1/5] library + CLI"
make -C "$ROOT" SYSROOT="${OBJDIAG_SYSROOT:-}"

# Probe hierarchy as a shared object: a realistic plugin module. Both the
# target and the verifier link it, so vtables share one file-relative layout
# and cross-process relative-vaddr comparison is meaningful.
echo "[2/5] libprobe.so (shared plugin module)"
# -O0 keeps canonical Itanium thunk instruction sequences intact (an optimized
# empty virtual function can collapse its thunk to a bare 'ret').
"$CXX" -std=c++17 -O0 -g -Wall -Wextra -Wpedantic \
      -I"$ROOT/include" -I"$ROOT/src" -I"$HERE" "${SYSROOT_FLAG[@]}" \
      -fPIC -shared "$HERE/probe_types.cpp" \
      -Wl,-soname,libprobe.so -o "$OUT/libprobe.so"

echo "[3/5] target_host (normal, PIE so no COPY relocations against plugin data)"
"$CXX" "${CXXFLAGS[@]}" -fPIE -pie "$HERE/target_host.cpp" \
      -L"$OUT" -lprobe -Wl,-rpath,"$OUT" \
      "$BUILD/libobjdiag.a" -o "$OUT/target_host"

echo "[4/5] target_host (stripped)"
cp "$OUT/target_host" "$OUT/target_host.stripped"
strip --strip-all "$OUT/target_host.stripped"
# Also produce a stripped plugin copy to prove RTTI survives in the .so too.
cp "$OUT/libprobe.so" "$OUT/libprobe.stripped.so"
strip --strip-all "$OUT/libprobe.stripped.so"

echo "[5/5] verifier"
"$CXX" "${CXXFLAGS[@]}" -fPIE -pie "$HERE/verify.cpp" \
      -L"$OUT" -lprobe -Wl,-rpath,"$OUT" \
      "$BUILD/libobjdiag.a" -o "$OUT/verify"

echo
echo "symbol check: normal vs stripped"
NORMAL_FUNCS=$(nm "$OUT/target_host" | grep -c ' t\| T ' || true)
STRIPPED_FUNCS=$(nm "$OUT/target_host.stripped" 2>&1 | grep -c ' t\| T ' || true)
echo "  normal func symbols: $NORMAL_FUNCS ; stripped func symbols: $STRIPPED_FUNCS"
[[ "$STRIPPED_FUNCS" -eq 0 ]] || { echo "stripped binary still has symbols!"; exit 1; }

# RTTI must survive strip --strip-all (typeinfo names are data, not symtab).
echo "  RTTI strings present after strip (executable):"
strings "$OUT/target_host.stripped" | grep -E 'AudioPlugin|VideoPlugin|MixedPlugin' | sed 's/^/    /'
echo "  RTTI strings present after strip (plugin .so):"
strings "$OUT/libprobe.stripped.so" | grep -E 'AudioPlugin|VideoPlugin|MixedPlugin' | sed 's/^/    /'

echo
exec "$OUT/verify" "$OUT/target_host" "$OUT/target_host.stripped"
