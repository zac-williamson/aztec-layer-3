#!/usr/bin/env bash
# Builds bb v6.0.0 (the version bb.js 6.0.0 ships) from source with L3X's patches (P2.30), for
# profiling: bench/bb/l3x-profile.patch adds BB_BENCH scopes to the IPA verifier's fixed-base MSM,
# prints a circuit's gates beside its lookup-table rows, and, with L3X_BENCH_DIR set, appends each
# bbapi command's BB_BENCH tree to <dir>/bench-<pid>.txt. None of it changes a circuit: the build
# writes the same root VK as the release binary.
#
# Usage: bench/bb/build.sh [dir]   (default ~/bb6). Then point bb.js at it:
#   BB_BINARY_PATH=<dir>/barretenberg/cpp/build/bin/bb L3X_BENCH_DIR=<out> npm run prove-bench ...
#   python3 bench/split.py <out>/bench-*.txt
# Needs clang 20, cmake, ninja, zig and node on PATH.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=${1:-$HOME/bb6}
if [ ! -d "$dir/.git" ]; then
  git clone --depth 1 --branch v6.0.0 --filter=blob:none --sparse https://github.com/AztecProtocol/aztec-packages.git "$dir"
  git -C "$dir" sparse-checkout set barretenberg/cpp ipc-runtime protocol/constants-codegen \
    noir-projects/fnd/noir-protocol-circuits/crates/types/src
fi
cd "$dir"
if git apply --check "$here/l3x-profile.patch" 2>/dev/null; then git apply "$here/l3x-profile.patch"; fi
(cd barretenberg/cpp/src/barretenberg/nodejs_module && npm install --no-package-lock --silent)
cd barretenberg/cpp
[ -f src/barretenberg/aztec/aztec_constants.hpp ] || bash scripts/remake-constants.sh
[ -d build ] || cmake --preset clang20-no-avm -DAVM_TRANSPILER_LIB=
cmake --build build --target bb -j "${JOBS:-48}"
echo "built $dir/barretenberg/cpp/build/bin/bb"
