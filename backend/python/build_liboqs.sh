#!/usr/bin/env bash
set -euo pipefail

# Reproducible native provider build. The release tag is checked against its
# immutable upstream commit before any native code is compiled.
readonly LIBOQS_VERSION="0.17.0"
readonly LIBOQS_COMMIT="53cad902c0e2b9104de2497c0cf2c86d1f6a2b83"
: "${OQS_INSTALL_PATH:=$HOME/.local/liboqs-${LIBOQS_VERSION}}"
: "${LIBOQS_BUILD_JOBS:=2}"
export OQS_INSTALL_PATH

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/devassist420-liboqs.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

git clone --quiet --depth 1 --branch "$LIBOQS_VERSION" \
  https://github.com/open-quantum-safe/liboqs.git "$work_dir/source"

actual_commit="$(git -C "$work_dir/source" rev-parse HEAD)"
if [[ "$actual_commit" != "$LIBOQS_COMMIT" ]]; then
  printf 'liboqs source pin mismatch: expected %s, got %s\n' \
    "$LIBOQS_COMMIT" "$actual_commit" >&2
  exit 1
fi

cmake -S "$work_dir/source" -B "$work_dir/build" -GNinja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$OQS_INSTALL_PATH" \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD \
  -DOQS_ENABLE_KEM_ML_KEM=ON \
  -DOQS_ENABLE_SIG_ML_DSA=ON \
  -DOQS_ENABLE_SIG_SLH_DSA=ON

cmake --build "$work_dir/build" --parallel "$LIBOQS_BUILD_JOBS"
cmake --install "$work_dir/build"

printf 'Installed liboqs %s (%s) at %s\n' \
  "$LIBOQS_VERSION" "$LIBOQS_COMMIT" "$OQS_INSTALL_PATH"
