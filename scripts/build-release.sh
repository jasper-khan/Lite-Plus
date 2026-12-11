#!/usr/bin/env bash
set -euo pipefail

# Build deployable Lite-Plus (Rust control plane) + sibling lite-plus-helper (Go)
# binaries (`Lite-Plus-{goos}-{goarch}[.exe]`, `lite-plus-helper-{goos}-{goarch}[.exe]`)
# plus a ready-to-deploy bundle archive and SHA256SUMS file.

GOOS_TARGET=""
GOARCH_TARGET=""
RUST_TARGET=""
VERSION="${LITE_PLUS_VERSION:-0.2.2}"
VERSION_HASH="${LITE_PLUS_VERSION_HASH:-unknown}"
OUT_DIR="dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --goos) GOOS_TARGET="$2"; shift 2 ;;
    --goarch) GOARCH_TARGET="$2"; shift 2 ;;
    --rust-target) RUST_TARGET="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --hash) VERSION_HASH="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$GOOS_TARGET" || -z "$GOARCH_TARGET" || -z "$RUST_TARGET" ]]; then
  echo "Usage: $0 --goos <os> --goarch <arch> --rust-target <triple> [--version <ver>] [--hash <sha7>] [--out-dir <dir>]" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -f "$ROOT_DIR/server/assets/systemUI/dist/index.html" ]]; then
  echo "Missing embedded frontend build: server/assets/systemUI/dist/index.html" >&2
  exit 1
fi
if [[ ! -f "$ROOT_DIR/server/assets/bundledThemes/Lite-theme/dist/index.html" ]]; then
  echo "Missing bundled theme: server/assets/bundledThemes/Lite-theme/dist/index.html" >&2
  exit 1
fi

EXT=""
if [[ "$GOOS_TARGET" == "windows" ]]; then
  EXT=".exe"
fi

SERVER_BIN="Lite-Plus${EXT}"
HELPER_BIN="lite-plus-helper${EXT}"
SERVER_ASSET="Lite-Plus-${GOOS_TARGET}-${GOARCH_TARGET}${EXT}"
HELPER_ASSET="lite-plus-helper-${GOOS_TARGET}-${GOARCH_TARGET}${EXT}"

mkdir -p "$ROOT_DIR/$OUT_DIR"
STAGE_DIR="$ROOT_DIR/$OUT_DIR/stage-${GOOS_TARGET}-${GOARCH_TARGET}"
mkdir -p "$STAGE_DIR"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"

echo "==> Building Rust Lite-Plus (${RUST_TARGET}, version=${VERSION}, hash=${VERSION_HASH})"
(
  cd "$ROOT_DIR"
  export LITE_PLUS_VERSION="$VERSION"
  export LITE_PLUS_VERSION_HASH="$VERSION_HASH"
  cargo build --release --locked --target "$RUST_TARGET" --bin Lite-Plus
)
cp "${TARGET_DIR}/${RUST_TARGET}/release/${SERVER_BIN}" "$ROOT_DIR/$OUT_DIR/${SERVER_ASSET}"
cp "${TARGET_DIR}/${RUST_TARGET}/release/${SERVER_BIN}" "$STAGE_DIR/${SERVER_BIN}"

echo "==> Building Go lite-plus-helper (${GOOS_TARGET}/${GOARCH_TARGET})"
(
  cd "$ROOT_DIR/helper"
  export CGO_ENABLED=0
  export GOOS="$GOOS_TARGET"
  export GOARCH="$GOARCH_TARGET"
  go build -trimpath -ldflags="-s -w" -o "_helper_tmp${EXT}" .
)
mv "$ROOT_DIR/helper/_helper_tmp${EXT}" "$ROOT_DIR/$OUT_DIR/${HELPER_ASSET}"
cp "$ROOT_DIR/$OUT_DIR/${HELPER_ASSET}" "$STAGE_DIR/${HELPER_BIN}"

if [[ "$GOOS_TARGET" != "windows" ]]; then
  chmod +x "$ROOT_DIR/$OUT_DIR/${SERVER_ASSET}" "$ROOT_DIR/$OUT_DIR/${HELPER_ASSET}" \
           "$STAGE_DIR/${SERVER_BIN}" "$STAGE_DIR/${HELPER_BIN}"
fi

if [[ "$GOOS_TARGET" == "windows" ]]; then
  BUNDLE_NAME="Lite-Plus-bundle-${GOOS_TARGET}-${GOARCH_TARGET}.zip"
  BUNDLE_PATH="$ROOT_DIR/$OUT_DIR/${BUNDLE_NAME}"
  rm -f "$BUNDLE_PATH"
  if command -v zip >/dev/null 2>&1; then
    (cd "$STAGE_DIR" && zip -q "$BUNDLE_PATH" "$SERVER_BIN" "$HELPER_BIN")
  elif command -v powershell.exe >/dev/null 2>&1; then
    WIN_STAGE="$(cygpath -w "$STAGE_DIR" 2>/dev/null || echo "$STAGE_DIR")"
    WIN_BUNDLE="$(cygpath -w "$BUNDLE_PATH" 2>/dev/null || echo "$BUNDLE_PATH")"
    powershell.exe -NoProfile -Command "Compress-Archive -Path '${WIN_STAGE}\\${SERVER_BIN}','${WIN_STAGE}\\${HELPER_BIN}' -DestinationPath '${WIN_BUNDLE}' -Force"
  else
    echo "Neither zip nor powershell.exe found to package Windows bundle" >&2
    exit 1
  fi
else
  BUNDLE_NAME="Lite-Plus-bundle-${GOOS_TARGET}-${GOARCH_TARGET}.tar.gz"
  BUNDLE_PATH="$ROOT_DIR/$OUT_DIR/${BUNDLE_NAME}"
  tar -czf "$BUNDLE_PATH" -C "$STAGE_DIR" "$SERVER_BIN" "$HELPER_BIN"
fi

# Remove staged copies explicitly (avoid recursive rm)
rm -f "$STAGE_DIR/${SERVER_BIN}" "$STAGE_DIR/${HELPER_BIN}"
rmdir "$STAGE_DIR"

SUM_FILE="$ROOT_DIR/$OUT_DIR/SHA256SUMS-${GOOS_TARGET}-${GOARCH_TARGET}.txt"
(
  cd "$ROOT_DIR/$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$SERVER_ASSET" "$HELPER_ASSET" "$BUNDLE_NAME" > "$SUM_FILE"
  else
    shasum -a 256 "$SERVER_ASSET" "$HELPER_ASSET" "$BUNDLE_NAME" > "$SUM_FILE"
  fi
)

echo "==> Built artifacts in $OUT_DIR:"
ls -lh "$ROOT_DIR/$OUT_DIR/${SERVER_ASSET}" "$ROOT_DIR/$OUT_DIR/${HELPER_ASSET}" "$BUNDLE_PATH" "$SUM_FILE"
