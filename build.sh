#!/usr/bin/env sh
set -eu

PROJECT_NAME="IDABitfieldsForPseudocode"
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUILD_DIR="$ROOT_DIR/build"
OUT_DIR="$ROOT_DIR/out/$PROJECT_NAME"

if [ -z "${IDASDK:-}" ]; then
  echo "IDASDK is not set. Set it to the IDA SDK root and run this script again." >&2
  exit 1
fi

cmake -S "$ROOT_DIR" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR" --config Release --target "$PROJECT_NAME"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

cp "$IDASDK/src/bin/plugins/$PROJECT_NAME/$PROJECT_NAME.dll" "$OUT_DIR/$PROJECT_NAME.dll"
cp "$ROOT_DIR/ida-plugin.json" "$OUT_DIR/ida-plugin.json"

echo "Built plugin staged in $OUT_DIR"
