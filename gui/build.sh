#!/bin/sh
# Builds reverseme-gui. Separate from the CLI's ../build.sh on purpose (the CLI stays free of Rust).
# Usage: gui/build.sh [quick|release]      (default: release)
set -e
cd "$(dirname "$0")"
PROFILE="${1:-release}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"          # memory is tight: never more than 4 compile jobs
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/reverseme-gui/target}"
if [ "$PROFILE" = "release" ]; then
  cargo build --release
  OUT="$CARGO_TARGET_DIR/release/reverseme-gui"
else
  cargo build --profile "$PROFILE"
  OUT="$CARGO_TARGET_DIR/$PROFILE/reverseme-gui"
fi
echo "built $OUT"
# Optional atomic install next to the CLI: GUI_INSTALL_DIR=/some/dir gui/build.sh
if [ -n "$GUI_INSTALL_DIR" ]; then
  mkdir -p "$GUI_INSTALL_DIR"
  cp "$OUT" "$GUI_INSTALL_DIR/.reverseme-gui.new.$$"
  mv -f "$GUI_INSTALL_DIR/.reverseme-gui.new.$$" "$GUI_INSTALL_DIR/reverseme-gui"   # rename = atomic, never overwrites a running binary in place
  echo "installed $GUI_INSTALL_DIR/reverseme-gui"
fi
