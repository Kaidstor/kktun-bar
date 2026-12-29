#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

fail() { printf '%s\n' "$*" >&2; exit 1; }

root=$HOME
stage=false
case "${1:-}" in
    --help|-h)
        echo "Usage: ./install.sh [--stage /absolute/empty/directory]"
        echo "Build and install the monitoring app and CLI for this user. --stage skips launch."
        exit 0 ;;
    --stage)
        [[ $# == 2 && "$2" == /* && -d "$2" && ! -L "$2" && -z "$(ls -A "$2")" ]] ||
            fail "For --stage, specify an existing empty directory by absolute path."
        root=$(cd "$2" && pwd -P)
        stage=true ;;
    *) [[ $# == 0 ]] || fail "Usage: ./install.sh [--stage /absolute/empty/directory]" ;;
esac
[[ $(uname -s) == Darwin && $EUID != 0 ]] || fail "Run on macOS as your normal user, without sudo."
version=$(sw_vers -productVersion)
[[ ${version%%.*} -ge 14 ]] || fail "macOS 14 or newer is required."
app="$root/Applications/KKTun Bar.app"
cli="$root/.local/bin/kktun-bar"

require_free() {
    [[ ! -e "$1" && ! -L "$1" ]] || fail "Already exists: $1. No replacement was attempted. See AGENTS.md."
}
require_free "$app"
require_free "$cli"
if ! $stage; then
    require_free "/Applications/KKTun Bar.app"
    if command -v kktun-bar >/dev/null; then fail "kktun-bar is already on PATH. Check the existing installation."; fi
    if pgrep -u "$UID" -x KKTunBar >/dev/null; then fail "KKTun Bar is already running."; fi
fi
xcode-select -p >/dev/null || fail "Install Xcode or Command Line Tools first."
sdk=$(xcrun --sdk macosx --show-sdk-version)
[[ ${sdk%%.*} -ge 26 ]] || fail "Select Xcode or Command Line Tools with macOS SDK 26 or newer."

SIGN_IDENTITY=- ./build.sh
bundle="dist/KKTun Bar.app"
[[ ! -e "$bundle/Contents/Library/SystemExtensions" ]] || fail "Unexpected extension. Build from a clean checkout."
mkdir -p "$root/Applications" "$root/.local/bin"
mkdir "$app"
ditto "$bundle" "$app"
codesign --verify --strict --deep "$app"
ln -sh "$app/Contents/MacOS/KKTunBar" "$cli"
"$cli" --help >/dev/null
printf 'App: %s\nCLI: %s\n' "$app" "$cli"
if ! $stage; then
    open "$app"
    printf 'Check with "%s" status --json\n' "$cli"
fi
