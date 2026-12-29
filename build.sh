#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
source Packaging/version.sh
if [[ $# -gt 0 ]]; then
    if [[ $# -ne 1 || $1 != --filter ]]; then
        echo 'Usage: ./build.sh [--filter]' >&2
        exit 2
    fi
    : "${APPLE_TEAM_ID:?Set APPLE_TEAM_ID and configure your own bundle identifiers, see SIGNING.md}"
    mkdir -p .build/filter .build/AppIcon.iconset
    swift Packaging/Icon.swift .build/AppIcon.iconset
    iconutil -c icns .build/AppIcon.iconset -o .build/AppIcon.icns
    xcodegen generate --spec filter.yml --project .build/filter
    xcodebuild -project .build/filter/KKTunProtection.xcodeproj -scheme KKTunBar \
        -configuration Release -destination 'generic/platform=macOS' \
        -derivedDataPath "$PWD/.build/Derived" "DEVELOPMENT_TEAM=$APPLE_TEAM_ID" -jobs 4 build
    app="$PWD/.build/Derived/Build/Products/Release/KKTun Bar.app"
    filter="$app/Contents/Library/SystemExtensions/ru.kaidstor.kktun-bar.filter.systemextension"
    codesign --verify --deep --strict "$app"
    codesign --verify --strict "$filter"
    verify_bundle_version "$app"
    verify_bundle_version "$filter"
    service=$(plutil -extract FilterService raw "$app/Contents/Info.plist")
    [[ "$service" == "$(plutil -extract NetworkExtension.NEMachServiceName raw "$filter/Contents/Info.plist")" ]]
    [[ "$service" == *".filter.local.v$release_build" ]]
    printf '%s\n' "$app"
    exit 0
fi
# Swift Build can stamp the deployment target as the SDK, disabling modern AppKit materials.
sdk=$(xcrun --sdk macosx --show-sdk-path)
swift build -c release -j 4 -Xswiftc -Xclang-linker -Xswiftc "-isysroot$sdk"
bin=$(swift build -c release --show-bin-path)
app="dist/KKTun Bar.app"
icons=".build/AppIcon.iconset"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$icons"
swift Packaging/Icon.swift "$icons"
iconutil -c icns "$icons" -o "$app/Contents/Resources/AppIcon.icns"
cp Packaging/Info.plist "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$release_version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$release_build" "$app/Contents/Info.plist"
plutil -remove FilterService "$app/Contents/Info.plist"
verify_bundle_version "$app"
install -m 755 "$bin/KKTunBar" "$app/Contents/MacOS/KKTunBar"
codesign --force --timestamp=none --options runtime --sign "${SIGN_IDENTITY:--}" "$app"
codesign --verify --strict --deep "$app"
printf '%s\n' "$PWD/$app"
