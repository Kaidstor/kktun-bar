#!/bin/bash
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
: "${APPLE_TEAM_ID:?Configure your signing team, see SIGNING.md}"
: "${INSTALLER_IDENTITY:?Set the Mac Installer Distribution identity, see SIGNING.md}"
dest="$PWD/.build/store"
mkdir -p "$dest" .build/AppIcon.iconset
swiftc -DAPP_STORE Sources/KKTunBar/Protection/{Policy,IPNetwork}.swift \
    Store/Tests/PolicyCompatibility.swift -o "$dest/verify-policy"
"$dest/verify-policy"
swift Packaging/Icon.swift .build/AppIcon.iconset
iconutil -c icns .build/AppIcon.iconset -o .build/AppIcon.icns
xcodegen generate --spec store.yml --project .build/store
sign=()
installer=()
if [[ -n "${SIGNING_KEYCHAIN:-}" ]]; then
    sign+=("OTHER_CODE_SIGN_FLAGS=--keychain $SIGNING_KEYCHAIN")
    installer+=(--keychain "$SIGNING_KEYCHAIN")
fi
archive="$dest/KKTunBar.xcarchive"
xcodebuild -project .build/store/KKTunStore.xcodeproj -scheme KKTunBar \
    -configuration Release -destination 'generic/platform=macOS' \
    -derivedDataPath "$PWD/.build/StoreData" -jobs 4 \
    -archivePath "$archive" "DEVELOPMENT_TEAM=$APPLE_TEAM_ID" ${sign[@]+"${sign[@]}"} archive
app="$archive/Products/Applications/KKTun Bar.app"
filter="$app/Contents/Library/SystemExtensions/ru.kaidstor.kktun-bar.filter.systemextension"
codesign --verify --deep --strict "$app"
codesign --verify --strict "$filter"
for key in CFBundleVersion CFBundleShortVersionString; do
    [[ $(plutil -extract "$key" raw "$app/Contents/Info.plist") == $(plutil -extract "$key" raw "$filter/Contents/Info.plist") ]]
done
service=$(plutil -extract FilterService raw "$app/Contents/Info.plist")
[[ "$service" == "$(plutil -extract NetworkExtension.NEMachServiceName raw "$filter/Contents/Info.plist")" ]]
build=$(plutil -extract CFBundleVersion raw "$app/Contents/Info.plist")
[[ "$service" == *".v$build" ]]
pkg="$dest/KKTunBar-$build.pkg"
productbuild --component "$app" /Applications --sign "$INSTALLER_IDENTITY" \
    ${installer[@]+"${installer[@]}"} "$pkg"
pkgutil --check-signature "$pkg"
printf '%s\n' "$pkg"
