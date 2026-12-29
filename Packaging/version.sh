release_version=$(awk '$1 == "MARKETING_VERSION" && $2 == "=" {print $3}' Packaging/Version.xcconfig)
release_build=$(awk '$1 == "CURRENT_PROJECT_VERSION" && $2 == "=" {print $3}' Packaging/Version.xcconfig)
if ! [[ "$release_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$release_build" =~ ^[1-9][0-9]*$ ]]; then
    echo "Invalid version in Packaging/Version.xcconfig" >&2
    exit 1
fi

verify_bundle_version() {
    local plist="$1/Contents/Info.plist"
    if [[ $(plutil -extract CFBundleShortVersionString raw "$plist") != "$release_version" ||
          $(plutil -extract CFBundleVersion raw "$plist") != "$release_build" ]]; then
        echo "Expected $release_version ($release_build) in $plist" >&2
        exit 1
    fi
}
