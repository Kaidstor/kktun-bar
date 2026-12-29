// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KKTunBar",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "KKTunBar", linkerSettings: [.linkedLibrary("bsm")]),
        .testTarget(name: "KKTunBarTests", dependencies: ["KKTunBar"]),
    ]
)
