// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "ClaudeGuard",
    defaultLocalization: "zh-Hans",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "ClaudeGuardCore",
            targets: ["ClaudeGuardCore"]
        ),
        .executable(
            name: "ClaudeGuard",
            targets: ["ClaudeGuardApp"]
        ),
        .executable(
            name: "ClaudeGuardTestsRunner",
            targets: ["ClaudeGuardTestsRunner"]
        )
    ],
    targets: [
        .target(
            name: "ClaudeGuardCore",
            path: "Sources/ClaudeGuardCore",
            linkerSettings: [
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("Network"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "ClaudeGuardApp",
            dependencies: ["ClaudeGuardCore"],
            path: "Sources/ClaudeGuardApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("UserNotifications"),
                .linkedFramework("ServiceManagement")
            ]
        ),
        .executableTarget(
            name: "ClaudeGuardTestsRunner",
            dependencies: ["ClaudeGuardCore"],
            path: "Tests/ClaudeGuardTestsRunner"
        )
    ]
)
