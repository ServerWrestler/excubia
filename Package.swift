// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "excubia",
    platforms: [.macOS(.v15)],
    targets: [
        // Core: quarantine database access, XProtect log parsing, system status.
        // Pure-read by design — active scanning lives in ExcubiaScan.
        .target(name: "ExcubiaCore"),
        // On-demand scanning: ScanEngine protocol + detected engine backends.
        .target(name: "ExcubiaScan", dependencies: ["ExcubiaCore"]),
        // Moves files the user chose to remove to a holding folder and back.
        // The only module that changes files it was told about.
        .target(name: "ExcubiaRemoval", dependencies: ["ExcubiaCore"]),
        // Menu bar app.
        .executableTarget(
            name: "Excubia",
            dependencies: ["ExcubiaCore", "ExcubiaScan", "ExcubiaRemoval"]
        ),
        // CLI harness for prototyping the data layer without the UI.
        .executableTarget(
            name: "excubia-cli",
            dependencies: ["ExcubiaCore", "ExcubiaScan"]
        ),
        // Excubia Agent (MSP product, see docs/agent-design.md): verifies
        // and runs signed jobs. Deliberately NOT a dependency of the menu
        // bar app, which only removes what its user picks.
        .target(name: "ExcubiaAgent", dependencies: ["ExcubiaRemoval"]),
        // Mac-side agent CLI: enroll, poll, log, restore.
        .executableTarget(
            name: "excubia-agent",
            dependencies: ["ExcubiaAgent"]
        ),
        // Operator-side tool: keygen, new, sign, feed, inspect.
        .executableTarget(
            name: "excubia-jobs",
            dependencies: ["ExcubiaAgent"]
        ),
        .testTarget(
            name: "ExcubiaAgentTests",
            dependencies: ["ExcubiaAgent"]
        ),
        .testTarget(
            name: "ExcubiaCoreTests",
            dependencies: ["ExcubiaCore"]
        ),
        .testTarget(
            name: "ExcubiaRemovalTests",
            dependencies: ["ExcubiaRemoval", "ExcubiaCore"]
        ),
        .testTarget(
            name: "ExcubiaScanTests",
            dependencies: ["ExcubiaScan"]
        ),
    ]
)
