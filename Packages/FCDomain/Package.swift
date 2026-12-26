// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "FCDomain",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "FCDomain", targets: ["FCDomain"])
    ],
    dependencies: [
        .package(path: "../FCCore"),
        .package(path: "../FCTransport"),
        .package(path: "../FCStorage")
    ],
    targets: [
        .target(
            name: "FCDomain",
            dependencies: ["FCCore", "FCTransport", "FCStorage"]
        ),
        .testTarget(
            name: "FCDomainTests",
            dependencies: ["FCDomain"],
            resources: [
                .process("Resources/domainVectors.json"),
                .process("Resources/txFeeVectors.json"),
                .process("Resources/callVectors.json"),
                .process("Resources/gameVectors.json"),
                .process("Resources/gameRules.json"),
                // Shared FTSP vectors, copied in by Freeverse/tools/sync-ftsp-vectors.sh.
                .copy("Resources/ftsp-vectors")
            ]
        )
    ]
)
