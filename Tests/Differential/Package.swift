// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "differential",
    platforms: [
        .macOS(.v27),
        .iOS(.v27),
        .tvOS(.v27),
        .watchOS(.v27),
        .visionOS(.v27),
    ],
    dependencies: [
        .package(path: "../.."),
        .package(url: "https://github.com/rule-codes/byte", branch: "main"),
        .package(url: "https://github.com/rule-codes/test", branch: "main", traits: ["Differential", "Property"]),
    ],
    targets: [
        .testTarget(
            name: "IETF RFC 8439 Differential Tests",
            dependencies: [
                .product(name: "IETF RFC 8439", package: "ietf-rfc-8439"),
                .product(name: "Byte", package: "byte"),
                .product(name: "Test Differential", package: "test"),
            ],
            path: "Sources"
        )
    ],
    swiftLanguageModes: [.v6]
)

for target in package.targets where ![.system, .binary, .plugin, .macro].contains(target.type) {
    target.swiftSettings =
        (target.swiftSettings ?? []) + [
            .strictMemorySafety(),
            .enableUpcomingFeature("ExistentialAny"),
            .enableUpcomingFeature("InternalImportsByDefault"),
            .enableUpcomingFeature("MemberImportVisibility"),
            .enableUpcomingFeature("NonisolatedNonsendingByDefault"),
            .enableUpcomingFeature("InferIsolatedConformances"),
            .enableExperimentalFeature("Lifetimes"),
            .treatAllWarnings(as: .error),
        ]
}
