// swift-tools-version: 6.4

import PackageDescription

let package = Package(
    name: "OAuth1Signature",
    products: [
        .library(
            name: "OAuth1Signature",
            targets: ["OAuth1Signature"]
        ),
    ],
    targets: [
        .target(
            name: "OAuth1Signature",
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ],
        ),
        .testTarget(
            name: "OAuth1SignatureTests",
            dependencies: ["OAuth1Signature"],
            swiftSettings: [
                .enableUpcomingFeature("ApproachableConcurrency"),
            ],
        ),
    ]
)
