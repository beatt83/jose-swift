// swift-tools-version: 5.10
import Foundation
import PackageDescription

// Standalone benchmark package, kept out of the library's own manifest so that the
// benchmark tool never enters the dependency graph of jose-swift users.
//
//   BENCHMARK_DISABLE_JEMALLOC=true swift package --package-path Benchmarks --disable-sandbox benchmark
//
// By default it measures the checkout it sits in. Set JOSE_SWIFT_PATH to an absolute
// path to measure another checkout (a branch in a second worktree, for example).
let manifestDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let joseSwiftURL = ProcessInfo.processInfo.environment["JOSE_SWIFT_PATH"]
    .map { URL(fileURLWithPath: $0) }
    ?? manifestDirectory.deletingLastPathComponent()
// SwiftPM identifies a local package by the name of its directory.
let joseSwiftPackage = joseSwiftURL.standardizedFileURL.lastPathComponent

let package = Package(
    name: "jose-swift-benchmarks",
    platforms: [.macOS("15.0")],
    dependencies: [
        .package(path: joseSwiftURL.standardizedFileURL.path),
        .package(url: "https://github.com/ordo-one/benchmark", from: "1.43.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.0.0"),
    ],
    targets: [
        .executableTarget(
            name: "JOSESwiftBenchmarks",
            dependencies: [
                .product(name: "jose-swift", package: joseSwiftPackage),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "_CryptoExtras", package: "swift-crypto"),
                .product(name: "Benchmark", package: "benchmark"),
            ],
            path: "Benchmarks/JOSESwiftBenchmarks",
            plugins: [.plugin(name: "BenchmarkPlugin", package: "benchmark")]
        ),
    ]
)
