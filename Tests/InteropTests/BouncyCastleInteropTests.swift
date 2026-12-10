// BouncyCastleInteropTests
//
// Checks that ES256K signatures are interoperable between this library and Bouncy Castle:
//
//   1. jose-swift signs, Bouncy Castle verifies.
//   2. Bouncy Castle signs, jose-swift verifies.
//
// Each direction covers raw (64 bytes big-endian R || S) signatures, DER signatures and JWS compact
// serialization, with the default flags (`ES256KVerifier.bouncyCastleFailSafe = false`).
//
// Bouncy Castle runs in a Java process, `BouncyCastle/BCInterop.java`, and the two sides exchange
// test vectors through a `key=value` file described in that source. The Bouncy Castle jar is
// resolved with Maven from `BouncyCastle/pom.xml`, the first run needs network access.
//
// The tests are skipped when a JDK or Maven are not installed, and on platforms that cannot
// launch processes. Set the environment variable `JOSE_INTEROP_REQUIRED=1` to fail instead.

import Foundation
import JSONWebAlgorithms
import JSONWebKey
import JSONWebSignature
import XCTest

#if os(macOS) || os(Linux)

final class BouncyCastleInteropTests: XCTestCase {

    private static let vectorCount = 50

    // MARK: - Tests

    func testJoseSwiftSignsBouncyCastleVerifies() throws {
        let bouncyCastle = try Self.bouncyCastle()
        let signer = try XCTUnwrap(SigningAlgorithm.ES256K.cryptoSigner)
        defer { ES256KSigner.outputFormat = .raw }

        var lines = ["count=\(Self.vectorCount)"]
        for index in 0..<Self.vectorCount {
            let template = JWK(keyType: .ellipticCurve, curve: .secp256k1)
            let key = try XCTUnwrap(template.keyGeneration?.generateKeyPairJWK(purpose: .signing))
            let x = try XCTUnwrap(key.x)
            let y = try XCTUnwrap(key.y)
            let payload = Data("jose-swift vector \(index) \(UUID().uuidString)".utf8)

            ES256KSigner.invertedBytesR_S = false
            ES256KSigner.outputFormat = .raw
            let raw = try signer.sign(data: payload, key: key)
            let jws = try JWS(payload: payload, key: key).compactSerialization
            ES256KSigner.outputFormat = .der
            let der = try signer.sign(data: payload, key: key)

            lines.append("\(index).x=\(base64URLEncode(x))")
            lines.append("\(index).y=\(base64URLEncode(y))")
            lines.append("\(index).payload=\(base64URLEncode(payload))")
            lines.append("\(index).raw=\(base64URLEncode(raw))")
            lines.append("\(index).der=\(base64URLEncode(der))")
            lines.append("\(index).jws=\(jws)")
        }

        let vectors = try temporaryFile(named: "jose-swift-signed.properties")
        try (lines.joined(separator: "\n") + "\n").write(to: vectors, atomically: true, encoding: .utf8)

        let result = try bouncyCastle.run(["verify", vectors.path])
        XCTAssertEqual(result.status, 0, "Bouncy Castle rejected signatures from jose-swift:\n\(result.output)")
    }

    func testBouncyCastleSignsJoseSwiftVerifies() throws {
        let bouncyCastle = try Self.bouncyCastle()
        let verifier = try XCTUnwrap(SigningAlgorithm.ES256K.cryptoVerifier)
        ES256KVerifier.bouncyCastleFailSafe = false

        let vectorsFile = try temporaryFile(named: "bouncy-castle-signed.properties")
        let result = try bouncyCastle.run(["sign", vectorsFile.path, String(Self.vectorCount)])
        XCTAssertEqual(result.status, 0, "Bouncy Castle could not sign:\n\(result.output)")

        let vectors = try readVectors(vectorsFile)
        XCTAssertEqual(vectors["count"], String(Self.vectorCount))

        for index in 0..<Self.vectorCount {
            func value(_ name: String) throws -> String {
                try XCTUnwrap(vectors["\(index).\(name)"], "Missing \(index).\(name)")
            }
            let key = JWK(
                keyType: .ellipticCurve,
                curve: .secp256k1,
                x: try base64URLDecode(value("x")),
                y: try base64URLDecode(value("y"))
            )
            let payload = try base64URLDecode(value("payload"))

            XCTAssertTrue(
                try verifier.verify(data: payload, signature: base64URLDecode(value("raw")), key: key),
                "Raw signature \(index) from Bouncy Castle did not verify"
            )
            XCTAssertTrue(
                try verifier.verify(data: payload, signature: base64URLDecode(value("der")), key: key),
                "DER signature \(index) from Bouncy Castle did not verify"
            )
            XCTAssertTrue(
                try JWS(jwsString: value("jws")).verify(key: key),
                "JWS \(index) from Bouncy Castle did not verify"
            )
        }
    }

    // MARK: - Bouncy Castle process

    /// The Java command line that runs `BCInterop.java` with Bouncy Castle in the class path.
    private struct BouncyCastle: Sendable {
        let java: URL
        let classPath: String
        let source: URL

        func run(_ arguments: [String]) throws -> (status: Int32, output: String) {
            try runProcess(java, ["-cp", classPath, source.path] + arguments)
        }
    }

    private enum Setup: Sendable {
        case ready(BouncyCastle)
        case unavailable(String)
    }

    /// Resolved once for all the tests, Maven is only invoked one time.
    private static let setup: Setup = {
        let directory = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("BouncyCastle")

        guard let java = findExecutable("java"), (try? runProcess(java, ["-version"]).status) == 0 else {
            return .unavailable("a JDK is not installed")
        }
        guard let maven = findExecutable("mvn") else {
            return .unavailable("Maven is not installed")
        }

        let classPathFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("jose-swift-interop-\(UUID().uuidString).classpath")
        defer { try? FileManager.default.removeItem(at: classPathFile) }

        do {
            let result = try runProcess(maven, [
                "-q",
                "-f", directory.appendingPathComponent("pom.xml").path,
                "dependency:build-classpath",
                "-Dmdep.outputFile=\(classPathFile.path)"
            ])
            guard result.status == 0 else {
                return .unavailable("Maven could not resolve Bouncy Castle:\n\(result.output)")
            }
            let classPath = try String(contentsOf: classPathFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return .ready(BouncyCastle(
                java: java,
                classPath: classPath,
                source: directory.appendingPathComponent("BCInterop.java")
            ))
        } catch {
            return .unavailable("Maven could not be run: \(error)")
        }
    }()

    private static func bouncyCastle() throws -> BouncyCastle {
        switch setup {
        case .ready(let bouncyCastle):
            return bouncyCastle
        case .unavailable(let reason):
            if ProcessInfo.processInfo.environment["JOSE_INTEROP_REQUIRED"] == "1" {
                XCTFail("Bouncy Castle interoperability tests cannot run: \(reason)")
            }
            throw XCTSkip("Bouncy Castle interoperability tests skipped: \(reason)")
        }
    }

    // MARK: - Helpers

    private func temporaryFile(named name: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("jose-swift-interop-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory.appendingPathComponent(name)
    }

    private func readVectors(_ file: URL) throws -> [String: String] {
        var values = [String: String]()
        for line in try String(contentsOf: file, encoding: .utf8).split(separator: "\n") {
            guard !line.hasPrefix("#"), let separator = line.firstIndex(of: "=") else { continue }
            values[String(line[..<separator])] = String(line[line.index(after: separator)...])
        }
        return values
    }

    private func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func base64URLDecode(_ string: String) throws -> Data {
        var value = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while value.count % 4 != 0 { value += "=" }
        return try XCTUnwrap(Data(base64Encoded: value), "Invalid base64url value: \(string)")
    }
}

/// Looks for an executable in `PATH` and in the usual installation directories, test runners
/// started from Xcode do not inherit the shell `PATH`.
private func findExecutable(_ name: String) -> URL? {
    let path = ProcessInfo.processInfo.environment["PATH"] ?? ""
    let directories = path.split(separator: ":").map(String.init)
        + ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]
    return directories
        .map { URL(fileURLWithPath: $0).appendingPathComponent(name) }
        .first { FileManager.default.isExecutableFile(atPath: $0.path) }
}

/// Runs an executable and returns its exit status with the standard output and error together.
private func runProcess(_ executable: URL, _ arguments: [String]) throws -> (status: Int32, output: String) {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = executable
    process.arguments = arguments
    process.standardOutput = pipe
    process.standardError = pipe
    try process.run()
    let output = pipe.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    return (process.terminationStatus, String(decoding: output, as: UTF8.self))
}

#endif
