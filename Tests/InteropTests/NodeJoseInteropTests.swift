/*
 * Copyright 2024 Gonçalo Frade
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import Crypto
import Foundation
import JSONWebAlgorithms
import JSONWebKey
import JSONWebSignature
import JSONWebToken
import XCTest

#if os(macOS) || os(Linux)

/// Exchanges ML-DSA keys, JWS and JWT ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) with the
/// [jose](https://github.com/panva/jose) library for JavaScript, an implementation of the RFC that is not this one.
///
/// The tests need Node.js 24.7 or later and npm. They are skipped when those are missing, unless the environment
/// has `JOSE_INTEROP_REQUIRED=1`, then they fail. The other side is `NodeJose/interop.mjs`.
final class NodeJoseInteropTests: XCTestCase {

    /// Half are ML-DSA-65 and half ML-DSA-87.
    private static let vectorCount = 10

    private struct Vector: Codable {
        let algorithm: String
        let publicJwk: JWK
        let privateJwk: JWK
        let payload: String
        let jws: String
        let sub: String
        let jwt: String
        var expiredJwt: String?
    }

    // MARK: - Tests

    func testJoseSwiftSignsNodeJoseVerifies() throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let nodeJose = try Self.nodeJose()

        let vectors = try (0..<Self.vectorCount).map { index in
            var key = index % 2 == 0
                ? try MLDSA65.PrivateKey().jwkRepresentation
                : try MLDSA87.PrivateKey().jwkRepresentation
            key.keyID = try key.thumbprint()
            let algorithm = try key.signingAlgorithm()
            var header = DefaultJWSHeaderImpl(algorithm: algorithm)
            header.keyID = key.keyID
            let payload = "jose-swift payload \(index)"
            let subject = "jose-swift subject \(index) \(UUID().uuidString)"

            let jws = try JWS(payload: Data(payload.utf8), protectedHeader: header, key: key)
            let jwt = try JWT.signed(
                claims: {
                    IssuerClaim(value: "jose-swift")
                    SubjectClaim(value: subject)
                    AudienceClaim(value: "node-jose")
                    IssuedAtClaim(value: Date())
                    ExpirationTimeClaim(value: Date().addingTimeInterval(3600))
                },
                protectedHeader: header,
                key: key
            )
            return Vector(
                algorithm: algorithm.rawValue,
                publicJwk: key.publicKey,
                privateJwk: key,
                payload: payload,
                jws: jws.compactSerialization,
                sub: subject,
                jwt: jwt.jwtString
            )
        }

        let file = try temporaryFile(named: "jose-swift-signed.json")
        try JSONEncoder().encode(vectors).write(to: file)

        let result = try nodeJose.run(["verify", file.path])
        XCTAssertEqual(result.status, 0, "jose rejected ML-DSA keys, JWS or JWT from jose-swift:\n\(result.output)")
    }

    func testNodeJoseSignsJoseSwiftVerifies() async throws {
        guard #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, macCatalyst 26.0, visionOS 26.0, *) else {
            throw XCTSkip("ML-DSA needs version 26 of the Apple operating systems")
        }
        let nodeJose = try Self.nodeJose()

        let file = try temporaryFile(named: "node-jose-signed.json")
        let result = try nodeJose.run(["sign", file.path, String(Self.vectorCount)])
        XCTAssertEqual(result.status, 0, "jose could not sign ML-DSA JWS and JWT:\n\(result.output)")

        let vectors = try JSONDecoder().decode([Vector].self, from: Data(contentsOf: file))
        XCTAssertEqual(vectors.count, Self.vectorCount)

        for (index, vector) in vectors.enumerated() {
            let algorithm = try XCTUnwrap(SigningAlgorithm(rawValue: vector.algorithm))
            XCTAssertEqual(algorithm, index % 2 == 0 ? .MLDSA65 : .MLDSA87, "Vector \(index)")
            let publicKey = vector.publicJwk
            let privateKey = vector.privateJwk

            // The key of jose is an AKP key, and jose-swift computes the same thumbprint for it.
            XCTAssertEqual(publicKey.keyType, .algorithmKeyPair, "Key \(index)")
            XCTAssertEqual(publicKey.algorithm, vector.algorithm, "Key \(index)")
            XCTAssertNil(publicKey.priv, "Key \(index)")
            XCTAssertEqual(try publicKey.thumbprint(), publicKey.keyID, "Thumbprint of key \(index)")

            // jose-swift signs with the private key of jose, and that verifies with the public key of jose.
            XCTAssertEqual(privateKey.priv?.count, 32, "Private key \(index)")
            XCTAssertEqual(privateKey.pub, publicKey.pub, "Private key \(index)")
            let signed = try JWS(payload: Data("signed by jose-swift".utf8), key: privateKey)
            XCTAssertTrue(
                try JWS(jwsString: signed.compactSerialization).verify(key: publicKey),
                "Private key \(index) of jose"
            )

            let jws = try JWS(jwsString: vector.jws)
            XCTAssertEqual(jws.protectedHeader.algorithm, algorithm, "JWS \(index)")
            XCTAssertEqual(jws.protectedHeader.keyID, publicKey.keyID, "JWS \(index)")
            XCTAssertEqual(String(decoding: jws.payload, as: UTF8.self), vector.payload, "JWS \(index)")
            XCTAssertTrue(try jws.verify(key: publicKey), "JWS \(index) from jose did not verify")

            let jwt = try await JWT.verify(jwtString: vector.jwt, senderKey: publicKey)
            let claims = try JSONDecoder.jwt.decode(DefaultJWTClaimsImpl.self, from: jwt.payload)
            XCTAssertEqual(claims.iss, "node-jose", "JWT \(index)")
            XCTAssertEqual(claims.sub, vector.sub, "JWT \(index)")
            XCTAssertEqual(claims.aud, ["jose-swift"], "JWT \(index)")
            guard case .jws(let jwtJWS) = jwt.format else {
                XCTFail("JWT \(index) from jose is not a JWS")
                continue
            }
            XCTAssertEqual(jwtJWS.protectedHeader.algorithm, algorithm, "JWT \(index)")
            XCTAssertEqual(jwtJWS.protectedHeader.type, "JWT", "JWT \(index)")

            // Its signature is valid, so only the claims can refuse it.
            let expired = try XCTUnwrap(vector.expiredJwt, "Missing expired JWT \(index)")
            XCTAssertTrue(try JWS(jwsString: expired).verify(key: publicKey), "Expired JWT \(index)")
            do {
                _ = try await JWT.verify(jwtString: expired, senderKey: publicKey)
                XCTFail("Expired JWT \(index) from jose was accepted")
            } catch {}
        }
    }

    // MARK: - Node.js process

    /// The Node.js command line that runs `interop.mjs` next to an installed jose library.
    private struct NodeJose: Sendable {
        let node: URL
        let script: URL

        func run(_ arguments: [String]) throws -> (status: Int32, output: String) {
            try runProcess(node, ["--no-warnings", script.path] + arguments)
        }
    }

    private enum Setup: Sendable {
        case ready(NodeJose)
        case unavailable(String)
    }

    /// Resolved once for all the tests, npm is only invoked one time. The harness is copied out of the source
    /// tree before installing, so `node_modules` never lands in the repository.
    private static let setup: Setup = {
        let source = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("NodeJose")

        guard let node = findExecutable("node"), (try? runProcess(node, ["--version"]).status) == 0 else {
            return .unavailable("Node.js is not installed")
        }
        guard let npm = findExecutable("npm") else {
            return .unavailable("npm is not installed")
        }

        do {
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("jose-swift-interop-node-jose-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            for file in ["package.json", "package-lock.json", "interop.mjs"] {
                try FileManager.default.copyItem(
                    at: source.appendingPathComponent(file),
                    to: directory.appendingPathComponent(file)
                )
            }

            let install = try runProcess(
                npm,
                ["ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                path: node.deletingLastPathComponent().path,
                currentDirectory: directory
            )
            guard install.status == 0 else {
                return .unavailable("npm could not install the jose library:\n\(install.output)")
            }

            let nodeJose = NodeJose(node: node, script: directory.appendingPathComponent("interop.mjs"))
            let check = try nodeJose.run(["check"])
            guard check.status == 0 else {
                return .unavailable(check.output.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            return .ready(nodeJose)
        } catch {
            return .unavailable("Node.js could not be run: \(error)")
        }
    }()

    private static func nodeJose() throws -> NodeJose {
        switch setup {
        case .ready(let nodeJose):
            return nodeJose
        case .unavailable(let reason):
            if ProcessInfo.processInfo.environment["JOSE_INTEROP_REQUIRED"] == "1" {
                XCTFail("jose interoperability tests cannot run: \(reason)")
            }
            throw XCTSkip("jose interoperability tests skipped: \(reason)")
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
}

#endif
