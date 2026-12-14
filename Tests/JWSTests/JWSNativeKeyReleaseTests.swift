import Crypto
import JSONWebAlgorithms
import JSONWebKey
@testable import JSONWebSignature
import XCTest

final class JWSNativeKeyReleaseTests: XCTestCase {
    private let payload = Data("payload".utf8)

    func testSigningAndVerifyingLeaveTheCallersJWKEmpty() throws {
        let privateJWK = P256.Signing.PrivateKey().jwkRepresentation
        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: privateJWK)
        XCTAssertNil(privateJWK.nativeKeys.get(P256.Signing.PrivateKey.self))

        XCTAssertTrue(try jws.verify(key: privateJWK))
        XCTAssertNil(privateJWK.nativeKeys.get(P256.Signing.PrivateKey.self))
        XCTAssertNil(privateJWK.nativeKeys.get(P256.Signing.PublicKey.self))
    }

    func testAPreparedKeyIsReleasedWhenTheOperationEnds() throws {
        let nativeKey = P256.Signing.PrivateKey()
        let prepared = try prepareJWK(header: nil, key: nativeKey)
        XCTAssertNotNil(prepared.nativeKeys.get(P256.Signing.PrivateKey.self))
        prepared.releaseNativeKey()
        XCTAssertNil(prepared.nativeKeys.get(P256.Signing.PrivateKey.self))

        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: nativeKey)
        XCTAssertTrue(try jws.verify(key: nativeKey.publicKey))
    }

    func testThePublicKeyOfANativeKeyJWKCannotSignAJWS() throws {
        let publicJWK = P256.Signing.PrivateKey().jwk.publicKey
        XCTAssertThrowsError(
            try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: publicJWK)
        )
    }
}
