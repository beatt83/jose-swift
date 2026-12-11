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

import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import JSONWebSignature
@testable import JSONWebToken
import Tools
import XCTest

final class EncryptedJWTClaimsTests: XCTestCase {

    private let recipientKey = JWK.testingES256Pair

    private func encryptedJWT(_ claims: [String: Any]) throws -> String {
        let payload = try JSONSerialization.data(withJSONObject: claims)
        return try JWT.encrypt(
            payload: payload,
            keyManagementAlg: .ecdhES,
            encryptionAlgorithm: .a256GCM,
            recipientKey: recipientKey.publicKey
        ).jwtString
    }

    private func assertRejected(
        _ token: String,
        validators: [JWT.Validator] = JWT.Validator.defaultValidatorCluster,
        file: StaticString = #filePath,
        line: UInt = #line,
        matches: (Error) -> Bool
    ) async {
        do {
            _ = try await JWT.verify(jwtString: token, recipientKey: recipientKey, validators: validators)
            XCTFail("Encrypted JWT was accepted (senderKey overload)", file: file, line: line)
        } catch {
            XCTAssertTrue(matches(error), "Unexpected error \(error)", file: file, line: line)
        }
        do {
            _ = try await JWT.verify(jwtString: token, signerKey: nil, recipientKey: recipientKey, validators: validators)
            XCTFail("Encrypted JWT was accepted (signerKey overload)", file: file, line: line)
        } catch {
            XCTAssertTrue(matches(error), "Unexpected error \(error)", file: file, line: line)
        }
    }

    private var past: Int { Int(Date().timeIntervalSince1970) - 3600 }
    private var future: Int { Int(Date().timeIntervalSince1970) + 3600 }

    func testExpiredEncryptedJWTIsRejected() async throws {
        let token = try encryptedJWT(["exp": past])
        await assertRejected(token) { if case JWT.JWTError.expired = $0 { return true }; return false }
    }

    func testNotYetValidEncryptedJWTIsRejected() async throws {
        let token = try encryptedJWT(["nbf": future])
        await assertRejected(token) { if case JWT.JWTError.notYetValid = $0 { return true }; return false }
    }

    func testEncryptedJWTIssuedInTheFutureIsRejected() async throws {
        let token = try encryptedJWT(["iat": future])
        await assertRejected(token) { if case JWT.JWTError.issuedInTheFuture = $0 { return true }; return false }
    }

    func testEncryptedJWTWithWrongIssuerIsRejected() async throws {
        let token = try encryptedJWT(["iss": "other"])
        await assertRejected(token, validators: [.iss(expectedIssuer: "expected", required: false)]) {
            if case JWT.JWTError.issuerMismatch = $0 { return true }; return false
        }
    }

    func testEncryptedJWTWithWrongSubjectIsRejected() async throws {
        let token = try encryptedJWT(["sub": "other"])
        await assertRejected(token, validators: [.sub(expectedSubject: "expected", required: false)]) {
            if case JWT.JWTError.subjectMismatch = $0 { return true }; return false
        }
    }

    func testEncryptedJWTWithWrongAudienceIsRejected() async throws {
        let token = try encryptedJWT(["aud": "other"])
        await assertRejected(token, validators: [.aud(expectedAudience: ["expected"], required: false)]) {
            if case JWT.JWTError.audienceMismatch = $0 { return true }; return false
        }
    }

    func testEncryptedJWTWithMissingRequiredClaimIsRejected() async throws {
        let token = try encryptedJWT(["sub": "subject"])
        await assertRejected(token, validators: [.exp(required: true)]) {
            if case JWT.JWTError.requiredClaimMissing("exp") = $0 { return true }; return false
        }
    }

    func testValidEncryptedJWTPassesRequiredValidators() async throws {
        let token = try encryptedJWT([
            "iss": "issuer",
            "sub": "subject",
            "aud": ["audience"],
            "exp": future,
            "nbf": past,
            "iat": past
        ])
        let validators: [JWT.Validator] = [
            .iss(expectedIssuer: "issuer"),
            .sub(expectedSubject: "subject"),
            .aud(expectedAudience: ["audience"]),
            .exp(),
            .nbf(),
            .iat()
        ]
        let jwt = try await JWT.verify(jwtString: token, recipientKey: recipientKey, validators: validators)
        let claims = try JSONDecoder.jwt.decode(DefaultJWTClaimsImpl.self, from: jwt.payload)
        XCTAssertEqual(claims.sub, "subject")

        _ = try await JWT.verify(jwtString: token, signerKey: nil, recipientKey: recipientKey, validators: validators)
    }

    func testValidateClaimsOnDecryptedJWTUsesTheDecryptedClaims() async throws {
        let payload = try JSONSerialization.data(withJSONObject: ["exp": past])
        let jwe = try JWE(compactString: try encryptedJWT(["exp": past]))
        let jwt = JWT(payload: payload, format: .jwe(jwe))

        do {
            try await jwt.validateClaims(validators: [.exp(required: false)])
            XCTFail("Expired claims were accepted")
        } catch JWT.JWTError.expired {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testValidatingClaimsOfAnEncryptedStringFailsClosed() async throws {
        let token = try encryptedJWT(["exp": past])

        do {
            try await JWT.validateClaims(token, validators: [.exp(required: false)])
            XCTFail("Claims of an undecrypted JWE were accepted")
        } catch JWT.JWTError.cannotRetrievePayloadFromJWE {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testCustomValidatorReceivesTheDecryptedClaims() async throws {
        struct TenantValidator: ClaimValidator {
            let required = true
            func isValid(_ jwtString: String) throws {
                XCTFail("The string based method should not be called when the JWT based one is implemented")
            }
            func isValid(_ jwt: JWT) throws {
                let claims = try JSONSerialization.jsonObject(with: jwt.payload) as? [String: Any]
                guard claims?["tenant"] as? String == "expected" else {
                    throw JWT.JWTError.somethingWentWrong
                }
            }
        }

        let good = try encryptedJWT(["tenant": "expected"])
        _ = try await JWT.verify(jwtString: good, recipientKey: recipientKey, validators: [.custom(TenantValidator())])

        let bad = try encryptedJWT(["tenant": "other"])
        await assertRejected(bad, validators: [.custom(TenantValidator())]) {
            if case JWT.JWTError.somethingWentWrong = $0 { return true }; return false
        }
    }

    func testSignedJWTClaimsAreStillValidated() async throws {
        let signingKey = JWK.testingES256Pair
        let expiredAt = Date(timeIntervalSince1970: TimeInterval(past))
        let jwt = try JWT.signed(
            claims: { ExpirationTimeClaim(value: expiredAt) },
            protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
            key: signingKey
        )

        do {
            _ = try await JWT.verify(jwtString: jwt.jwtString, senderKey: signingKey)
            XCTFail("Expired signed JWT was accepted")
        } catch JWT.JWTError.expired {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testSingleStringAudienceIsReadAsAnAudience() async throws {
        let token = try encryptedJWT(["aud": "expected", "exp": past])
        await assertRejected(token, validators: [.aud(expectedAudience: ["expected"]), .exp()]) {
            if case JWT.JWTError.expired = $0 { return true }; return false
        }

        let valid = try encryptedJWT(["aud": "expected", "exp": future])
        _ = try await JWT.verify(jwtString: valid, recipientKey: recipientKey, validators: [.aud(expectedAudience: ["expected"])])
    }

    func testSignedJWTWithSingleStringAudienceStillChecksExpiration() async throws {
        let signingKey = JWK.testingES256Pair
        let payload = try JSONSerialization.data(withJSONObject: ["aud": "audience", "exp": past])
        let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256), key: signingKey)

        do {
            _ = try await JWT.verify(jwtString: jws.compactSerialization, senderKey: signingKey)
            XCTFail("Expired signed JWT with a string audience was accepted")
        } catch JWT.JWTError.expired {
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }
}
