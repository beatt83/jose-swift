// Workloads adapted from the jose-swift side of JWSETKit's comparison suite
// (https://github.com/amosavian/JWSETKit, Benchmarks/Comparison/joseswift-side),
// Copyright (c) 2023 Amir Abbas Mousavian, MIT License. The payload, static keys and
// benchmark names are kept identical so results can be set beside the figures
// published there. Additions of this repository: the `-nativeKey` rows pass an already-built
// CryptoKit or swift-crypto key instead of a `JWK`; `sign-ES384` and `sign-ES512` cover the other NIST curves;
// the EdDSA and ML-DSA rows (EdDSA, ML-DSA-65, ML-DSA-87, each with a JWK and a native key);
// `validate-algorithm`, `parse-jws-compact` and the `base64url-*` rows isolate single steps of
// signing and verification.

import Benchmark
import Crypto
import _CryptoExtras
import Foundation
import JSONWebAlgorithms
import JSONWebEncryption
import JSONWebKey
import JSONWebSignature
import JSONWebToken
import Tools

/// A realistic OIDC ID token (~14 claims), matched with the JWSETKit / jwt-kit sides so all three
/// encode the same payload. `JWTRegisteredFieldsClaims` only models the 7 registered claims; the
/// identity + custom claims are added as plain `Codable` fields (jose-swift's `JWT.signed` encodes
/// the payload via its synthesized `Encodable`, so extra fields just serialize alongside).
struct BenchPayload: JWTRegisteredFieldsClaims, Codable {
    var iss: String?
    var sub: String?
    var aud: [String]?
    var exp: Date?
    var nbf: Date?
    var iat: Date?
    var jti: String?
    var name: String?
    var givenName: String?
    var familyName: String?
    var preferredUsername: String?
    var email: String?
    var emailVerified: Bool?
    var roles: [String]?
    func validateExtraClaims() throws {}

    enum CodingKeys: String, CodingKey {
        case iss, sub, aud, exp, nbf, iat, jti, name, email, roles
        case givenName = "given_name"
        case familyName = "family_name"
        case preferredUsername = "preferred_username"
        case emailVerified = "email_verified"
    }
}

/// Fixed key material shared across all comparison libraries (see ../../../StaticKeys.md). Decoded
/// from the same JWK JSON the other sides use, so RSA/EC timings are reproducible and comparable.
enum StaticKeys {
    static let ecP256JSON = Data(#"{"kty":"EC","x":"lao6hsRUSc4ICMV8USSk-_O64dvzuwNY8JuWvROBZCw","y":"CpzpgGswiMCysRsSHkrAJ3fWAf49bmNQsqNbGqKb9-s","crv":"P-256","d":"7LfJ2Rf6FF4grHppvs3hJLzkrOAVg_kdnKgg5MMYmas"}"#.utf8)
    static let rsa2048JSON = Data(#"{"kty":"RSA","qi":"AMKqHITIGF4biHEOfJOG7GtclS-INU1fkGSrLghkw2Yn-ZfFh9R5UiP7PBxQErS_3ZfLHoCifj4LDWASIN9hT7X5BgC9Dtx7gwan1GFqXTJnPsLVgL9vODgfbQQbWmPKmH_1dXEKn4Z5WM-dkupuoR3h11DWOzwCMlgFnX_UhXAi","e":"AQAB","n":"AOK9ZrYbHjMLfKD4_53FQzu2a2yZ9tXaOpsa4qyGO9-26FYMd4yewrkvkxGFeyl1k5O2SkeGqEf1AbQtKP5-5iMZJVq4HL-Ewcgi9yz0TxSiPM7JsLdBmWHBRuBY7pevBEe11AQvIGva8Dv0bcfiXF_ZOwPRBEddgRb4L9qFC-3I6RS1x7Sqgqjpuvfi1g7YGx-BNJQMThrnEJYc7-3xxPuAmjUKjdKbQ9Ul7Qz3IK1pfnThPDwI9EQUJCiK1Q9ByYpadkroKhtK6jDfYg9aMsuLVQBCjT5ZMpeeRkfkwpIDqJmB1tyv9OkZvY9Q9pSaBqxOIEFcBRe6_CRJeNFZ810","p":"APt_U6Zzm0FJiBWq-pLJeFwoYU2AfpZy2Y9Raoz_Ud-G-SQsPN31fPygEot-UXeNGEq3gjUxSAXZBYkmjebl4HTuv8y0adh530VYLZcxoU6VYsmptW3x5n9V4r-UPWC7hqEyP7MbdHKCq8Ul3YkgfmXvc_IOVDbrYalWEphtGwpj","dq":"Gqbl-dwJ7XLhBya5i5KWkXpXop0yzTUqgXortaAfhSEJ-RDY46ITngThaNdLfFmEA0856-nnFzzfkoNTS866jBsorJwi7rIyoAVUBcLzzdOdA25HkvbXsv1hQIy7Cwam2EAwx8xUhjM9BOBY2bcrHj5TSHVMicvvTx3l7BX2GOE","d":"PFu7CeMyKNh39soSEce_XBf1hNV_lfIgA8YmbVLWgXlJZA6xjGd-4pk9hz6HSMQZ4wp1v5CjH3SjXXlgHk9dqB47iWjVjk4i38ofDoKCwrVlho6-UipOUG2JFpPV_98BPq2yoOKCuPNxXCR3TOx_Nqy3Pw7XGsBTau_qnTspr8R5k90rC0njigwRU3HCuKK5lGuvdHruszScAf_fXi0hASdGaJJIcFjr6SJLJD7CfuNcRiGNvxExzoSLWurfbBsKWco0Wi3lv3TsT5vaXCVhYKplVdlZkYgVX6wLXi56ZkYmpFgV_zWfRAYxk-DcEAulq9DvtzpGXKt38fGUL6kR6Q","dp":"AI0XxrcoPl6nQQhe7sqw6qxRHx2ay-ndrv5_f5Zwmt8bWuSXSOKBGcikiSLnEA9RAeLRBuSOrEhTk455KbzzFDSlyMawJH2FCeRebt1Ww5dRqaVXZ2iyAE1JwrcWFEUTj5kZlrEF4xNnCbTF5H5M03yelN6keUyCSzz0A-StuTDf","q":"AObMmtD7Qc8ufnHrdPuKFcld8L4iR8s6tp4yPSbTyyMy2EqDlYetcAl9AQFgfBBn7X2sjrglcjzAXZyDLFnpe8Qd7dxxGc3W6VfymypzmtEqCoWGDh0sMzU2RB_dNmKPfPxzC6LPtNrrAEZFMzc0qZY9Nc-UdwoHWA1vqb3Uxpc_"}"#.utf8)
    static let hmac = Data("benchmark-hmac-secret-benchmark-hmac-secret-0123".utf8)
}

let benchmarks: @Sendable () -> Void = {
    // The same realistic ~14-claim OIDC ID token the JWSETKit / jwt-kit sides encode — now fully
    // size-matched across all three frameworks.
    let payload = BenchPayload(
        iss: "https://issuer.example.com",
        sub: "248289761001",
        aud: ["https://api.example.com"],
        exp: Date(timeIntervalSince1970: 2_524_608_000), // far-future so verify never fails on expiry
        nbf: Date(timeIntervalSince1970: 1_700_000_000),
        iat: Date(timeIntervalSince1970: 1_700_000_000),
        jti: "id-1f1a2b3c4d5e6f70",
        name: "Jane Q. Public",
        givenName: "Jane",
        familyName: "Public",
        preferredUsername: "j.public",
        email: "jane.public@example.com",
        emailVerified: true,
        roles: ["admin", "editor", "viewer"]
    )

    let key = try! JSONDecoder().decode(JWK.self, from: StaticKeys.ecP256JSON)

    let signed = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
        key: key
    ).jwtString

    Benchmark("joseswift-sign-ES256") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
                key: key
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-ES256") { b in
        for _ in b.scaledIterations {
            // Return the payload Data (Sendable) rather than the non-Sendable JWT itself.
            try await blackHole(JWT.verify(jwtString: signed, senderKey: key).payload)
        }
    }

    // ES256 with CryptoKit keys built once, outside the timed loop.
    let nativePrivate = try! P256.Signing.PrivateKey(
        rawRepresentation: Data(base64Encoded: "7LfJ2Rf6FF4grHppvs3hJLzkrOAVg/kdnKgg5MMYmas=")!
    )
    let nativePublic = nativePrivate.publicKey
    Benchmark("joseswift-sign-ES256-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
                key: nativePrivate
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-ES256-nativeKey") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signed, senderKey: nativePublic).payload)
        }
    }

    // ES384 / ES512 — keys generated once per run; only the curve differs from the ES256 row.
    let p384Key = P384.Signing.PrivateKey().jwk
    Benchmark("joseswift-sign-ES384") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES384),
                key: p384Key
            ).jwtString)
        }
    }
    let p521Key = P521.Signing.PrivateKey().jwk
    Benchmark("joseswift-sign-ES512") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES512),
                key: p521Key
            ).jwtString)
        }
    }

    // RS256 — same static RSA-2048 JWK as the other sides (jose-swift decodes it to its
    // CryptoSwift-backed RSA internally; note the differing RSA backend, ../../README.md).
    let rsaKey = try! JSONDecoder().decode(JWK.self, from: StaticKeys.rsa2048JSON)
    let signedRS256 = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: .RS256),
        key: rsaKey
    ).jwtString

    Benchmark("joseswift-sign-RS256") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .RS256),
                key: rsaKey
            ).jwtString)
        }
    }
    let rsaVerifyKey = UncheckedBox(rsaKey)
    Benchmark("joseswift-verify-RS256") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedRS256, senderKey: rsaVerifyKey.value).payload)
        }
    }

    // The same RSA key, built once as a swift-crypto key and passed in place of the JWK.
    let nativeRSAPrivate = try! _RSA.Signing.PrivateKey(
        n: rsaKey.n!, e: rsaKey.e!, d: rsaKey.d!, p: rsaKey.p!, q: rsaKey.q!
    )
    let nativeRSAPublic = UncheckedBox(nativeRSAPrivate.publicKey)
    Benchmark("joseswift-sign-RS256-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .RS256),
                key: nativeRSAPrivate
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-RS256-nativeKey") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedRS256, senderKey: nativeRSAPublic.value).payload)
        }
    }

    // PS256 — the same RSA-2048 key with PSS padding.
    let signedPS256 = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: .PS256),
        key: rsaKey
    ).jwtString

    Benchmark("joseswift-sign-PS256") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .PS256),
                key: rsaKey
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-PS256") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedPS256, senderKey: rsaVerifyKey.value).payload)
        }
    }

    Benchmark("joseswift-sign-PS256-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .PS256),
                key: nativeRSAPrivate
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-PS256-nativeKey") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedPS256, senderKey: nativeRSAPublic.value).payload)
        }
    }

    // HS256 — symmetric key from fixed bytes.
    let hmacKey = SymmetricKey(data: StaticKeys.hmac)
    let signedHS256 = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256),
        key: hmacKey
    ).jwtString

    Benchmark("joseswift-sign-HS256") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(
                payload: payload,
                protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256),
                key: hmacKey
            ).jwtString)
        }
    }
    Benchmark("joseswift-verify-HS256") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedHS256, senderKey: hmacKey).payload)
        }
    }

    // MARK: Single steps of signing and verification

    // The algorithm check `JWT.verify` runs by default, alone, on an already-parsed token. It is
    // called through the protocol, as `JWT.verify` calls it: on the concrete type, in an async
    // context, Swift would pick the protocol's async default over the type's own method.
    let parsedJWT = UncheckedBox(try! JWT(jwtString: signedHS256))
    let algorithmValidator: any ClaimValidator & Sendable = SigningAlgorithmBlackListValidator(blackList: [.none])
    Benchmark("joseswift-validate-algorithm") { b in
        for _ in b.scaledIterations {
            try await algorithmValidator.isValid(parsedJWT.value)
        }
    }

    // Compact string to `JWS`: split, three Base64URL decodes and a header JSON decode.
    Benchmark("joseswift-parse-jws-compact") { b in
        for _ in b.scaledIterations {
            try blackHole(JWS(jwsString: signedHS256).payload)
        }
    }

    // Base64URL on 1 KiB of fixed bytes (every value 0...255 appears, so both `-` and `_` do).
    let kilobyte = Data((0 ..< 1024).map { UInt8(truncatingIfNeeded: $0 &* 31) })
    let kilobyteEncoded = Base64URL.encode(kilobyte)
    Benchmark("joseswift-base64url-encode-1KB") { b in
        for _ in b.scaledIterations {
            blackHole(Base64URL.encode(kilobyte))
        }
    }
    Benchmark("joseswift-base64url-decode-1KB") { b in
        for _ in b.scaledIterations {
            try blackHole(Base64URL.decode(kilobyteEncoded))
        }
    }

    // MARK: JWE (synchronous on both encrypt and decrypt — no async bridge)

    let plaintext = Data("the quick brown fox jumps over the lazy dog".utf8)

    // ECDH-ES / A256GCM — the same static P-256 JWK (`key`); same curve material serves key
    // agreement.
    let encryptedECDH = try! JWE(
        payload: plaintext,
        keyManagementAlg: .ecdhES,
        encryptionAlgorithm: .a256GCM,
        recipientKey: key
    ).compactSerialization

    Benchmark("joseswift-jwe-encrypt-ECDHES-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .ecdhES,
                encryptionAlgorithm: .a256GCM,
                recipientKey: key
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-ECDHES-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedECDH, recipientKey: key))
        }
    }

    // RSA-OAEP-256 / A256GCM — reuses the same static RSA-2048 JWK (`rsaKey`).
    let encryptedRSA = try! JWE(
        payload: plaintext,
        keyManagementAlg: .rsaOAEP256,
        encryptionAlgorithm: .a256GCM,
        recipientKey: rsaKey
    ).compactSerialization

    Benchmark("joseswift-jwe-encrypt-RSAOAEP-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .rsaOAEP256,
                encryptionAlgorithm: .a256GCM,
                recipientKey: rsaKey
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-RSAOAEP-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedRSA, recipientKey: rsaKey))
        }
    }

    // The same keys built once as native keys and passed in place of the JWKs.
    let nativeAgreementPrivate = try! P256.KeyAgreement.PrivateKey(
        rawRepresentation: nativePrivate.rawRepresentation
    )
    let nativeAgreementPublic = nativeAgreementPrivate.publicKey
    Benchmark("joseswift-jwe-encrypt-ECDHES-A256GCM-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .ecdhES,
                encryptionAlgorithm: .a256GCM,
                recipientKey: nativeAgreementPublic
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-ECDHES-A256GCM-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedECDH, recipientKey: nativeAgreementPrivate))
        }
    }

    let nativeRSADecryptionKey = try! _RSA.Encryption.PrivateKey(
        n: rsaKey.n!, e: rsaKey.e!, d: rsaKey.d!, p: rsaKey.p!, q: rsaKey.q!
    )
    let nativeRSAEncryptionKey = nativeRSADecryptionKey.publicKey
    Benchmark("joseswift-jwe-encrypt-RSAOAEP-A256GCM-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .rsaOAEP256,
                encryptionAlgorithm: .a256GCM,
                recipientKey: nativeRSAEncryptionKey
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-RSAOAEP-A256GCM-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedRSA, recipientKey: nativeRSADecryptionKey))
        }
    }

    // RSA1_5 with the static RSA key, as a JWK and as swift-crypto keys.
    let encryptedRSA15 = try! JWE(
        payload: plaintext,
        keyManagementAlg: .rsa1_5,
        encryptionAlgorithm: .a256GCM,
        recipientKey: rsaKey
    ).compactSerialization
    Benchmark("joseswift-jwe-encrypt-RSA15-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .rsa1_5,
                encryptionAlgorithm: .a256GCM,
                recipientKey: rsaKey
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-RSA15-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedRSA15, recipientKey: rsaKey))
        }
    }
    Benchmark("joseswift-jwe-decrypt-RSA15-A256GCM-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedRSA15, recipientKey: nativeRSADecryptionKey))
        }
    }

    // Direct encryption with a fixed 256-bit key: no key management, so the rows show the cost of
    // parsing, headers and AAD around the content encryption.
    let directKey = Data(repeating: 0x11, count: 32)
    let directJWK = JWK(keyType: .octetSequence, key: directKey)
    let encryptedDirect = try! JWE(
        payload: plaintext,
        keyManagementAlg: .direct,
        encryptionAlgorithm: .a256GCM,
        cek: directKey
    ).compactSerialization
    Benchmark("joseswift-jwe-encrypt-dir-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .direct,
                encryptionAlgorithm: .a256GCM,
                cek: directKey
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-dir-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedDirect, recipientKey: directJWK))
        }
    }
    let directKey512 = Data(repeating: 0x22, count: 64)
    let directJWK512 = JWK(keyType: .octetSequence, key: directKey512)
    let encryptedDirectCBC = try! JWE(
        payload: plaintext,
        keyManagementAlg: .direct,
        encryptionAlgorithm: .a256CBCHS512,
        cek: directKey512
    ).compactSerialization
    Benchmark("joseswift-jwe-encrypt-dir-A256CBCHS512") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .direct,
                encryptionAlgorithm: .a256CBCHS512,
                cek: directKey512
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-dir-A256CBCHS512") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedDirectCBC, recipientKey: directJWK512))
        }
    }

    // PBES2 with the default 1000 iterations: the cost is the PBKDF2 key derivation.
    let pbes2Password = Data("benchmark-password".utf8)
    let encryptedPBES2 = try! JWE(
        payload: plaintext,
        keyManagementAlg: .pbes2HS256A128KW,
        encryptionAlgorithm: .a256GCM,
        password: pbes2Password
    ).compactSerialization
    Benchmark("joseswift-jwe-encrypt-PBES2HS256-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .pbes2HS256A128KW,
                encryptionAlgorithm: .a256GCM,
                password: pbes2Password
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-PBES2HS256-A256GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedPBES2, password: pbes2Password))
        }
    }

    // MARK: HPKE

    // HPKE-0 (P-256) and HPKE-3 (X25519) Integrated Encryption, and HPKE-0-KE wrapping an A128GCM
    // content key, with JWKs and with CryptoKit keys built outside the timed loop.
    let hpkeP256Private = nativeAgreementPrivate.jwkRepresentation
    let hpkeP256Public = nativeAgreementPublic.jwkRepresentation
    let nativeX25519 = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: 0x2B, count: 32))
    let hpkeX25519Private = nativeX25519.jwkRepresentation
    let hpkeX25519Public = nativeX25519.publicKey.jwkRepresentation
    let encryptedHPKE0 = try! JWE(payload: plaintext, keyManagementAlg: .hpke0, recipientKey: hpkeP256Public).compactSerialization
    let encryptedHPKE3 = try! JWE(payload: plaintext, keyManagementAlg: .hpke3, recipientKey: hpkeX25519Public).compactSerialization
    let encryptedHPKE0KE = try! JWE(
        payload: plaintext,
        keyManagementAlg: .hpke0KE,
        encryptionAlgorithm: .a128GCM,
        recipientKey: hpkeP256Public
    ).compactSerialization
    Benchmark("joseswift-jwe-encrypt-HPKE0") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(payload: plaintext, keyManagementAlg: .hpke0, recipientKey: hpkeP256Public).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-HPKE0") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedHPKE0, recipientKey: hpkeP256Private))
        }
    }
    Benchmark("joseswift-jwe-encrypt-HPKE0-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(payload: plaintext, keyManagementAlg: .hpke0, recipientKey: nativeAgreementPublic).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-HPKE0-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedHPKE0, recipientKey: nativeAgreementPrivate))
        }
    }
    Benchmark("joseswift-jwe-encrypt-HPKE3") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(payload: plaintext, keyManagementAlg: .hpke3, recipientKey: hpkeX25519Public).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-HPKE3") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedHPKE3, recipientKey: hpkeX25519Private))
        }
    }
    Benchmark("joseswift-jwe-decrypt-HPKE3-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedHPKE3, recipientKey: nativeX25519))
        }
    }
    Benchmark("joseswift-jwe-encrypt-HPKE0KE-A128GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE(
                payload: plaintext,
                keyManagementAlg: .hpke0KE,
                encryptionAlgorithm: .a128GCM,
                recipientKey: hpkeP256Public
            ).compactSerialization)
        }
    }
    Benchmark("joseswift-jwe-decrypt-HPKE0KE-A128GCM") { b in
        for _ in b.scaledIterations {
            try blackHole(JWE.decrypt(compactString: encryptedHPKE0KE, recipientKey: hpkeP256Private))
        }
    }

    // MARK: EdDSA and ML-DSA

    // EdDSA with a fixed Ed25519 key, as a JWK and as a CryptoKit key built outside the timed loop.
    let nativeEd25519 = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 0x2A, count: 32))
    let ed25519Key = nativeEd25519.jwkRepresentation
    let ed25519PublicKey = nativeEd25519.publicKey
    let signedEdDSA = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA),
        key: ed25519Key
    ).jwtString
    Benchmark("joseswift-sign-EdDSA") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: ed25519Key).jwtString)
        }
    }
    Benchmark("joseswift-verify-EdDSA") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedEdDSA, senderKey: ed25519Key.publicKey).payload)
        }
    }
    Benchmark("joseswift-sign-EdDSA-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .EdDSA), key: nativeEd25519).jwtString)
        }
    }
    Benchmark("joseswift-verify-EdDSA-nativeKey") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signedEdDSA, senderKey: ed25519PublicKey).payload)
        }
    }

    // ML-DSA-65 and ML-DSA-87 from fixed seeds. CryptoKit has ML-DSA from macOS 26.
    if #available(macOS 26.0, *) {
        let seed = Data(repeating: 0x2A, count: 32)
        mlDSABenchmarks(
            name: "MLDSA65",
            algorithm: .MLDSA65,
            payload: payload,
            nativePrivate: try! MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
        )
        mlDSABenchmarks(
            name: "MLDSA87",
            algorithm: .MLDSA87,
            payload: payload,
            nativePrivate: try! MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
        )
    }
}

protocol MLDSABenchmarkKey: KeyRepresentable, JWKRepresentable, Sendable {
    associatedtype PublicKey: KeyRepresentable & JWKRepresentable & Sendable
    var publicKey: PublicKey { get }
}

@available(macOS 26.0, *)
extension MLDSA65.PrivateKey: MLDSABenchmarkKey {}
@available(macOS 26.0, *)
extension MLDSA87.PrivateKey: MLDSABenchmarkKey {}

/// Sign and verify rows for one ML-DSA parameter set, with a JWK and with the CryptoKit key.
func mlDSABenchmarks<Key: MLDSABenchmarkKey>(
    name: String,
    algorithm: SigningAlgorithm,
    payload: BenchPayload,
    nativePrivate: Key
) {
    let privateJWK = nativePrivate.jwkRepresentation
    let publicJWK = nativePrivate.publicKey.jwkRepresentation
    let nativePublic = nativePrivate.publicKey
    let signed = try! JWT.signed(
        payload: payload,
        protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm),
        key: privateJWK
    ).jwtString
    Benchmark("joseswift-sign-\(name)") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm), key: privateJWK).jwtString)
        }
    }
    Benchmark("joseswift-verify-\(name)") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signed, senderKey: publicJWK).payload)
        }
    }
    Benchmark("joseswift-sign-\(name)-nativeKey") { b in
        for _ in b.scaledIterations {
            try blackHole(JWT.signed(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: algorithm), key: nativePrivate).jwtString)
        }
    }
    Benchmark("joseswift-verify-\(name)-nativeKey") { b in
        for _ in b.scaledIterations {
            try await blackHole(JWT.verify(jwtString: signed, senderKey: nativePublic).payload)
        }
    }
}

/// Wraps a non-`Sendable` value so it can be captured by a `@Sendable` async benchmark closure.
/// The closures only read it, so there is no mutation and no data race.
struct UncheckedBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) {
        self.value = value
    }
}
