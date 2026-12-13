# Security Considerations

When working with JSON Web Tokens (JWTs) and JSON Web Encryption (JWE), it's crucial to understand and address various security considerations to protect sensitive data and ensure the integrity of your cryptographic operations. This article highlights key security aspects to keep in mind while using the **jose-swift** library.

## Secure Defaults

jose-swift applies the following protections by default. Each article explains what the library does, the best
practices to follow and how to use the related options.

- <doc:UnsecuredTokens>: tokens with `alg` set to `none` are refused unless you explicitly allow them.
- <doc:HMACKeys>: HMAC signatures are verified only with keys that are explicitly symmetric.
- <doc:PBES2IterationLimits>: password-based JWEs are decrypted only with a password and a bounded iteration count.
- <doc:NestedJWTVerification>: every layer of a nested JWT is verified.
- <doc:ClaimValidation>: claims are validated for signed and encrypted JWTs alike.
- <doc:MultipleSignatures>: JWS JSON objects with several signatures are verified against the signers you choose.

## Key Management

### Secure Key Storage

Ensure that cryptographic keys are stored securely to prevent unauthorized access. Use secure storage mechanisms provided by the operating system, such as the Keychain on iOS and macOS, or the Secure Enclave for hardware-backed security.

### Key Rotation

Regularly rotate cryptographic keys to minimize the impact of a potential key compromise. Implement mechanisms to update keys without interrupting your application's operations.

### Key Revocation

Implement key revocation strategies to invalidate keys that are no longer secure. This is especially important for long-lived tokens and keys used in distributed systems.

## Algorithm Selection

### Use Strong Algorithms

Choose strong and recommended cryptographic algorithms for signing and encryption. Avoid using deprecated or weak algorithms that may be vulnerable to attacks.

For example, use algorithms like `RS256`, `ES256`, `PS256`, and `A256GCM` instead of weaker alternatives.

### Verify Algorithm Parameters

Ensure that the algorithms and parameters specified in the JWT or JWE headers are appropriate and secure. Validate the algorithm field (`alg`) in the header to prevent algorithm substitution attacks.

## Token Validation

### Verify Signatures

Always verify the signature of a JWT before trusting its contents. Failure to do so can result in accepting tokens that have been tampered with or forged.

Here's an example of verifying a JWT signature. `JWT.verify` throws if the signature or the default time claims are invalid:

```swift
// publicKey: the issuer's public key, for example a SecKey or P256.Signing.PublicKey
let jwt = try await JWT.verify(jwtString: jwtString, senderKey: publicKey)
```

### Validate Claims

Ensure that the claims within a JWT are valid and meet your application's requirements. Common claims to validate include `iss` (issuer), `aud` (audience), `exp` (expiration time), and `nbf` (not before).

Here's an example of validating claims while verifying. Passing `validators` replaces the default checks, so include the time claims:

```swift
let jwt = try await JWT.verify(
    jwtString: jwtString,
    senderKey: publicKey,
    validators: [
        .iss(expectedIssuer: "your-issuer"),
        .aud(expectedAudience: ["your-audience"]),
        .exp(),
        .nbf(required: false),
        .iat(required: false)
    ]
)
```

See <doc:ClaimValidation> for encrypted JWTs and custom validators.

## Encryption

### Use Strong Encryption Algorithms

Use strong encryption algorithms to protect the confidentiality of your data. For example, use `A256GCM` for content encryption.

Here's an example of encrypting data with a strong algorithm:

```swift
let payload = Data("Your payload data".utf8)
// recipientPublicKey: the recipient's key, for example a P256.KeyAgreement.PublicKey

let jwe = try JWE(
    payload: payload,
    keyManagementAlg: .ecdhES,
    encryptionAlgorithm: .a256GCM,
    recipientKey: recipientPublicKey
)
let compact = jwe.compactSerialization
```

### Ensure Proper Initialization Vector (IV) Usage

Use unique initialization vectors (IVs) for each encryption operation to prevent IV reuse attacks. The **jose-swift** library handles IV generation automatically, but it's important to understand its significance.

## Protecting Against Common Attacks

### Replay Attacks

Include a unique identifier (`jti` claim) in your JWTs and store it server-side to detect and prevent replay attacks.

### Man-in-the-Middle Attacks

Use Transport Layer Security (TLS) to encrypt the communication channels between clients and servers. This helps prevent man-in-the-middle attacks and ensures data integrity and confidentiality during transmission.

## Data Key Types

When using `Data` key types for signatures, it is essential to specify the `alg` (algorithm) field in the header. This ensures that the correct algorithm is used for signing and verification processes. The **jose-swift** library requires the `alg` field to be set when using `Data` keys.

To verify an HMAC signature (`HS256`, `HS384`, `HS512`), pass a `SymmetricKey` or an `oct` JWK, not raw `Data`. See <doc:HMACKeys>.

## Key Representable Types

The **jose-swift** library supports various key types through the `KeyRepresentable` protocol. This protocol allows using different key types interchangeably in JWS, JWE, and JWT operations. Supported key types include:

- `JWK`
- `RSA` keys
- `SecKey`
- Curve25519 keys (Signing and Key Agreement)
- P256 keys (Signing and Key Agreement)
- P384 keys (Signing and Key Agreement)
- P521 keys (Signing and Key Agreement)
- secp256k1 keys (Signing and Key Agreement)

Here's an example of using a `SecKey` for signature verification:

```swift
// publicKey: a SecKey holding the signer's public key
let jws = try JWS(jwsString: jwsString)
let isValid = try jws.verify(key: publicKey)
```

And here's an example of using a `JWK` octet sequence for signing:

```swift
let payload = Data("Your payload data".utf8)
let secret = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
let jwk = JWK(keyType: .octetSequence, key: secret)
let jws = try JWS(
    payload: payload,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256),
    key: jwk
)
```
