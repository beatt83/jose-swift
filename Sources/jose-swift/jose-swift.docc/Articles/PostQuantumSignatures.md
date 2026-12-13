# Post-Quantum Signatures

How to sign and verify with ML-DSA, the post-quantum signature algorithm of JOSE.

## Overview

A large enough quantum computer would break RSA, ECDSA and EdDSA, the algorithms behind every asymmetric signature of
JOSE until now. ML-DSA is the signature algorithm that NIST standardized in FIPS 204 to resist that attack.
[RFC 9964](https://datatracker.ietf.org/doc/html/rfc9964) defines how ML-DSA is used in a JWS and how its keys are
written as a JWK.

The library supports two of the three parameter sets of the RFC:

| `alg`       | ``SigningAlgorithm`` | NIST security category | Public key | Signature  |
|-------------|----------------------|------------------------|------------|------------|
| `ML-DSA-65` | `.MLDSA65`           | 3                      | 1952 bytes | 3309 bytes |
| `ML-DSA-87` | `.MLDSA87`           | 5                      | 2592 bytes | 4627 bytes |

`ML-DSA-44` is not supported, because [swift-crypto](https://github.com/apple/swift-crypto) and CryptoKit do not
provide it.

## Requirements

The keys are the `MLDSA65` and `MLDSA87` keys of swift-crypto.

- **Apple platforms**: iOS 26, macOS 26, Mac Catalyst 26, tvOS 26, watchOS 26 or visionOS 26. On older versions the
  library still builds and runs. The key types do not exist there, and signing or verifying with an `AKP` JWK throws
  `CryptoError.algorithmNotAvailableOnThisOSVersion(alg:)`.
- **Linux, Android, Windows and the other platforms of swift-crypto**: always available, with no requirement on the
  version of the operating system. There the keys come from the BoringSSL that swift-crypto ships.

When your app supports older versions of the Apple platforms, use the keys inside an availability check:

```swift
if #available(iOS 26.0, macOS 26.0, watchOS 26.0, tvOS 26.0, visionOS 26.0, *) {
    let privateKey = try MLDSA65.PrivateKey()
    // Sign with ML-DSA
} else {
    // Sign with another algorithm
}
```

## Signing and verifying a JWS

```swift
let privateKey = try MLDSA65.PrivateKey()
let payload = Data("Hello, World!".utf8)

let jws = try JWS(
    payload: payload,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA65),
    key: privateKey
)

let isValid = try JWS(jwsString: jws.compactSerialization).verify(key: privateKey.publicKey)
```

The signature is pure ML-DSA with an empty context, as the RFC requires. ML-DSA signatures are randomized, so signing
the same payload twice gives two different signatures and both verify.

## Signing a JWT

```swift
let jwt = try JWT.signed(
    claims: {
        IssuerClaim(value: "testIssuer")
        SubjectClaim(value: "testSubject")
        ExpirationTimeClaim(value: Date().addingTimeInterval(3600))
    },
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA87),
    key: try MLDSA87.PrivateKey()
)
```

Verifying is the same as with any other algorithm, see <doc:VerifyingJWTs>.

## ML-DSA keys as JWK

RFC 9964 adds the key type `AKP` (Algorithm Key Pair), `JWK.KeyType.algorithmKeyPair` in this library. An `AKP` key
has:

- `alg`, the parameter set. It is required: an `AKP` key belongs to one algorithm.
- `pub`, the public key.
- `priv`, the private key, which is always the 32 byte seed and never the expanded key.

```swift
let privateKey = try MLDSA65.PrivateKey()

let jwk = privateKey.jwkRepresentation
// {"kty":"AKP","alg":"ML-DSA-65","pub":"...","priv":"..."}

let publicJWK = jwk.publicKey
// {"kty":"AKP","alg":"ML-DSA-65","pub":"..."}

let thumbprint = try publicJWK.thumbprint()
```

The thumbprint of an `AKP` key is computed over `alg`, `kty` and `pub`. Without `alg` it throws
`JWK.Error.missingAlgComponent` and without `pub` it throws `JWK.Error.missingPubComponent`.

A JWK can sign with only the seed. When it also has `pub`, the library checks that `pub` is the public key of the
seed before signing and throws `CryptoError.notValidPublicKey` when it is not.

```swift
let jwk = JWK(keyType: .algorithmKeyPair, algorithm: "ML-DSA-65", priv: seed)
let jws = try JWS(payload: payload, key: jwk)
```

### Raw keys

A `Data` key is read as the seed when signing and as the public key when verifying. The header has to say which
parameter set it is.

```swift
let jws = try JWS(
    payload: payload,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA65),
    key: privateKey.seedRepresentation
)

let isValid = try jws.verify(key: privateKey.publicKey.rawRepresentation)
```

### PEM keys

`JWK(pem:)` reads ML-DSA-65 and ML-DSA-87 keys in the PKCS#8 and SubjectPublicKeyInfo formats of
[RFC 9881](https://datatracker.ietf.org/doc/html/rfc9881).

```swift
let jwk = try JWK(pem: pemString)
```

A private key has to contain the seed, alone or next to the expanded key. A private key with only the expanded key
throws `JWK.Error.pemExpandedPrivateKeyNotSupported`, because the seed cannot be recovered from it. With OpenSSL 3.5 or
later, this command writes a private key that the library can read:

```
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out private.pem
```

The `pub` of an imported private key is derived from the seed. On versions of the Apple platforms without ML-DSA it is
left out.

## Things to keep in mind

- **One key, one algorithm.** An `ML-DSA-65` key cannot verify a token whose header says `ML-DSA-87`, or any other
  algorithm. `JWS.verify` throws `JWS.JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual(header:key:)`.
- **Tokens are larger.** An ML-DSA-65 signature adds about 4.4 KB to a compact JWS and an ML-DSA-87 signature about
  6.2 KB. An ES256 signature adds 86 characters. Check the size limits of the headers, cookies and URLs that carry
  your tokens.
- **Key sets with `AKP` keys.** A consumer that does not know the `AKP` key type may refuse the whole key set. Check
  the libraries of the parties that read your key set before publishing a ML-DSA key in it.
- **Only signatures are post-quantum.** The encryption algorithms of JWE in this library are not. The JOSE working
  group is still writing the specifications for post-quantum encryption.

## Topics

### Algorithms

- ``SigningAlgorithm``
- ``MLDSA65Signer``
- ``MLDSA65Verifier``
- ``MLDSA87Signer``
- ``MLDSA87Verifier``
