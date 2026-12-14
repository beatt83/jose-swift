# Encrypting with HPKE

How to encrypt and decrypt a JWE or a JWT with Hybrid Public Key Encryption (HPKE).

## Overview

HPKE ([RFC 9180](https://datatracker.ietf.org/doc/html/rfc9180)) is a standard way to encrypt to a public key. It
combines a key encapsulation mechanism (KEM), a key derivation function (KDF) and an authenticated cipher (AEAD) in one
construction with a security proof, and it is the same building block that TLS Encrypted Client Hello, MLS and
Oblivious HTTP use.
[Use of HPKE with JOSE](https://datatracker.ietf.org/doc/draft-ietf-jose-hpke-encrypt/) defines how a JWE uses it. The
library follows version 22 of that draft, which is not yet an RFC, so the algorithm names and header parameters may
still change.

HPKE is used in a JWE in two ways:

- **Integrated Encryption**: HPKE encrypts the payload itself. There is no content encryption key and no `enc` header
  parameter. A JWE has exactly one recipient.
- **Key Encryption**: HPKE encrypts the content encryption key, and the payload is encrypted with the `enc` algorithm
  as in any other JWE. A JWE can have several recipients, and they can be mixed with recipients of other algorithms.

The library supports these algorithms:

| `alg` Integrated | `alg` Key Encryption | ``KeyManagementAlgorithm`` | Key     | KDF         | AEAD              |
|------------------|----------------------|----------------------------|---------|-------------|-------------------|
| `HPKE-0`         | `HPKE-0-KE`          | `.hpke0`, `.hpke0KE`       | P-256   | HKDF-SHA256 | AES-128-GCM       |
| `HPKE-1`         | `HPKE-1-KE`          | `.hpke1`, `.hpke1KE`       | P-384   | HKDF-SHA384 | AES-256-GCM       |
| `HPKE-2`         | `HPKE-2-KE`          | `.hpke2`, `.hpke2KE`       | P-521   | HKDF-SHA512 | AES-256-GCM       |
| `HPKE-3`         | `HPKE-3-KE`          | `.hpke3`, `.hpke3KE`       | X25519  | HKDF-SHA256 | AES-128-GCM       |
| `HPKE-4`         |                      | `.hpke4`                   | X25519  | HKDF-SHA256 | ChaCha20-Poly1305 |
| `HPKE-7`         | `HPKE-7-KE`          | `.hpke7`, `.hpke7KE`       | P-256   | HKDF-SHA256 | AES-256-GCM       |

`HPKE-5`, `HPKE-6` and `HPKE-5-KE` use X448, which [swift-crypto](https://github.com/apple/swift-crypto) does not
provide, so they are not supported. The post-quantum algorithms of the draft are not supported either.

## Requirements

HPKE comes from swift-crypto and CryptoKit.

- **Apple platforms**: iOS 17, macOS 14, Mac Catalyst 17, tvOS 17, watchOS 10 or visionOS 1. On older versions the
  library still builds and runs, and encrypting or decrypting with an HPKE algorithm throws
  `CryptoError.algorithmNotAvailableOnThisOSVersion(alg:)`.
- **Linux, Android, Windows and the other platforms of swift-crypto**: always available.

## Keys

The recipient's key is an ordinary elliptic curve key: `P256.KeyAgreement`, `P384.KeyAgreement`, `P521.KeyAgreement` or
`Curve25519.KeyAgreement` keys, or a ``JWK`` with `kty` `EC` or `OKP`. The curve must be the one of the algorithm,
otherwise encryption throws `CryptoError.notValidPublicKey` and decryption throws `CryptoError.notValidPrivateKey`.

When a ``JWK`` has an `alg`, it must be the algorithm of the JWE. A key marked `HPKE-0` is refused for `HPKE-0-KE`, with
`CryptoError.keyAlgorithmMismatch`. Do not use the same key for HPKE and for another algorithm such as ECDH-ES.

## Integrated Encryption

Use the initializer of ``JWE`` that has no `encryptionAlgorithm`:

```swift
let recipientKey = P256.KeyAgreement.PrivateKey()
let payload = Data("Hello, World!".utf8)

let jwe = try JWE(
    payload: payload,
    keyManagementAlg: .hpke0,
    recipientKey: recipientKey.publicKey
)
let compact = jwe.compactSerialization

let decrypted = try JWE(compactString: compact).decrypt(recipientKey: recipientKey)
```

The protected header has only `alg`. In the compact serialization the encrypted key is the HPKE encapsulated secret,
and the initialization vector and the authentication tag are empty:

```
eyJhbGciOiJIUEtFLTAifQ.<encapsulated secret>..<ciphertext>.
```

When decrypting, the library refuses an Integrated Encryption JWE that has `enc` or `ek`, that has `alg` outside the
protected header, that has an initialization vector or an authentication tag, or that has more than one recipient.

## Key Encryption

Use the same initializer as for any other algorithm, with an `encryptionAlgorithm`:

```swift
let recipientKey = Curve25519.KeyAgreement.PrivateKey()
let payload = Data("Hello, World!".utf8)

let jwe = try JWE(
    payload: payload,
    keyManagementAlg: .hpke3KE,
    encryptionAlgorithm: .a256GCM,
    recipientKey: recipientKey.publicKey
)

let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(recipientKey: recipientKey)
```

The library puts the encapsulated secret in the `ek` header parameter, and the JWE encrypted key is the content
encryption key encrypted by HPKE. The `enc` algorithm is bound to the encryption of the key, so changing `enc` in a JWE
makes decryption fail.

### Several recipients

Key Encryption works in the JSON serialization with several recipients, each with its own `ek` in its recipient header,
next to recipients of other algorithms:

```swift
var aliceKey = try P256.KeyAgreement.PrivateKey().jwk
aliceKey.keyID = "alice"
var bobKey = try Curve25519.KeyAgreement.PrivateKey().jwk
bobKey.keyID = "bob"

let json = try JWE.jsonSerialization(
    payload: payload,
    protectedHeader: DefaultJWEHeaderImpl(encodingAlgorithm: .a256GCM),
    recipients: [
        (DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke0KE, keyID: "alice"), aliceKey.publicKey),
        (DefaultJWEHeaderImpl(keyManagementAlgorithm: .hpke3KE, keyID: "bob"), bobKey.publicKey)
    ]
)
let data = try JSONEncoder.jose.encode(json)

let decryptedByBob = try JWE.decrypt(jweJson: data, recipientKey: bobKey)
```

## JWTs

For Integrated Encryption use the `JWT.encrypt` methods that have no `encryptionAlgorithm`. For Key Encryption use the
ones that have it. `JWT.verify` decrypts both and validates the claims:

```swift
let recipientKey = P256.KeyAgreement.PrivateKey()

let jwt = try JWT.encrypt(
    claims: {
        IssuerClaim(value: "issuer")
        ExpirationTimeClaim(value: Date().addingTimeInterval(3600))
    },
    keyManagementAlg: .hpke0,
    recipientKey: recipientKey.publicKey
)

let verified = try await JWT.verify(jwtString: jwt.jwtString, recipientKey: recipientKey)
```

`JWT.encryptAsNested` and the methods that take a protected header work with an HPKE header in the same way.

## Pre-shared keys

Encryption to a public key does not show who the sender is: anyone who has the public key can encrypt to it. When both
sides also hold a secret key, HPKE can mix it in, and decryption then succeeds only if the sender held that key. Pass
the key in ``HPKEParameters`` and name it in the `psk_id` header parameter:

```swift
let presharedKey = HPKEParameters(presharedKey: Data(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }))

let jwe = try JWE(
    payload: payload,
    protectedHeader: DefaultJWEHeaderImpl(
        keyManagementAlgorithm: .hpke0,
        presharedKeyID: Data("key-2026".utf8)
    ),
    recipientKey: recipientKey.publicKey,
    hpkeParameters: presharedKey
)

let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(
    recipientKey: recipientKey,
    hpkeParameters: presharedKey
)
```

- The pre-shared key must have at least 32 bytes and `psk_id` must not be empty, otherwise the library throws
  `CryptoError.invalidPresharedKey`. Use a random key, not a password.
- A pre-shared key and `psk_id` come together. Encrypting or decrypting with only one of them throws
  `JWEError.missingPresharedKey` or `JWEError.missingPresharedKeyID`. So a recipient that passes a pre-shared key never
  accepts a JWE that was made without one.
- With Integrated Encryption, `psk_id` is in the protected header. Decryption throws
  `JWEError.headerParameterMustBeProtected` when it is anywhere else.
- `psk_id` is not encrypted. Do not put anything secret in it.

## Application info

``HPKEParameters`` also has `info`, application data that is bound to the HPKE key derivation and does not travel in the
JWE. Decryption succeeds only with the same value. Use it to bind a JWE to its context, for example a tenant or a
protocol version:

```swift
let parameters = HPKEParameters(info: Data("tenant 7".utf8))

let jwe = try JWE(
    payload: payload,
    keyManagementAlg: .hpke0,
    recipientKey: recipientKey.publicKey,
    hpkeParameters: parameters
)

let decrypted = try JWE(compactString: jwe.compactSerialization).decrypt(
    recipientKey: recipientKey,
    hpkeParameters: parameters
)
```

With Integrated Encryption this value is the HPKE `info`. With Key Encryption it is the `recipient_extra_info` of the
draft. `JWT.encrypt`, `JWT.encryptAsNested` and `JWT.verify` take `hpkeParameters` too, and in a nested JWT the same
value is used for every encrypted layer.

## Custom encryptors and decryptors

The `encrypt` and `decrypt` requirements of ``JWEEncryptor``, ``JWEMultiEncryptor``, ``JWEDecryptor`` and
``JWEMultiDecryptor`` have a new `hpkeParameters` parameter. A type of yours that conforms to one of them must add it
and can ignore it. Code that calls these protocols through the methods with default arguments is not affected.

## Interoperability

The library decrypts all the examples of version 22 of the draft, for both modes, in compact and flattened JSON form.
It has not been tested against another implementation.

## Topics

### Types

- ``HPKEParameters``
- ``HPKEEncryption``
- ``KeyManagementAlgorithm``
