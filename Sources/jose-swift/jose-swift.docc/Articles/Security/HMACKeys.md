# Providing Keys for HMAC Verification

How to pass keys when verifying tokens signed with `HS256`, `HS384` or `HS512`.

## Overview

HMAC algorithms use a shared secret: the same bytes sign and verify. Asymmetric algorithms such as `RS256`, `ES256` or
`EdDSA` use a key pair, and only the public key is needed to verify. Because a token states its own algorithm in its
header, the key you provide must make clear which kind of key it is.

## What the library does

Starting with version 7.0.0:

- Verifying an `HS256`, `HS384` or `HS512` signature with a raw `Data` key throws
  `JWS.JWSError.rawDataKeyNotAllowedForHMAC(algorithm:)`. Raw bytes do not say what kind of key they are, so the library
  will not assume they are an HMAC secret.
- Verifying an HMAC signature with a key that is not symmetric, such as an RSA, EC or OKP key, throws
  `JWS.JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual(header:key:)`.
- Raw `Data` keys can still verify asymmetric algorithms, and can still be used to sign with any algorithm.

## Best practices

- Pass keys as typed values (`SymmetricKey`, a JWK, a CryptoKit key or a `SecKey`) so their purpose is explicit.
- Decide in your code which algorithm you expect for each key, and keep HMAC secrets and public keys in separate
  variables and storage.
- Never use the same bytes as both an HMAC secret and a public key.
- Keep HMAC secrets secret: anyone who has the secret can create valid signatures. Prefer asymmetric algorithms when the
  party that verifies should not be able to sign.
- Use secrets of at least the hash size: 32 bytes for `HS256`, 48 for `HS384` and 64 for `HS512`.

## How to use it

Verify HMAC signatures with a `SymmetricKey`:

```swift
let jws = try JWS(jwsString: jwsString)
let isValid = try jws.verify(key: SymmetricKey(data: secret))
```

Or with an `oct` JWK:

```swift
let jwk = JWK(keyType: .octetSequence, key: secret)
let isValid = try jws.verify(key: jwk)
```

Signing with a raw `Data` key keeps working, and the result verifies with a typed key:

```swift
let jws = try JWS(payload: payload, protectedHeader: DefaultJWSHeaderImpl(algorithm: .HS256), key: secret)
let isValid = try JWS(jwsString: jws.compactSerialization).verify(key: SymmetricKey(data: secret))
```

### Errors

| Error | Meaning |
|---|---|
| `JWS.JWSError.rawDataKeyNotAllowedForHMAC(algorithm:)` | A raw `Data` key was used to verify an HMAC signature. Pass a `SymmetricKey` or an `oct` JWK. |
| `JWS.JWSError.keyAlgorithmAndHeaderAlgorithmAreNotEqual(header:key:)` | The key type does not match the token's algorithm, for example an EC key with `HS256`. |

## Migrating from 6.x

In 6.x, a raw `Data` key was used as an HMAC secret whenever the token's header declared an HMAC algorithm.

- If you verify HMAC signatures with a raw `Data` key, wrap it: `jws.verify(key: SymmetricKey(data: secret))`.
- If you verify asymmetric signatures with raw `Data` keys, nothing changes. Consider passing typed keys anyway.

## References

- [RFC 8725, section 3.1: Perform Algorithm Verification](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)
- [RFC 8725, section 3.5: Ensure Cryptographic Keys Have Sufficient Entropy](https://www.rfc-editor.org/rfc/rfc8725#section-3.5)
- [RFC 7518, section 3.2: HMAC with SHA-2 Functions](https://www.rfc-editor.org/rfc/rfc7518#section-3.2)
