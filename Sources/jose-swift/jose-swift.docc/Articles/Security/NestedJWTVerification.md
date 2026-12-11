# Verifying Nested JWTs

How jose-swift verifies each layer of a nested JWT, and which key verifies which layer.

## Overview

A nested JWT is a JWT used as the payload of another JWS or JWE (RFC 7519, section 5.2). The outer layer declares the
content type `JWT` in its `cty` header, and its payload is the inner JWT in compact serialization. Common uses are a
signed JWT that is then encrypted, or a JWT endorsed by a second signer.

## What the library does

Starting with version 7.0.0, `JWT.verify` handles nested JWTs as follows:

- When the outer layer is a JWS, its signature is verified before the inner JWT is opened. The key is `senderKey`
  (or `signerKey`), or, when that is `nil`, one of `nestedKeys`. An invalid outer signature throws
  `JWT.JWTError.invalidSignature`, and an outer layer with `alg` set to `none` is refused like any unsecured token.
- When the outer layer is a JWE, it is decrypted with `recipientKey`. Successful decryption authenticates the layer.
- The inner JWT is then verified with `nestedKeys`, including its claims.
- When the inner JWT fails validation, for example because it has expired, that error is reported instead of
  `JWT.JWTError.missingNestedJWTKey`.

`JWT.signedAsNested` now produces RFC 7519 nested JWTs: the outer payload is the inner JWT itself, so its output can be
verified by `JWT.verify` and by other JOSE libraries.

## Best practices

- Verify every layer. A layer that is not verified gives no guarantee about who produced it.
- Pass the key you expect for each layer: the outer signer's key as `senderKey` (or `signerKey`), and the inner signer's
  key in `nestedKeys`. Avoid adding keys to `nestedKeys` that should not be trusted for the inner token.
- Keep `nestedKeys` to the keys you actually trust for the inner token, and use different keys for different layers
  when the layers come from different parties.
- Keep the default validators, so the inner JWT's time claims are checked.

## How to use it

Verify a JWT that was signed and then signed again:

```swift
let verified = try await JWT.verify(
    jwtString: nestedJWTString,
    senderKey: outerSignerPublicKey,
    nestedKeys: [innerSignerPublicKey]
)
```

Verify a JWT that was signed and then encrypted:

```swift
let verified = try await JWT.verify(
    jwtString: nestedJWTString,
    recipientKey: recipientPrivateKey,
    nestedKeys: [innerSignerPublicKey]
)
```

In both cases `verified` is the inner JWT.

Create a nested signed JWT:

```swift
let nested = try JWT.signedAsNested(
    jwtString: innerJWT.jwtString,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .ES256),
    key: outerSignerPrivateKey
)
```

### Errors

| Error | Meaning |
|---|---|
| `JWT.JWTError.invalidSignature` | The outer signature does not verify with `senderKey` (or `signerKey`), or with any of `nestedKeys` when no key is given. |
| `JWT.JWTError.missingNestedJWTKey` | None of `nestedKeys` verifies the inner JWT. |
| Validation errors such as `JWT.JWTError.expired` | The inner JWT's signature is valid but its claims are not. |

## Migrating from 6.x

- If you verify nested JWTs, pass the outer signer's key as `senderKey` (or `signerKey`), or include it in `nestedKeys`.
- Nested JWTs produced by `signedAsNested` in 6.x JSON-encoded the inner token, could not be verified by `JWT.verify` and
  are not RFC 7519 compliant. Create them again with 7.0.0.
- If you catch `JWT.JWTError.missingNestedJWTKey`, also handle the inner token's validation errors, which are now
  reported directly.

## References

- [RFC 7519, section 5.2: Nested JWTs](https://www.rfc-editor.org/rfc/rfc7519#section-5.2)
- [RFC 7519, section 7.2: Validating a JWT](https://www.rfc-editor.org/rfc/rfc7519#section-7.2)
- [RFC 8725, section 2.7: Multiplicity of JSON Encodings](https://www.rfc-editor.org/rfc/rfc8725#section-2.7)
