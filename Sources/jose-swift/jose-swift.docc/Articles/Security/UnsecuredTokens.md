# Unsecured Tokens

How jose-swift handles tokens that declare `alg` as `none`, and how to work with them safely.

## Overview

A JWS whose `alg` header is `none` is an *unsecured* JWS (RFC 7515, section 6). It has an empty signature, so nothing
protects its header or payload: anyone who can see or produce the token can change it.

## What the library does

Starting with version 7.0.0, jose-swift refuses unsecured tokens by default:

- The compact `JWS.verify` functions, `verify(key:)` and `verify(jwsString:payload:key:)`, throw
  `JWS.JWSError.unsecuredJWSNotAllowed` when the token's `alg` is `none`, whether or not a key is provided.
- The JSON functions, for general and flattened JSON serializations, never count an unsecured signature entry as
  verified. `verify(jwsJson:key:)` and `verify(jwsJson:keys:allNeedToVerify:)` return `false` unless another entry
  verifies with the key, so a token whose only entry is unsecured returns `false` instead of throwing.
- A JSON serialization entry that has no `signature` member is treated as unsecured.
- `JWT.verify` always refuses unsecured JWTs. This does not depend on the `validators` you pass, so a custom validator
  list cannot turn the protection off.
- A token with `alg` set to `none` and a non-empty signature is always refused with
  `JWS.JWSError.algorithmNoneButSignatureFound`.

## Best practices

- Treat every token you receive as untrusted input, including its header.
- Decide in your code which algorithms you expect, and verify with a key that matches them, instead of relying on the
  algorithm the token declares.
- Only accept unsecured tokens when the token never left a trusted boundary, for example data your own process
  created and consumed. Never accept them from a network, a file, user input or another application.
- Keep the default validators, or include `.blackListedAlgorithms()` when you pass your own list to `JWT.verify`.

## How to use it

Verifying a signed token needs no change:

```swift
let jws = try JWS(jwsString: jwsString)
let isValid = try jws.verify(key: publicKey)
```

If you have a justified need to accept an unsecured JWS, opt in explicitly. The signature must still be empty:

```swift
let jws = try JWS(jwsString: unsecuredJWSString)
let isAccepted = try jws.verify(key: nil as JWK?, allowUnsecured: true)
```

The same `allowUnsecured` parameter is available on the JSON verification functions and on
`JWS.verify(jwsString:payload:key:allowUnsecured:)`.

To read an unsecured JWT without verifying it, parse it instead:

```swift
let jwt = try JWT(jwtString: unsecuredJWTString)
let claims = try JSONDecoder.jwt.decode(DefaultJWTClaimsImpl.self, from: jwt.payload)
```

### Errors

| Error | Meaning |
|---|---|
| `JWS.JWSError.unsecuredJWSNotAllowed` | The token is unsecured and `allowUnsecured` was not set. |
| `JWS.JWSError.algorithmNoneButSignatureFound` | The token declares `none` but carries a signature. It is malformed and always refused. |

## Migrating from 6.x

In 6.x, `JWS.verify` returned `true` for an unsecured token with an empty signature, and `JWT.verify` accepted it when
the `validators` list did not include `.blackListedAlgorithms()`.

- If you never expected unsecured tokens, there is nothing to change: they are now refused.
- If you relied on accepting them through `JWS.verify`, add `allowUnsecured: true` to the call, after checking that the
  best practices above apply to your case.
- If you used `JWT.verify` only to read an unsecured JWT, use `JWT(jwtString:)` instead.

## References

- [RFC 7515, section 6: Unsecured JWS](https://www.rfc-editor.org/rfc/rfc7515#section-6)
- [RFC 7518, section 3.6: Using the Algorithm "none"](https://www.rfc-editor.org/rfc/rfc7518#section-3.6)
- [RFC 8725, section 3.1: Perform Algorithm Verification](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)
