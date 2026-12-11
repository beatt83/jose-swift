# Verifying Multiple Signatures

How jose-swift verifies a JWS in general JSON serialization that carries more than one signature.

## Overview

The general JSON serialization of a JWS (RFC 7515, section 7.2.1) can hold several signatures over the same payload,
for example when a document must be approved by more than one party. RFC 7515 leaves it to the application to decide
which of those signatures must be valid, as long as at least one of them is (section 5.2).

jose-swift answers two questions:

| Question | Function |
|---|---|
| Did this key sign the JWS? | `JWS.verify(jwsJson:key:)` |
| Did each of these signers sign it, or at least one of them? | `JWS.verify(jwsJson:keys:allNeedToVerify:)` |

All signatures in a JWS cover the same payload, so a signature from a key you don't trust neither adds to nor takes
away from one made by a key you do trust.

## What the library does

Starting with version 7.0.0:

- `JWS.verify(jwsJson:key:)` returns `true` when at least one signature verifies with `key`. It is unchanged.
- `JWS.verify(jwsJson:keys:allNeedToVerify:)` is unchanged. With `allNeedToVerify` set to `true`, every key must
  verify at least one signature; with `false`, one key is enough. Signatures made with keys that are not in `keys` are
  not checked.
- `JWS.verify(jwsJson:key:validateAll:)` is deprecated. It used to return `true` when any one signature verified,
  even with `validateAll` set to `true`. It now behaves as its name says:
  - With `validateAll` set to `true`, every signature must verify with `key`, and an object without signatures throws
    `JWS.JWSError.missingSignatures`.
  - With `validateAll` set to `false`, the signatures meant for `key` must all verify. Those are the signatures with
    the key's `kid`, or, when the key has no `kid`, with its `alg`. When none match, it throws
    `JWS.JWSError.noSignatureForJWK`.

## Best practices

- Decide which signers your application requires, and pass exactly their keys.
- To require a signature from each of several parties, use `verify(jwsJson:keys:allNeedToVerify: true)` with one key
  per party.
- Don't infer who approved a JWS from the number of signatures or the `kid` values in it. Only signatures you verified
  with a trusted key count.
- Treat the payload as trusted only after verification returns `true`.

## How to use it

Check that one signer signed the JWS:

```swift
let signedByIssuer = try JWS.verify(jwsJson: jwsJson, key: issuerPublicKey)
```

Require a signature from each of two signers:

```swift
let approved = try JWS.verify(
    jwsJson: jwsJson,
    keys: [legalPublicKey, financePublicKey],
    allNeedToVerify: true
)
```

Accept the JWS when any one of several trusted signers signed it:

```swift
let signedByAnyIssuer = try JWS.verify(
    jwsJson: jwsJson,
    keys: [currentIssuerKey, previousIssuerKey],
    allNeedToVerify: false
)
```

### Errors

| Error | Meaning |
|---|---|
| `JWS.JWSError.missingSignatures` | The deprecated `validateAll: true` mode was used on an object without signatures. |
| `JWS.JWSError.noSignatureForJWK(jwkAlg:jwkKid:)` | The deprecated `validateAll: false` mode found no signature whose `kid` or `alg` matches the key. |

## Migrating from 6.x

Replace calls to `verify(jwsJson:key:validateAll:)`:

| 6.x call | 7.0.0 replacement |
|---|---|
| `verify(jwsJson: json, key: key, validateAll: true)` | `verify(jwsJson: json, key: key)`, which is what 6.x actually checked |
| `verify(jwsJson: json, key: key, validateAll: false)` | `verify(jwsJson: json, key: key)` |
| Several calls, one per signer, all required | `verify(jwsJson: json, keys: signers, allNeedToVerify: true)` |

Until you replace them, deprecated calls keep compiling and use the corrected behaviour described above.

## References

- [RFC 7515, section 5.2: Message Signature or MAC Validation](https://www.rfc-editor.org/rfc/rfc7515#section-5.2)
- [RFC 7515, section 7.2.1: General JWS JSON Serialization Syntax](https://www.rfc-editor.org/rfc/rfc7515#section-7.2.1)
