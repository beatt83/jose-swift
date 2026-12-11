# Validating Claims

How jose-swift validates the claims of signed and encrypted JWTs, and how to write validators that do the same.

## Overview

A JWT's claims say who issued it, who it is for and when it is valid. Verifying the signature or decrypting the token
only proves where it came from; the claims still have to be checked before the token is trusted (RFC 7519,
section 7.2). In jose-swift, claims are checked by the validators passed to `JWT.verify`.

## What the library does

Starting with version 7.0.0:

- `JWT.verify` validates the claims of the verified token: the signed payload of a JWS, and the decrypted payload of a
  JWE. Encrypted JWTs get the same `exp`, `nbf`, `iat`, `iss`, `sub` and `aud` checks as signed ones, and
  `required: true` works for them.
- For a signed JWT, claims are validated after the signature is verified.
- `ClaimValidator` has a new method, `isValid(_ jwt: JWT)`, which receives the verified JWT. Its `payload` holds the
  signed or decrypted claims. The default implementation calls `isValid(_ jwtString:)`, so existing validators keep
  working for signed JWTs.
- The built-in validators read the claims from `payload`. Called with the compact string of an encrypted JWT, whose
  claims can't be read without decrypting it, they throw `JWT.JWTError.cannotRetrievePayloadFromJWE` instead of
  treating the claims as absent.
- An `aud` claim written as a single string, as RFC 7519 allows, is read as a one-element audience.

## Best practices

- Validate the claims of every token you accept, whether it is signed or encrypted.
- Passing `validators` replaces the default list (`exp`, `nbf` and `iat`, not required). List every check you need.
- Mark the claims your tokens always carry as required, for example `.exp()`, so a token without them is refused.
- Check `iss` and `aud` when tokens can come from more than one issuer or be meant for more than one service.
- In a custom validator, implement `isValid(_ jwt: JWT)` and read the claims from `jwt.payload`.

## How to use it

Verify an encrypted JWT and validate its claims:

```swift
let jwt = try await JWT.verify(
    jwtString: encryptedJWTString,
    recipientKey: recipientPrivateKey,
    validators: [
        .iss(expectedIssuer: "https://issuer.example.com"),
        .aud(expectedAudience: ["my-service"]),
        .exp(),
        .nbf(required: false),
        .iat(required: false)
    ]
)
```

Write a custom validator that works for signed and encrypted JWTs:

```swift
struct TenantValidator: ClaimValidator {
    let required = true

    func isValid(_ jwt: JWT) throws {
        let claims = try JSONDecoder().decode(TenantClaims.self, from: jwt.payload)
        guard claims.tenant == "expected-tenant" else {
            throw TenantError.unexpectedTenant
        }
    }

    func isValid(_ jwtString: String) throws {
        try isValid(JWT(jwtString: jwtString))
    }
}

let jwt = try await JWT.verify(
    jwtString: jwtString,
    recipientKey: recipientPrivateKey,
    validators: [.custom(TenantValidator()), .exp()]
)
```

Validate the claims of a JWT you already verified:

```swift
try await verifiedJWT.validateClaims(validators: [.exp()])
```

### Errors

| Error | Meaning |
|---|---|
| `JWT.JWTError.expired`, `notYetValid`, `issuedInTheFuture` | A time claim is outside its validity window. |
| `JWT.JWTError.issuerMismatch`, `subjectMismatch`, `audienceMismatch` | A claim has a value other than the expected one. |
| `JWT.JWTError.requiredClaimMissing(_:)` | A required claim is absent. |
| `JWT.JWTError.cannotRetrievePayloadFromJWE` | Claims were validated from an encrypted compact string. Validate the `JWT` returned by `verify` instead. |
| `JWT.JWTError.multipleValidatingErrors(_:)` | More than one validator failed. |

## Migrating from 6.x

- Encrypted JWTs whose claims were never checked are now refused when they are expired, not yet valid or carry
  unexpected values. Make sure the tokens you issue have valid claims.
- If you worked around required claims failing for encrypted JWTs by setting `required: false`, set it back to `true`.
- Custom validators that read claims from the compact string receive the encrypted string for a JWE. Implement
  `isValid(_ jwt: JWT)` to read the decrypted claims.
- `JWT.validateClaims(_:validators:)` with the compact string of an encrypted JWT now throws
  `JWT.JWTError.cannotRetrievePayloadFromJWE`. Call `validateClaims(validators:)` on the `JWT` returned by `verify`.
- When a signed JWT's signature and claims are both invalid, `JWT.verify(jwtString:senderKey:...)` now reports
  `JWT.JWTError.invalidSignature`.

## References

- [RFC 7519, section 4.1: Registered Claim Names](https://www.rfc-editor.org/rfc/rfc7519#section-4.1)
- [RFC 7519, section 7.2: Validating a JWT](https://www.rfc-editor.org/rfc/rfc7519#section-7.2)
- [RFC 8725, section 3.8: Validate Issuer and Subject](https://www.rfc-editor.org/rfc/rfc8725#section-3.8)
- [RFC 8725, section 3.9: Use and Validate Audience](https://www.rfc-editor.org/rfc/rfc8725#section-3.9)
