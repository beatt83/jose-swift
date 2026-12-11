# Password-Based Encryption Limits

How jose-swift bounds the work done when decrypting password-based (PBES2) JWEs, and how to configure it.

## Overview

The PBES2 key management algorithms (`PBES2-HS256+A128KW`, `PBES2-HS384+A192KW` and `PBES2-HS512+A256KW`) derive the
key-encryption key from a password with PBKDF2. The number of PBKDF2 iterations is carried in the JWE header as `p2c`
and is chosen by whoever created the token. Every iteration costs CPU time when the token is decrypted.

## What the library does

Starting with version 7.0.0, before any key derivation runs:

- An iteration count below 1 or above the configured maximum throws
  `JWE.JWEError.invalidPBES2IterationCount(count:maximum:)`. The default maximum is
  `JWEEncryptionModule.defaultPBES2MaximumIterationCount`, which is 300,000.
- Decrypting a PBES2 JWE without a password throws `JWE.JWEError.missingPassword`. This includes calls that pass only a
  key, such as `JWT.verify(jwtString:recipientKey:)` used with a JWE that declares a PBES2 algorithm.
- The PBES2 key derivation itself refuses iteration counts below 1.

Encrypting is not affected. `JWE` still requires at least 1,000 iterations when it creates a PBES2 token, as
recommended by RFC 7518.

## Best practices

- Treat the header of a received JWE as untrusted input: the sender decides how expensive it is to decrypt.
- Accept PBES2 tokens only where you expect them. If your application uses keys, not passwords, it never needs to
  decrypt PBES2 tokens.
- Keep the maximum as low as the senders you trust allow, and raise it only when a sender you trust needs more.
- When you create PBES2 tokens, use a high iteration count within the limit your recipients accept, and a long,
  random password.
- Combine the limit with the usual request limits of your application, such as rate limiting and timeouts.

## How to use it

Decrypting a PBES2 JWE needs a password:

```swift
let payload = try JWE.decrypt(compactString: jweString, password: password)
```

To accept a higher iteration count, install a module with a different maximum. The setting applies to every
decryption that uses `JWE.encryptionModuleContainer`:

```swift
JWE.encryptionModuleContainer.setEncryptionModule(
    .default.withPBES2MaximumIterationCount(600_000)
)
```

Use a lower maximum when you control the senders and know the iteration count they use.

### Errors

| Error | Meaning |
|---|---|
| `JWE.JWEError.invalidPBES2IterationCount(count:maximum:)` | The token's `p2c` is below 1 or above the maximum. No key derivation ran. |
| `JWE.JWEError.missingPassword` | The token uses PBES2 but no password was provided. No key derivation ran. |

## Migrating from 6.x

In 6.x, any iteration count was accepted, and a missing password was replaced by an empty one.

- If the tokens you decrypt use 300,000 iterations or fewer, nothing changes.
- If they use more, set a higher maximum with `withPBES2MaximumIterationCount(_:)` as shown above.
- If you decrypted PBES2 tokens with an empty password by omitting it, pass the empty password explicitly.

## References

- [RFC 7518, section 4.8: Key Encryption with PBES2](https://www.rfc-editor.org/rfc/rfc7518#section-4.8)
- [RFC 8018, section 5.2: PBKDF2](https://www.rfc-editor.org/rfc/rfc8018#section-5.2)
- [RFC 8725, section 3.1: Perform Algorithm Verification](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)
