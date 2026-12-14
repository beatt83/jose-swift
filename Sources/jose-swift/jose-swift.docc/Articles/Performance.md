# Performance

How the way you pass a key changes the cost of signing, verifying, encrypting and decrypting, with the numbers from the library's own benchmarks.

## Overview

Every operation in **jose-swift** takes its key as a `KeyRepresentable`. That lets you integrate the library in whichever way suits your code:

- a ``JWK``, decoded from JSON or built from a PEM;
- a native key: a CryptoKit or swift-crypto elliptic curve key, a swift-crypto RSA key (`_RSA.Signing` and `_RSA.Encryption` from `_CryptoExtras`), or a `SymmetricKey`;
- a `SecKey`, a CryptoSwift `RSA` key, or raw `Data`.

All of them give the same result. They differ in how much work the library does before the cryptographic operation starts:

- A **native key** is already built. The library uses it as it is.
- A **`JWK`** holds the key as bytes. The library builds the native key from those bytes for the operation and releases it when the operation returns, so each call builds the key again.
- A **`SecKey`**, a CryptoSwift **`RSA`** key or **`Data`** is first converted to a `JWK`, and then follows the `JWK` path.

For most keys building is cheap and the choice makes no measurable difference. For **RSA private keys** it is expensive, and passing a native key removes about 40% of the time of each signature or decryption.

Pick the form that fits your application. A `JWK` is the natural choice when keys arrive as JSON, come from a key set, or change often. A native key is the better choice when one long-lived key signs or decrypts many tokens.

## Best case

The fastest way to use the library is to build a native key once and pass it to every call. Median time for one call:

| Operation | Algorithm | Time |
|---|---|---|
| Sign a JWT | HS256 | 17 µs |
| Verify a JWT | HS256 | 36 µs |
| Sign a JWT | ES256 | 100 µs |
| Verify a JWT | ES256 | 113 µs |
| Sign a JWT | RS256, PS256 | 394 µs |
| Verify a JWT | RS256, PS256 | 50 µs |
| Encrypt a JWE | ECDH-ES, A256GCM | 342 µs |
| Decrypt a JWE | ECDH-ES, A256GCM | 115 µs |
| Encrypt a JWE | RSA-OAEP-256, A256GCM | 23 µs |
| Decrypt a JWE | RSA-OAEP-256, A256GCM | 401 µs |

## Native key compared with JWK

The same operations with the same key material, passed as a native key or as a ``JWK``:

| Operation | Algorithm | Native key | JWK | Difference |
|---|---|---|---|---|
| Sign a JWT | RS256 | 394 µs | 650 µs | +256 µs (+65%) |
| Sign a JWT | PS256 | 394 µs | 653 µs | +259 µs (+66%) |
| Decrypt a JWE | RSA-OAEP-256 | 401 µs | 662 µs | +261 µs (+65%) |
| Verify a JWT | RS256 | 50 µs | 71 µs | +21 µs (+42%) |
| Verify a JWT | PS256 | 50 µs | 71 µs | +21 µs (+42%) |
| Encrypt a JWE | RSA-OAEP-256 | 23 µs | 24 µs | none |
| Sign a JWT | ES256 | 100 µs | 100 µs | none |
| Verify a JWT | ES256 | 113 µs | 113 µs | none |
| Encrypt a JWE | ECDH-ES | 342 µs | 342 µs | none |
| Decrypt a JWE | ECDH-ES | 115 µs | 114 µs | none |

What the numbers show:

- **RSA private-key operations** (signing, decrypting) pay about 260 µs per call to build the key from a `JWK` and prepare it for its first use.
- **RSA verification** in the `JWK` row uses a `JWK` that also holds the private key, which is checked for consistency on every call. That check is the 21 µs.
- **Elliptic curve keys** are built in a few microseconds, so a `JWK` costs the same as a native key.

`SecKey`, CryptoSwift `RSA` and `Data` keys are not benchmarked. They add their own conversion to a `JWK` on every call, so they cost at least as much as the `JWK` column.

## Getting the best case

Build the native key once, keep it, and pass it to every call.

```swift
import _CryptoExtras
import jose_swift

// Once, when your application loads its key.
let signingKey = try _RSA.Signing.PrivateKey(pemRepresentation: pem)

// For every token.
let jwt = try JWT.signed(
    payload: claims,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .RS256),
    key: signingKey
)
```

For RSA-OAEP use `_RSA.Encryption.PrivateKey` and its `publicKey` in the same way:

```swift
let decryptionKey = try _RSA.Encryption.PrivateKey(pemRepresentation: pem)

let payload = try JWE.decrypt(compactString: token, recipientKey: decryptionKey)
```

If your key is a ``JWK`` and you want the best case, build the native key from it once:

```swift
let signingKey = try _RSA.Signing.PrivateKey(n: jwk.n!, e: jwk.e!, d: jwk.d!, p: jwk.p!, q: jwk.q!)
```

When verifying with a `JWK`, pass one that holds only the public key. The ``JWK`` `publicKey` property gives you that copy.

## How the numbers were measured

- The library's own benchmark package, in the `Benchmarks` folder. Each row calls the public API (`JWT.signed`, `JWT.verify`, `JWE.init`, `JWE.decrypt`) in a loop with a key created before the loop, and the value is the median wall-clock time of one call.
- RSA keys are 2048 bits, elliptic curve keys are P-256, and the signed payload is a JWT claims set of about 360 bytes.
- Measured on an Apple M4 Max with macOS 26 and Swift 6.4. Other machines give other absolute values; the differences between the columns are what carries over.

Run them yourself from the root of the repository:

```bash
BENCHMARK_DISABLE_JEMALLOC=true swift package --package-path Benchmarks --disable-sandbox benchmark
```

The rows whose names end in `-nativeKey` are the native key column; the rows with the same name without that ending are the `JWK` column.
