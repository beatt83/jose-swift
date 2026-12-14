# Performance

How the way you pass a key changes the cost of signing, verifying, encrypting and decrypting, with the numbers from the library's own benchmarks.

## Overview

Every operation in **jose-swift** takes its key as a `KeyRepresentable`. That lets you integrate the library in whichever way suits your code:

- a ``JWK``, decoded from JSON or built from a PEM;
- a native key: a CryptoKit or swift-crypto elliptic curve or Curve25519 key, a swift-crypto RSA key (`_RSA.Signing` and `_RSA.Encryption` from `_CryptoExtras`), or a `SymmetricKey`;
- a `SecKey`, a CryptoSwift `RSA` key, or raw `Data`.

All of them give the same result. They differ in how much work the library does before the cryptographic operation starts:

- A **native key** is already built. The library uses it as it is.
- A **`JWK`** holds the key as bytes. The library builds the native key from those bytes for the operation and releases it when the operation returns, so each call builds the key again.
- A **`SecKey`**, a CryptoSwift **`RSA`** key or **`Data`** is first converted to a `JWK`, and then follows the `JWK` path.

For most keys building is cheap and the choice makes no measurable difference. It matters for two kinds of keys:

- **RSA private keys**: passing a native key removes about 40% of the time of each signature or decryption.
- **ML-DSA private keys**: passing a native key removes about 30% of the time of ML-DSA-65 signing and about 35% of ML-DSA-87 signing.

Pick the form that fits your application. A `JWK` is the natural choice when keys arrive as JSON, come from a key set, or change often. A native key is the better choice when one long-lived key signs or decrypts many tokens.

## Best case

The fastest way to use the library is to build a native key once and pass it to every call. Median time for one call:

| Operation | Algorithm | Time |
|---|---|---|
| Sign a JWT | HS256 | 15 µs |
| Verify a JWT | HS256 | 16 µs |
| Sign a JWT | ES256 | 98 µs |
| Verify a JWT | ES256 | 93 µs |
| Sign a JWT | EdDSA (Ed25519) | 62 µs |
| Verify a JWT | EdDSA (Ed25519) | 43 µs |
| Sign a JWT | RS256, PS256 | 395 µs |
| Verify a JWT | RS256, PS256 | 25 µs |
| Sign a JWT | ML-DSA-65 | 593 µs |
| Verify a JWT | ML-DSA-65 | 77 µs |
| Sign a JWT | ML-DSA-87 | 1,022 µs |
| Verify a JWT | ML-DSA-87 | 114 µs |
| Encrypt a JWE | ECDH-ES, A256GCM | 337 µs |
| Decrypt a JWE | ECDH-ES, A256GCM | 99 µs |
| Encrypt a JWE | HPKE-0 (P-256) | 344 µs |
| Decrypt a JWE | HPKE-0 (P-256) | 104 µs |
| Encrypt a JWE | HPKE-3 (X25519) | 69 µs |
| Decrypt a JWE | HPKE-3 (X25519) | 91 µs |
| Encrypt a JWE | HPKE-0-KE, A128GCM | 345 µs |
| Decrypt a JWE | HPKE-0-KE, A128GCM | 109 µs |
| Encrypt a JWE | RSA-OAEP-256, A256GCM | 21 µs |
| Decrypt a JWE | RSA-OAEP-256, A256GCM | 396 µs |
| Encrypt a JWE | RSA1_5, A256GCM | 23 µs |
| Decrypt a JWE | RSA1_5, A256GCM | 392 µs |
| Encrypt a JWE | dir, A256GCM | 9 µs |
| Decrypt a JWE | dir, A256GCM | 10 µs |
| Encrypt a JWE | dir, A256CBC-HS512 | 11 µs |
| Decrypt a JWE | dir, A256CBC-HS512 | 12 µs |
| Encrypt a JWE | PBES2-HS256+A128KW, A256GCM | 133 µs |
| Decrypt a JWE | PBES2-HS256+A128KW, A256GCM | 135 µs |

The ML-DSA rows need iOS 26, macOS 26 or later, and the HPKE rows iOS 17, macOS 14 or later. HPKE and ECDH-ES on P-256 spend most of their encryption time generating the ephemeral key; X25519 is several times faster. The PBES2 rows use 1,000 iterations; the time grows with the iteration count.

## Native key compared with JWK

The same operations with the same key material, passed as a native key or as a ``JWK``:

| Operation | Algorithm | Native key | JWK | Difference |
|---|---|---|---|---|
| Sign a JWT | ML-DSA-87 | 1,022 µs | 1,546 µs | +524 µs (+51%) |
| Sign a JWT | ML-DSA-65 | 593 µs | 821 µs | +228 µs (+38%) |
| Sign a JWT | RS256 | 399 µs | 652 µs | +253 µs (+63%) |
| Sign a JWT | PS256 | 395 µs | 654 µs | +259 µs (+66%) |
| Decrypt a JWE | RSA-OAEP-256 | 396 µs | 657 µs | +261 µs (+66%) |
| Decrypt a JWE | RSA1_5 | 392 µs | 651 µs | +259 µs (+66%) |
| Verify a JWT | RS256 | 25 µs | 44 µs | +19 µs (+76%) |
| Verify a JWT | PS256 | 24 µs | 45 µs | +21 µs (+88%) |
| Encrypt a JWE | RSA-OAEP-256 | 21 µs | 22 µs | none |
| Sign a JWT | ES256 | 98 µs | 98 µs | none |
| Verify a JWT | ES256 | 93 µs | 94 µs | none |
| Sign a JWT | EdDSA | 62 µs | 62 µs | none |
| Verify a JWT | EdDSA | 43 µs | 42 µs | none |
| Verify a JWT | ML-DSA-65 | 77 µs | 77 µs | none |
| Verify a JWT | ML-DSA-87 | 114 µs | 114 µs | none |
| Encrypt a JWE | ECDH-ES | 337 µs | 336 µs | none |
| Decrypt a JWE | ECDH-ES | 99 µs | 99 µs | none |
| Encrypt a JWE | HPKE-0 | 344 µs | 341 µs | none |
| Decrypt a JWE | HPKE-0 | 104 µs | 104 µs | none |
| Decrypt a JWE | HPKE-3 | 91 µs | 91 µs | none |

What the numbers show:

- **RSA private-key operations** (signing, decrypting) pay about 255 µs per call to build the key from a `JWK` and prepare it for its first use.
- **ML-DSA signing** with a `JWK` expands the private key from its 32-byte seed on every call. A native key is already expanded.
- **RSA verification** in the `JWK` row uses a `JWK` that also holds the private key, which is checked for consistency on every call. That check is the 20 µs.
- **Elliptic curve, Ed25519 and ML-DSA public keys** are built in a few microseconds or less, so a `JWK` costs the same as a native key.
- **Ed25519 and X25519 private keys** passed as native keys are used without deriving their public key, which CryptoKit would otherwise compute on every call. That keeps them level with a `JWK`.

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

ML-DSA works the same way with `MLDSA65.PrivateKey` and `MLDSA87.PrivateKey` from CryptoKit:

```swift
let signingKey = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)

let jwt = try JWT.signed(
    payload: claims,
    protectedHeader: DefaultJWSHeaderImpl(algorithm: .MLDSA65),
    key: signingKey
)
```

If your key is a ``JWK`` and you want the best case, build the native key from it once:

```swift
let signingKey = try _RSA.Signing.PrivateKey(n: jwk.n!, e: jwk.e!, d: jwk.d!, p: jwk.p!, q: jwk.q!)
```

When verifying with a `JWK`, pass one that holds only the public key. The ``JWK`` `publicKey` property gives you that copy.

## How the numbers were measured

- The library's own benchmark package, in the `Benchmarks` folder. Each row calls the public API (`JWT.signed`, `JWT.verify`, `JWE.init`, `JWE.decrypt`) in a loop with a key created before the loop, and the value is the median wall-clock time of one call.
- RSA keys are 2048 bits, elliptic curve keys are P-256 unless the row names another curve, and the signed payload is a JWT claims set of about 360 bytes. JWE rows encrypt a 43-byte message.
- Measured on an Apple M4 Max with macOS 26 and Swift 6.4. Other machines give other absolute values; the differences between the columns are what carries over.

Run them yourself from the root of the repository:

```bash
BENCHMARK_DISABLE_JEMALLOC=true swift package --package-path Benchmarks --disable-sandbox benchmark
```

The rows whose names end in `-nativeKey` are the native key column; the rows with the same name without that ending are the `JWK` column.
