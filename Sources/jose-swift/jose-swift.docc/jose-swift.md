# ``jose_swift``

Welcome to the **jose-swift** library documentation. The `jose-swift` library provides comprehensive support for JSON Object Signing and Encryption (JOSE) standards, including JSON Web Token (JWT), JSON Web Signature (JWS), and JSON Web Encryption (JWE). This library enables developers to create, sign, verify, and encrypt JWTs with ease.

## Overview

![Screenshot](jose-swift-logo.png)

The **jose-swift** library is designed to be a flexible and powerful tool for handling JSON-based security tokens. It supports a wide range of cryptographic algorithms and provides a robust API for managing keys and claims.

### Key Features

- **JWT Creation and Verification**: Easily create and verify JSON Web Tokens.
- **JWS Support**: Sign and verify tokens using JSON Web Signatures.
- **JWE Support**: Encrypt and decrypt tokens using JSON Web Encryption.
- **Custom Claims**: Define and validate custom claims for your tokens.
- **Key Management**: Generate, wrap, and unwrap keys securely.
- **DSL for Claims**: Use a domain-specific language to define claims succinctly.

## Topics

### Getting Started

- <doc:GettingStarted>

### JWS

- ``JWS``
- <doc:JWSSignatures>
- <doc:PostQuantumSignatures>

### JWE

- ``JWE``
- <doc:JWEEncryption>
- <doc:HPKEEncryption>

### JWT

- ``JWT``
- <doc:JWTConcepts>
- <doc:CreatingJWTs>
- <doc:VerifyingJWTs>
- <doc:ClaimsValidation>
- <doc:EncryptingJWT>
- <doc:CustomClaims>
- <doc:NestedJWTs>

### Security

- <doc:SecurityConsiderations>
- <doc:KeyManagement>
- <doc:UnsecuredTokens>
- <doc:HMACKeys>
- <doc:PBES2IterationLimits>
- <doc:NestedJWTVerification>
- <doc:ClaimValidation>
- <doc:MultipleSignatures>

### Performance

- <doc:Performance>

### Tutorials

- <doc:CreatingJWTs>
- <doc:VerifyingJWTs>
- <doc:AdvancedUsage>
