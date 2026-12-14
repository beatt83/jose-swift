/*
 * Copyright 2026 Gonçalo Frade
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

@preconcurrency import CryptoSwift
import _CryptoExtras
import Foundation
import JSONWebKey

enum SwiftCryptoRSAKey {
    static func signingPrivateKey(_ key: JWK) throws -> _RSA.Signing.PrivateKey? {
        if key.d != nil, let cached = key.nativeKeys.get(_RSA.Signing.PrivateKey.self) { return cached }
        guard let n = key.n, let e = key.e else { throw CryptoError.notValidPrivateKey }
        guard let d = key.d, let p = key.p, let q = key.q else { return nil }
        _ = try makeRSAKey(n: n, e: e, d: d, p: p, q: q)
        guard let built = try? _RSA.Signing.PrivateKey(n: n, e: e, d: d, p: p, q: q) else { return nil }
        key.nativeKeys.store(built)
        return built
    }

    static func signingPublicKey(_ key: JWK) throws -> _RSA.Signing.PublicKey? {
        if let cached = key.nativeKeys.get(_RSA.Signing.PublicKey.self) { return cached }
        guard let n = key.n, let e = key.e else { return nil }
        if key.d != nil, key.nativeKeys.get(_RSA.Signing.PrivateKey.self) == nil {
            _ = try makeRSAKey(n: n, e: e, d: key.d, p: key.p, q: key.q)
        }
        guard let built = try? _RSA.Signing.PublicKey(n: n, e: e) else { return nil }
        if key.d == nil { key.nativeKeys.store(built) }
        return built
    }

    static func encryptionPrivateKey(_ key: JWK) throws -> _RSA.Encryption.PrivateKey? {
        if key.d != nil, let cached = key.nativeKeys.get(_RSA.Encryption.PrivateKey.self) { return cached }
        guard let n = key.n else { throw JWK.Error.missingNComponent }
        guard let e = key.e else { throw JWK.Error.missingEComponent }
        guard let d = key.d, let p = key.p, let q = key.q else { return nil }
        _ = try makeRSAKey(n: n, e: e, d: d, p: p, q: q)
        guard let built = try? _RSA.Encryption.PrivateKey(n: n, e: e, d: d, p: p, q: q) else { return nil }
        key.nativeKeys.store(built)
        return built
    }

    static func encryptionPublicKey(_ key: JWK) -> _RSA.Encryption.PublicKey? {
        if let cached = key.nativeKeys.get(_RSA.Encryption.PublicKey.self) { return cached }
        guard let n = key.n, let e = key.e else { return nil }
        guard let built = try? _RSA.Encryption.PublicKey(n: n, e: e) else { return nil }
        if key.d == nil { key.nativeKeys.store(built) }
        return built
    }
}

extension _RSA.Signing.PrivateKey: NativePrivateKey {}
extension _RSA.Encryption.PrivateKey: NativePrivateKey {}
