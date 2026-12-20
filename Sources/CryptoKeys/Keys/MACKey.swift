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

import Foundation

/// A secret key that computes and checks message authentication codes, such as an HMAC key.
public protocol MACKey: SecretKey {
    /// Whether the key can be used with `algorithm`.
    func supports(_ algorithm: MACAlgorithm) -> Bool

    /// Computes the authentication code of the whole message.
    func authenticationCode(for message: Data, using algorithm: MACAlgorithm) throws -> Data

    /// Checks the authentication code of a message, in constant time.
    func isValidAuthenticationCode(_ code: Data, for message: Data, using algorithm: MACAlgorithm) throws -> Bool
}
