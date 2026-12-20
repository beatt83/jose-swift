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

/// A cryptographic key of any kind: public, private or secret.
///
/// A key adopts one of its kinds, ``PublicKey``, ``PrivateKey`` or ``SecretKey``, and the roles of that kind that
/// its device supports.
public protocol Key {
    /// What the key is, such as its curve or its size, or `nil` when the key can't tell, for example a key in a
    /// device that doesn't expose its attributes.
    ///
    /// When it is given, the curve or size is checked before the key is used. When it is `nil`, the key's
    /// `supports` decides alone.
    var parameter: KeyParameter? { get }
}
