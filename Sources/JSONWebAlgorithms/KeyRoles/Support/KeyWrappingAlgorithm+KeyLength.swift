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

import CryptoKeys
import Foundation


extension KeyWrappingAlgorithm {
    var keyLength: Int? {
        switch self {
        case .aes128KeyWrap, .aes128GCM: 16
        case .aes192KeyWrap, .aes192GCM: 24
        case .aes256KeyWrap, .aes256GCM: 32
        default: nil
        }
    }
}
