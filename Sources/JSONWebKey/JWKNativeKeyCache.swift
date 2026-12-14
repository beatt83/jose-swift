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

package final class JWKNativeKeyCache: @unchecked Sendable {
    private let lock = NSLock()
    private let isActive: Bool
    private var key: Any?

    package init(isActive: Bool = false, key: Any? = nil) {
        self.isActive = isActive
        self.key = isActive ? key : nil
    }

    package func get<Key>(_ type: Key.Type) -> Key? {
        lock.lock()
        defer { lock.unlock() }
        return key as? Key
    }

    package func clear() {
        lock.lock()
        defer { lock.unlock() }
        key = nil
    }

    package func store<Key>(_ key: Key) {
        lock.lock()
        defer { lock.unlock() }
        guard isActive else { return }
        self.key = key
    }
}

extension JWKNativeKeyCache: Hashable {
    package static func == (lhs: JWKNativeKeyCache, rhs: JWKNativeKeyCache) -> Bool { true }
    package func hash(into hasher: inout Hasher) {}
}
