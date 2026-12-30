/*
 * CrimsonWebSocket - protocol-agnostic WebSocket frame capture and mutation for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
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
package com.crimsonwall.crimsonwebsocket.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProfilePathsTest {

    @TempDir Path root;

    @Test
    void relativeNameResolvesInsideRoot() {
        Path resolved = ProfilePaths.resolve(root, "crimson-test.json");
        assertEquals(root.toAbsolutePath().normalize().resolve("crimson-test.json"), resolved);
    }

    @Test
    void traversalIsRejected() {
        assertThrows(
                IllegalArgumentException.class, () -> ProfilePaths.resolve(root, "../outside.json"));
        assertThrows(
                IllegalArgumentException.class,
                () -> ProfilePaths.resolve(root, "sub/../../outside.json"));
    }

    @Test
    void absolutePathOutsideRootIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> ProfilePaths.resolve(root, "/etc/passwd"));
    }

    @Test
    void absolutePathInsideRootIsAccepted() {
        Path inside = root.toAbsolutePath().normalize().resolve("crimson-ok.json");
        assertEquals(inside, ProfilePaths.resolve(root, inside.toString()));
    }
}
