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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.parosproxy.paros.Constant;

/**
 * Resolves profile paths that come from the API.
 *
 * <p>The API may read profiles only from one directory. The directory is {@code
 * <ZAP home>/crimsonwebsocket/profiles}. A path with {@code ..} is rejected. An absolute path
 * outside the directory is rejected.
 */
public final class ProfilePaths {

    private ProfilePaths() {}

    /**
     * Returns the safe profile directory and creates it when it is missing.
     *
     * @return the directory path
     */
    public static Path defaultRoot() {
        String home = Constant.getZapHome();
        Path root =
                Path.of(home == null ? System.getProperty("user.home") : home)
                        .resolve("crimsonwebsocket")
                        .resolve("profiles");
        try {
            Files.createDirectories(root);
        } catch (IOException e) {
            // The load step reports a missing file later. No action here.
        }
        return root;
    }

    /**
     * Resolves a path under a root directory.
     *
     * @param root the safe directory
     * @param requested the path from the caller; relative paths start at the root
     * @return the normalized path inside the root
     * @throws IllegalArgumentException when the path leaves the root
     */
    public static Path resolve(Path root, String requested) {
        if (requested == null || requested.isBlank()) {
            throw new IllegalArgumentException("profile path is empty");
        }
        Path base = root.toAbsolutePath().normalize();
        Path asGiven = Path.of(requested);
        // Reject any parent segment, even when the final path stays inside the root.
        for (Path part : asGiven) {
            if ("..".equals(part.toString())) {
                throw new IllegalArgumentException("profile path must not contain '..'");
            }
        }
        Path resolved = base.resolve(asGiven).normalize();
        if (!resolved.startsWith(base)) {
            throw new IllegalArgumentException(
                    "profile path must be inside the profile directory " + base);
        }
        // Check the real path too, so a link cannot lead out of the root.
        try {
            if (Files.exists(resolved) && Files.exists(base)) {
                if (!resolved.toRealPath().startsWith(base.toRealPath())) {
                    throw new IllegalArgumentException(
                            "profile path must be inside the profile directory " + base);
                }
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("profile path cannot be checked", e);
        }
        return resolved;
    }
}
