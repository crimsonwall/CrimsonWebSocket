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
package com.crimsonwall.crimsonwebsocket;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/** Saves and loads mutation rules between ZAP restarts. */
public final class RuleStore {

    private static final Logger LOGGER = LogManager.getLogger(RuleStore.class);

    private RuleStore() {}

    /** Returns the default rules file path under the ZAP home directory. */
    public static Path defaultPath() {
        String home = Constant.getZapHome();
        Path root =
                Path.of(home == null ? System.getProperty("user.home") : home)
                        .resolve("crimsonwebsocket");
        return root.resolve("rules.json");
    }

    /** Loads saved rules into an engine. A missing or invalid file is ignored with a log line. */
    public static void loadInto(RuleEngine engine) {
        loadInto(engine, defaultPath());
    }

    /** Loads rules from a path into an engine. */
    public static void loadInto(RuleEngine engine, Path path) {
        if (engine == null || path == null || !Files.isRegularFile(path)) {
            return;
        }
        try {
            String json = Files.readString(path, StandardCharsets.UTF_8);
            if (json.isBlank()) {
                return;
            }
            engine.setFromJson(json);
        } catch (IOException | RuntimeException e) {
            LOGGER.warn("Cannot load saved rules from {}: {}", path, e.getMessage());
        }
    }

    /** Saves the engine rules. */
    public static void save(RuleEngine engine) {
        save(engine, defaultPath());
    }

    /** Saves the engine rules to a path. */
    public static void save(RuleEngine engine, Path path) {
        if (engine == null || path == null) {
            return;
        }
        try {
            if (path.getParent() != null) {
                Files.createDirectories(path.getParent());
            }
            Files.writeString(path, engine.toJson(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            LOGGER.warn("Cannot save rules to {}: {}", path, e.getMessage());
        }
    }

    /** Removes the saved rules file. */
    public static void clear(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException e) {
            LOGGER.debug("Cannot delete rules file {}", path, e);
        }
    }
}
