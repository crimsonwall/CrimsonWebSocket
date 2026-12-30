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
package com.crimsonwall.crimsonwebsocket.active;

import com.crimsonwall.crimsonwebsocket.JsonText;
import java.util.ArrayList;
import java.util.List;

/**
 * One test role for the authorization matrix. The credential value is only used to open a test
 * connection and is never written to logs or finding evidence.
 */
public final class RoleCredential {

    private final String name;
    private final String header;
    private final String value;

    /**
     * Creates a role credential.
     *
     * @param name role name, such as userB or admin
     * @param header credential header, such as Cookie or Authorization
     * @param value test credential value
     */
    public RoleCredential(String name, String header, String value) {
        if (header == null || header.isBlank()) {
            throw new IllegalArgumentException("role credential header must not be blank");
        }
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException("role credential value must not be empty");
        }
        this.name = name == null || name.isBlank() ? "role" : name.trim();
        this.header = header.trim();
        this.value = value;
    }

    /**
     * Parses a JSON array of role objects. Each object has {@code name}, {@code header} and
     * {@code value}; a missing name gets a positional name.
     *
     * @param json JSON array, or null or blank for an empty list
     * @return parsed roles
     * @throws IllegalArgumentException when the JSON is not a role array
     */
    public static List<RoleCredential> fromJsonArray(String json) {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        JsonText.Node root;
        try {
            root = JsonText.parse(json);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("roleCredentials must be a JSON array", e);
        }
        if (!root.isArray()) {
            throw new IllegalArgumentException("roleCredentials must be a JSON array");
        }
        List<RoleCredential> out = new ArrayList<>();
        int index = 0;
        for (JsonText.Node item : root.getElements()) {
            index++;
            if (!item.isObject()) {
                throw new IllegalArgumentException(
                        "each role credential must be an object with name, header and value");
            }
            String name = JsonText.scalarString(item.get("name"));
            if (name == null || name.isBlank()) {
                name = "role-" + index;
            }
            String header = JsonText.scalarString(item.get("header"));
            String value = JsonText.scalarString(item.get("value"));
            if (header == null || header.isBlank()) {
                throw new IllegalArgumentException(
                        "role credential '" + name + "' needs a header");
            }
            if (value == null || value.isEmpty()) {
                throw new IllegalArgumentException(
                        "role credential '" + name + "' needs a value");
            }
            out.add(new RoleCredential(name, header, value));
        }
        return List.copyOf(out);
    }

    public String getName() {
        return name;
    }

    public String getHeader() {
        return header;
    }

    public String getValue() {
        return value;
    }

    @Override
    public String toString() {
        return name + " (" + header + ": ***)";
    }
}
