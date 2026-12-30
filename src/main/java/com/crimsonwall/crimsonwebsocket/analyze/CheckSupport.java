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

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Small helpers that the check classes share. */
final class CheckSupport {

    /** Longest evidence text in a finding. */
    static final int MAX_EVIDENCE = 200;

    private CheckSupport() {}

    /** Reads a parameter. Returns the fallback when the parameter is missing or blank. */
    static String param(Profile.CheckDef def, String name, String fallback) {
        String value = def.getParams().get(name);
        return value == null || value.isBlank() ? fallback : value;
    }

    /** Reads a required parameter. Throws when it is missing. */
    static String required(Profile.CheckDef def, String name) {
        String value = def.getParams().get(name);
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                    "check " + def.getId() + " needs the parameter " + name);
        }
        return value;
    }

    /** Reads a severity parameter. */
    static Severity severity(Profile.CheckDef def, Severity fallback) {
        String value = def.getParams().get("severity");
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Severity.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "check " + def.getId() + " has a bad severity " + value, e);
        }
    }

    /** Compiles a pattern. Throws a clear error for a bad pattern. */
    static Pattern pattern(Profile.CheckDef def, String text) {
        try {
            return Pattern.compile(text);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(
                    "check " + def.getId() + " has a bad pattern: " + e.getMessage(), e);
        }
    }

    /** Cuts a text to the evidence limit. */
    static String clip(String text) {
        if (text == null) {
            return "";
        }
        return text.length() > MAX_EVIDENCE ? text.substring(0, MAX_EVIDENCE) : text;
    }

    /** Splits a comma list. Blank items are dropped. */
    static List<String> list(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String item : text.split(",")) {
            if (!item.isBlank()) {
                out.add(item.trim());
            }
        }
        return out;
    }

    /** Returns the payload the receiver saw, falling back to the original payload. */
    static String received(com.crimsonwall.crimsonwebsocket.FrameRecord frame) {
        if (frame == null) {
            return null;
        }
        String forwarded = frame.getForwarded();
        return forwarded != null ? forwarded : frame.getPayload();
    }

    /** Parses a JSON object. Returns null when the text is not a JSON object. */
    static JsonText.Node json(String payload) {
        if (payload == null) {
            return null;
        }
        String text = ProtocolDecoders.jsonPayload(payload);
        if (text == null) {
            return null;
        }
        text = text.trim();
        if (!text.startsWith("{")) {
            return null;
        }
        try {
            JsonText.Node root = JsonText.parse(text);
            return root.isObject() ? root : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Reads a value at a dotted or indexed path. Returns an empty text when it has no value. */
    static String valueAt(JsonText.Node root, String path) {
        JsonText.Node current = JsonText.lookup(root, path);
        if (current == null) {
            return "";
        }
        String value = JsonText.scalarString(current);
        return value == null ? "" : value;
    }

    /**
     * Tests a condition list. The list has items like {@code type=opened,frame.type=x}. A blank
     * list matches all objects.
     */
    static boolean matches(JsonText.Node root, String where) {
        for (String item : list(where)) {
            int eq = item.indexOf('=');
            if (eq < 0) {
                throw new IllegalArgumentException("condition needs name=value: " + item);
            }
            String path = item.substring(0, eq).trim();
            String expected = item.substring(eq + 1).trim();
            if (!expected.equals(valueAt(root, path))) {
                return false;
            }
        }
        return true;
    }
}
