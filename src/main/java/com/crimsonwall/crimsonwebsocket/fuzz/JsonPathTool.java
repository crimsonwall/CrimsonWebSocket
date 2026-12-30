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
package com.crimsonwall.crimsonwebsocket.fuzz;

import com.crimsonwall.crimsonwebsocket.JsonText;
import java.util.regex.Pattern;

/**
 * Sets one value in a JSON text by a simple path.
 *
 * <p>A path is a dot-separated list of keys. A key may carry one or more bracket indices, such
 * as {@code items[0].name}. This tool does not add a missing key; the field named by the path
 * must already exist in the template. Only the selected value span is replaced, so all other
 * fields keep their original JSON spelling.
 */
public final class JsonPathTool {

    private static final Pattern NUMBER = Pattern.compile("-?\\d+(\\.\\d+)?");

    private JsonPathTool() {}

    /**
     * Sets one field in a JSON text and returns the changed text.
     *
     * @param json the template JSON text
     * @param path a path such as {@code user.name} or {@code items[0].id}
     * @param value the new value; JSON literals such as {@code true}, {@code null}, numbers and
     *     arrays or objects are written as JSON values, other text as a JSON string
     * @return the changed JSON text
     * @throws IllegalArgumentException when the path does not resolve inside the template
     */
    public static String set(String json, String path, String value) {
        return JsonText.set(json, path, encodeValue(value), false);
    }

    /** Encodes a payload as a typed JSON literal when possible, otherwise as a string. */
    static String encodeValue(String value) {
        String text = value == null ? "" : value.trim();
        if (text.equals("true") || text.equals("false") || text.equals("null")) {
            return text;
        }
        if (text.startsWith("{") || text.startsWith("[")) {
            try {
                JsonText.parse(text);
                return text;
            } catch (RuntimeException e) {
                return JsonText.quote(value);
            }
        }
        if (NUMBER.matcher(text).matches()) {
            return text;
        }
        return JsonText.quote(value);
    }
}
