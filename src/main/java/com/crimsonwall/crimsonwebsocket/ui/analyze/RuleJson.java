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
package com.crimsonwall.crimsonwebsocket.ui.analyze;

import com.crimsonwall.crimsonwebsocket.JsonText;
import java.util.ArrayList;
import java.util.List;

/**
 * Converts mutation rules between JSON and table rows. The rules editor uses it.
 *
 * <p>A row has the cells listed in {@link #COLUMNS}. A blank cell means the field is not set.
 * JSON is read and written directly so strings that look like JSON, such as the regex
 * {@code [0-9]}, stay strings.
 */
public final class RuleJson {

    /** Column names. The order is the order of the cells in a row. */
    public static final String[] COLUMNS = {
        "id", "direction", "opcode", "channelId", "jsonField", "jsonValue", "regex", "count",
        "action", "path", "value", "pattern", "replacement", "rawJson"
    };

    /** The action types that the rule engine knows. */
    public static final String[] ACTIONS = {
        "setJson", "removeJson", "regexReplace", "prefix", "append", "drop"
    };

    private RuleJson() {}

    /**
     * Reads rules from a JSON array.
     *
     * @param json the JSON array text
     * @return one row for each rule
     */
    public static List<String[]> fromJson(String json) {
        List<String[]> rows = new ArrayList<>();
        String text = json == null || json.isBlank() ? "[]" : json;
        JsonText.Node root;
        try {
            root = JsonText.parse(text);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("rules must be a JSON array", e);
        }
        if (!root.isArray()) {
            throw new IllegalArgumentException("rules must be a JSON array");
        }
        for (JsonText.Node element : root.getElements()) {
            if (!element.isObject()) {
                throw new IllegalArgumentException("a rule must be a JSON object");
            }
            JsonText.Node match = element.get("match");
            if (match != null && !match.isObject()) {
                match = null;
            }
            JsonText.Node action = element.get("action");
            if (action != null && !action.isObject()) {
                action = null;
            }
            rows.add(
                    new String[] {
                        textOf(element, "id"),
                        textOf(match, "direction"),
                        numberText(match, "opcode"),
                        numberText(match, "channelId"),
                        textOf(match, "jsonField"),
                        textOf(match, "jsonValue"),
                        textOf(match, "regex"),
                        numberText(match, "count"),
                        textOf(action, "type"),
                        textOf(action, "path"),
                        textOf(action, "value"),
                        textOf(action, "pattern"),
                        textOf(action, "replacement"),
                        booleanText(action, "rawJson")
                    });
        }
        return rows;
    }

    private static String textOf(JsonText.Node object, String key) {
        if (object == null) {
            return "";
        }
        String value = JsonText.string(object.get(key));
        return value == null ? "" : value;
    }

    private static String numberText(JsonText.Node object, String key) {
        if (object == null) {
            return "";
        }
        JsonText.Node node = object.get(key);
        if (node == null || node.isNull()) {
            return "";
        }
        return node.getRaw();
    }

    private static String booleanText(JsonText.Node object, String key) {
        if (object == null) {
            return "";
        }
        Boolean value = JsonText.bool(object.get(key));
        return value == null ? "" : String.valueOf(value);
    }

    /**
     * Writes rows as a JSON array.
     *
     * @param rows the table rows
     * @return the JSON array text
     * @throws IllegalArgumentException when a number cell is not a number
     */
    public static String toJson(List<String[]> rows) {
        StringBuilder out = new StringBuilder("[");
        for (int r = 0; r < rows.size(); r++) {
            String[] row = rows.get(r);
            if (r > 0) {
                out.append(',');
            }
            out.append('{');
            boolean first = true;
            first = putText(out, first, "id", at(row, 0));
            StringBuilder match = new StringBuilder();
            boolean matchFirst = true;
            matchFirst = putText(match, matchFirst, "direction", at(row, 1));
            matchFirst = putNumber(match, matchFirst, "opcode", at(row, 2));
            matchFirst = putNumber(match, matchFirst, "channelId", at(row, 3));
            matchFirst = putText(match, matchFirst, "jsonField", at(row, 4));
            matchFirst = putText(match, matchFirst, "jsonValue", at(row, 5));
            matchFirst = putText(match, matchFirst, "regex", at(row, 6));
            matchFirst = putNumber(match, matchFirst, "count", at(row, 7));
            if (match.length() > 0) {
                if (!first) {
                    out.append(',');
                }
                out.append("\"match\":{").append(match).append('}');
                first = false;
            }
            StringBuilder action = new StringBuilder();
            boolean actionFirst = true;
            actionFirst = putText(action, actionFirst, "type", at(row, 8));
            actionFirst = putText(action, actionFirst, "path", at(row, 9));
            actionFirst = putText(action, actionFirst, "value", at(row, 10));
            actionFirst = putText(action, actionFirst, "pattern", at(row, 11));
            actionFirst = putText(action, actionFirst, "replacement", at(row, 12));
            actionFirst = putBoolean(action, actionFirst, "rawJson", row.length > 13 ? row[13] : "");
            if (!first) {
                out.append(',');
            }
            out.append("\"action\":{").append(action).append('}');
            out.append('}');
        }
        out.append(']');
        return out.toString();
    }

    private static String at(String[] row, int index) {
        return row == null || index >= row.length ? "" : row[index];
    }

    private static boolean putText(
            StringBuilder out, boolean first, String key, String value) {
        if (value == null || value.isEmpty()) {
            return first;
        }
        if (!first) {
            out.append(',');
        }
        out.append(JsonText.quote(key)).append(':').append(JsonText.quote(value));
        return false;
    }

    private static boolean putBoolean(
            StringBuilder out, boolean first, String key, String value) {
        if (value == null || value.isBlank()) {
            return first;
        }
        String trimmed = value.trim().toLowerCase(java.util.Locale.ROOT);
        if (!"true".equals(trimmed) && !"false".equals(trimmed)) {
            throw new IllegalArgumentException(key + " must be true or false: " + value);
        }
        if (!first) {
            out.append(',');
        }
        out.append(JsonText.quote(key)).append(':').append(trimmed);
        return false;
    }

    private static boolean putNumber(
            StringBuilder out, boolean first, String key, String value) {
        if (value == null || value.isBlank()) {
            return first;
        }
        int number;
        try {
            number = Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a number: " + value, e);
        }
        if (!first) {
            out.append(',');
        }
        out.append(JsonText.quote(key)).append(':').append(number);
        return false;
    }
}
