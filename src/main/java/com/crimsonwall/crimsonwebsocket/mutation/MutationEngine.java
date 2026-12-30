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
package com.crimsonwall.crimsonwebsocket.mutation;

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Applies safe structural mutations to JSON and protocol-framed WebSocket frames. All mutations
 * work on the captured message itself; no network I/O happens here.
 */
public final class MutationEngine {

    private static final int MAX_DEPTH = 6;
    private static final int MAX_PATHS = 100;
    private static final Set<String> CONTROL_KEYS =
            Set.of(
                    "jsonrpc",
                    "id",
                    "requestid",
                    "request_id",
                    "correlationid",
                    "correlation_id",
                    "operationid",
                    "type",
                    "method",
                    "event",
                    "command",
                    "op",
                    "action",
                    "target",
                    "invocationid",
                    "protocol");

    private MutationEngine() {}

    /**
     * Mutates a payload at the given path.
     *
     * @param payload original frame payload
     * @param path JSON path, or blank to select the first non-control scalar field
     * @param mode mutation mode
     * @return mutated payload, or null when the payload/path/mode is not applicable
     */
    public static String mutate(String payload, String path, MutationMode mode) {
        if (payload == null || mode == null) {
            return null;
        }
        String body = ProtocolDecoders.jsonPayload(payload);
        if (body == null) {
            return null;
        }
        String source = body.trim();
        JsonText.Node root;
        try {
            root = JsonText.parse(source);
        } catch (RuntimeException e) {
            return null;
        }
        String target = path == null || path.isBlank() ? firstScalarPath(root) : path.trim();
        if (target == null || target.isBlank()) {
            return null;
        }
        JsonText.Node node = JsonText.lookup(root, target);
        if (node == null) {
            return null;
        }
        String mutated;
        try {
            switch (mode) {
                case TYPE_CONFUSION:
                    mutated = JsonText.set(source, target, typeConfusionValue(node), false);
                    break;
                case REMOVE_FIELD:
                    mutated = JsonText.remove(source, target);
                    break;
                case NULL_VALUE:
                    mutated = JsonText.set(source, target, "null", false);
                    break;
                case ADD_FIELD:
                    mutated = addUnknownField(source, root, target);
                    break;
                case DUPLICATE_KEY:
                    mutated = JsonText.duplicate(source, target);
                    break;
                default:
                    mutated = null;
                    break;
            }
        } catch (RuntimeException e) {
            return null;
        }
        if (mutated == null) {
            return null;
        }
        // Put the mutated body back. Keep the outer frame and the record separator.
        String result = mutated;
        return ProtocolDecoders.jsonPayload(payload) == null
                ? result
                : ProtocolDecoders.editJson(payload, ignored -> result);
    }

    /**
     * Convenience overload that chooses the first non-control scalar field.
     *
     * @param payload original frame payload
     * @param mode mutation mode
     * @return mutated payload, or null
     */
    public static String mutate(String payload, MutationMode mode) {
        return mutate(payload, "", mode);
    }

    /**
     * Returns all scalar paths found in a payload, in capture order.
     *
     * @param payload frame payload
     * @return scalar paths, or an empty list when the payload has no JSON body
     */
    public static List<String> scalarPaths(String payload) {
        if (payload == null) {
            return List.of();
        }
        String body = ProtocolDecoders.jsonPayload(payload);
        if (body == null) {
            return List.of();
        }
        try {
            JsonText.Node root = JsonText.parse(body.trim());
            List<String> paths = new ArrayList<>();
            collectPaths(root, "", paths, 0);
            return paths;
        } catch (RuntimeException e) {
            return List.of();
        }
    }

    /**
     * Returns the first non-control scalar path, or the first scalar path when all fields are
     * control fields.
     *
     * @param payload frame payload
     * @return path, or an empty string when none exists
     */
    public static String firstScalarPath(String payload) {
        if (payload == null) {
            return "";
        }
        String body = ProtocolDecoders.jsonPayload(payload);
        if (body == null) {
            return "";
        }
        try {
            return firstScalarPath(JsonText.parse(body.trim()));
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String firstScalarPath(JsonText.Node root) {
        List<String> paths = new ArrayList<>();
        collectPaths(root, "", paths, 0);
        for (String path : paths) {
            String last = lastKey(path);
            if (!CONTROL_KEYS.contains(last.toLowerCase(java.util.Locale.ROOT))) {
                return path;
            }
        }
        return paths.isEmpty() ? "" : paths.get(0);
    }

    private static String lastKey(String path) {
        String last = path;
        int dot = last.lastIndexOf('.');
        if (dot >= 0) {
            last = last.substring(dot + 1);
        }
        int bracket = last.lastIndexOf(']');
        if (bracket >= 0) {
            last = last.substring(bracket + 1);
        }
        return last;
    }

    private static void collectPaths(
            JsonText.Node node, String prefix, List<String> out, int depth) {
        if (node == null || depth > MAX_DEPTH || out.size() >= MAX_PATHS) {
            return;
        }
        if (node.isObject()) {
            for (JsonText.Entry entry : node.getEntries()) {
                if (out.size() >= MAX_PATHS) {
                    return;
                }
                String path = prefix.isEmpty() ? entry.getKey() : prefix + "." + entry.getKey();
                JsonText.Node value = entry.getValue();
                if (value.isObject() || value.isArray()) {
                    collectPaths(value, path, out, depth + 1);
                } else {
                    out.add(path);
                }
            }
        } else if (node.isArray()) {
            int limit = Math.min(node.getElements().size(), 20);
            for (int i = 0; i < limit && out.size() < MAX_PATHS; i++) {
                JsonText.Node element = node.getElements().get(i);
                String path = prefix.isEmpty() ? "[" + i + "]" : prefix + "[" + i + "]";
                if (element.isObject() || element.isArray()) {
                    collectPaths(element, path, out, depth + 1);
                } else {
                    out.add(path);
                }
            }
        }
    }

    private static String typeConfusionValue(JsonText.Node node) {
        switch (node.getKind()) {
            case STRING:
                return "12345";
            case NUMBER:
                return JsonText.quote("CW-type");
            case BOOLEAN:
                return "null";
            case NULL:
                return "{\"cwType\":\"object\"}";
            case OBJECT:
            case ARRAY:
            default:
                return JsonText.quote("CW-type");
        }
    }

    private static String addUnknownField(String source, JsonText.Node root, String target) {
        String parent = "";
        int dot = target.lastIndexOf('.');
        if (dot > 0) {
            parent = target.substring(0, dot);
        } else if (target.endsWith("]")) {
            // Adding a field to an array element target, such as items[0], replaces the
            // element with an object that holds the new field.
            parent = target;
        }
        if (parent.isEmpty() && !root.isObject()) {
            return null;
        }
        String key = "cwExtra";
        String path = parent.isEmpty() ? key : parent + "." + key;
        int suffix = 1;
        while (JsonText.lookup(root, path) != null) {
            suffix++;
            key = "cwExtra" + suffix;
            path = parent.isEmpty() ? key : parent + "." + key;
        }
        return JsonText.set(source, path, "\"CW-EXTRA\"", true);
    }
}
