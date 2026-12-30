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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.protocol.DecodedMessage;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Infers a compact schema from captured JSON or protocol-framed WebSocket messages. It records
 * types, field occurrence counts, required/optional flags and direction counts, but never keeps
 * captured values. This keeps secrets out of schema output.
 */
public final class JsonSchemaInferrer {

    private static final int MAX_SHAPES = 100;
    private static final int MAX_FIELDS = 200;
    private static final int MAX_DEPTH = 6;
    private static final int MAX_ARRAY_ELEMENTS = 20;

    private JsonSchemaInferrer() {}

    /** One inferred field in a schema. */
    public static final class Field {
        private final String path;
        private final List<String> types;
        private final int count;
        private final boolean required;

        Field(String path, Set<String> types, int count, boolean required) {
            this.path = path;
            this.types = List.copyOf(types);
            this.count = count;
            this.required = required;
        }

        public String getPath() {
            return path;
        }

        public List<String> getTypes() {
            return types;
        }

        public int getCount() {
            return count;
        }

        public boolean isRequired() {
            return required;
        }
    }

    /** One inferred message schema. */
    public static final class Schema {
        private final String protocol;
        private final String shape;
        private final int samples;
        private final Map<String, Integer> directions;
        private final List<Field> fields;

        Schema(
                String protocol,
                String shape,
                int samples,
                Map<String, Integer> directions,
                List<Field> fields) {
            this.protocol = protocol;
            this.shape = shape;
            this.samples = samples;
            this.directions = Collections.unmodifiableMap(new LinkedHashMap<>(directions));
            this.fields = List.copyOf(fields);
        }

        public String getProtocol() {
            return protocol;
        }

        public String getShape() {
            return shape;
        }

        public int getSamples() {
            return samples;
        }

        public Map<String, Integer> getDirections() {
            return Collections.unmodifiableMap(new LinkedHashMap<>(directions));
        }

        public List<Field> getFields() {
            return fields;
        }

        /** Returns the inferred schema as JSON text, without captured values. */
        public String toJson() {
            StringBuilder out = new StringBuilder();
            out.append("{\"protocol\":")
                    .append(JsonText.quote(protocol))
                    .append(",\"shape\":")
                    .append(JsonText.quote(shape))
                    .append(",\"samples\":")
                    .append(samples)
                    .append(",\"directions\":{");
            int d = 0;
            for (Map.Entry<String, Integer> entry : directions.entrySet()) {
                if (d++ > 0) {
                    out.append(',');
                }
                out.append(JsonText.quote(entry.getKey()))
                        .append(':')
                        .append(entry.getValue());
            }
            out.append("},\"fields\":[");
            for (int i = 0; i < fields.size(); i++) {
                Field field = fields.get(i);
                if (i > 0) {
                    out.append(',');
                }
                out.append("{\"path\":")
                        .append(JsonText.quote(field.path))
                        .append(",\"types\":[");
                for (int t = 0; t < field.types.size(); t++) {
                    if (t > 0) {
                        out.append(',');
                    }
                    out.append(JsonText.quote(field.types.get(t)));
                }
                out.append("],\"required\":")
                        .append(field.required)
                        .append(",\"count\":")
                        .append(field.count)
                        .append('}');
            }
            out.append("]}");
            return out.toString();
        }
    }

    private static final class FieldStats {
        final Set<String> types = new LinkedHashSet<>();
        int count;
    }

    private static final class ShapeStats {
        final String key;
        final String protocol;
        final String shape;
        int samples;
        final Map<String, Integer> directions = new LinkedHashMap<>();
        final Map<String, FieldStats> fields = new LinkedHashMap<>();
        final Set<String> sampleFields = new LinkedHashSet<>();

        ShapeStats(String key, String protocol, String shape) {
            this.key = key;
            this.protocol = protocol;
            this.shape = shape;
        }

        void observeDirection(String direction) {
            String key = direction == null || direction.isBlank() ? "unknown" : direction;
            directions.merge(key, 1, Integer::sum);
        }

        void startSample() {
            sampleFields.clear();
        }

        void observeField(String path, String type) {
            if (path == null
                    || path.isBlank()
                    || fields.size() >= MAX_FIELDS && !fields.containsKey(path)) {
                return;
            }
            FieldStats stats = fields.computeIfAbsent(path, ignored -> new FieldStats());
            stats.types.add(type);
            if (sampleFields.add(path)) {
                stats.count++;
            }
        }
    }

    /**
     * Infers schemas from frames. Only JSON bodies, including framed protocol payloads, are
     * considered. Binary and non-JSON frames are ignored.
     *
     * @param frames frames in capture order
     * @return schemas ordered by sample count and shape
     */
    public static List<Schema> infer(List<FrameRecord> frames) {
        Map<String, ShapeStats> shapes = new LinkedHashMap<>();
        if (frames == null) {
            return List.of();
        }
        for (FrameRecord frame : frames) {
            if (frame == null || frame.getPayload() == null) {
                continue;
            }
            String payload = frame.getPayload();
            String body = ProtocolDecoders.jsonPayload(payload);
            if (body == null) {
                continue;
            }
            JsonText.Node root;
            try {
                root = JsonText.parse(body.trim());
            } catch (RuntimeException e) {
                continue;
            }
            if (!root.isObject() && !root.isArray()) {
                continue;
            }
            DecodedMessage decoded = ProtocolDecoders.decode(payload);
            String protocol = decoded == null ? "json" : decoded.getProtocol();
            String shape = shapeOf(root);
            String key = protocol + "|" + shape;
            ShapeStats stats = shapes.get(key);
            if (stats == null) {
                if (shapes.size() >= MAX_SHAPES) {
                    continue;
                }
                stats = new ShapeStats(key, protocol, shape);
                shapes.put(key, stats);
            }
            stats.samples++;
            stats.observeDirection(frame.getDirection());
            stats.startSample();
            collectFields(root, "", stats, 0);
        }
        List<ShapeStats> ordered = new ArrayList<>(shapes.values());
        ordered.sort(
                (a, b) -> {
                    int byCount = Integer.compare(b.samples, a.samples);
                    return byCount != 0 ? byCount : a.key.compareTo(b.key);
                });
        List<Schema> out = new ArrayList<>();
        for (ShapeStats stats : ordered) {
            List<Field> fields = new ArrayList<>();
            for (Map.Entry<String, FieldStats> entry : stats.fields.entrySet()) {
                fields.add(
                        new Field(
                                entry.getKey(),
                                entry.getValue().types,
                                entry.getValue().count,
                                entry.getValue().count >= stats.samples));
            }
            out.add(new Schema(stats.protocol, stats.shape, stats.samples, stats.directions, fields));
        }
        return out;
    }

    private static String shapeOf(JsonText.Node root) {
        StringBuilder shape = new StringBuilder();
        if (root.isObject()) {
            List<String> keys = new ArrayList<>();
            for (JsonText.Entry entry : root.getEntries()) {
                keys.add(entry.getKey());
            }
            keys.sort(String::compareTo);
            shape.append("{").append(String.join(",", keys)).append("}");
            for (String key : List.of("type", "op", "action", "method", "event", "command", "target")) {
                String value = JsonText.scalarString(root.get(key));
                if (value != null) {
                    shape.append("|").append(key).append("=").append(value);
                }
            }
        } else {
            shape.append("[]");
        }
        return shape.toString();
    }

    private static void collectFields(
            JsonText.Node node, String prefix, ShapeStats stats, int depth) {
        if (node == null || depth > MAX_DEPTH) {
            return;
        }
        if (node.isObject()) {
            for (JsonText.Entry entry : node.getEntries()) {
                String path = prefix.isEmpty() ? entry.getKey() : prefix + "." + entry.getKey();
                JsonText.Node value = entry.getValue();
                stats.observeField(path, typeOf(value));
                if (value.isObject() || value.isArray()) {
                    collectFields(value, path, stats, depth + 1);
                }
            }
        } else if (node.isArray()) {
            List<JsonText.Node> elements = node.getElements();
            if (elements.isEmpty()) {
                return;
            }
            int limit = Math.min(elements.size(), MAX_ARRAY_ELEMENTS);
            for (int i = 0; i < limit; i++) {
                JsonText.Node element = elements.get(i);
                String elementPath = prefix + "[]";
                stats.observeField(elementPath, typeOf(element));
                if (element.isObject() || element.isArray()) {
                    collectFields(element, elementPath, stats, depth + 1);
                }
            }
        } else if (!prefix.isEmpty()) {
            stats.observeField(prefix, typeOf(node));
        }
    }

    private static String typeOf(JsonText.Node node) {
        if (node == null) {
            return "null";
        }
        switch (node.getKind()) {
            case OBJECT:
                return "object";
            case ARRAY:
                return "array";
            case STRING:
                return "string";
            case NUMBER:
                return "number";
            case BOOLEAN:
                return "boolean";
            case NULL:
            default:
                return "null";
        }
    }
}
