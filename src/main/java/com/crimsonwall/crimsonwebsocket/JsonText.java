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

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A small JSON parser and span-based editor.
 *
 * <p>The parser keeps the exact source span of every value and object entry. Edits replace or
 * remove only the selected span, so every other value keeps its original spelling (for example
 * {@code 1.0}, large integers and strings that happen to look like JSON).
 */
public final class JsonText {

    /** JSON value kind. */
    public enum Kind {
        OBJECT,
        ARRAY,
        STRING,
        NUMBER,
        BOOLEAN,
        NULL
    }

    /** One member of an object. */
    public static final class Entry {
        private final String key;
        private final int keyStart;
        private final Node value;

        Entry(String key, int keyStart, Node value) {
            this.key = key;
            this.keyStart = keyStart;
            this.value = value;
        }

        public String getKey() {
            return key;
        }

        public int getKeyStart() {
            return keyStart;
        }

        public Node getValue() {
            return value;
        }
    }

    /** One parsed JSON value with its source span. */
    public static final class Node {
        private final Kind kind;
        private final int start;
        private final int end;
        // The whole source text. All nodes share it.
        private final String source;
        private final String stringValue;
        private final List<Entry> entries;
        private final List<Node> elements;

        Node(
                Kind kind,
                int start,
                int end,
                String source,
                String stringValue,
                List<Entry> entries,
                List<Node> elements) {
            this.kind = kind;
            this.start = start;
            this.end = end;
            this.source = source;
            this.stringValue = stringValue;
            this.entries = entries == null ? List.of() : entries;
            this.elements = elements == null ? List.of() : elements;
        }

        public Kind getKind() {
            return kind;
        }

        public int getStart() {
            return start;
        }

        public int getEnd() {
            return end;
        }

        public String getRaw() {
            return source.substring(start, end);
        }

        // The tests use this to make sure that nodes share one source text.
        String source() {
            return source;
        }

        public List<Entry> getEntries() {
            return entries;
        }

        public List<Node> getElements() {
            return elements;
        }

        public boolean isObject() {
            return kind == Kind.OBJECT;
        }

        public boolean isArray() {
            return kind == Kind.ARRAY;
        }

        public boolean isString() {
            return kind == Kind.STRING;
        }

        public boolean isNull() {
            return kind == Kind.NULL;
        }

        /** Returns a field of an object, or null when this is not an object or the key is absent. */
        public Node get(String key) {
            if (kind != Kind.OBJECT || key == null) {
                return null;
            }
            for (Entry entry : entries) {
                if (key.equals(entry.key)) {
                    return entry.value;
                }
            }
            return null;
        }

        /** Returns a field of an object, or null when absent. */
        public Entry entry(String key) {
            if (kind != Kind.OBJECT || key == null) {
                return null;
            }
            for (Entry entry : entries) {
                if (key.equals(entry.key)) {
                    return entry;
                }
            }
            return null;
        }
    }

    private static final Pattern PATH_TOKEN = Pattern.compile("([^.\\[\\]]+)|\\[(\\d+)]");

    /** Largest accepted JSON nesting depth. */
    public static final int MAX_DEPTH = 256;

    /** Largest accepted JSON input length. */
    public static final int MAX_LENGTH = 32_000_000;

    private JsonText() {}

    /**
     * Parses one JSON value and rejects trailing text.
     *
     * @param text JSON source
     * @return the root node
     * @throws IllegalArgumentException when the text is not valid JSON
     */
    public static Node parse(String text) {
        if (text == null) {
            throw new IllegalArgumentException("JSON text is null");
        }
        if (text.length() > MAX_LENGTH) {
            throw new IllegalArgumentException("JSON text is too large: " + text.length());
        }
        Parser parser = new Parser(text);
        Node root = parser.readValue();
        parser.skipWhitespace();
        if (!parser.atEnd()) {
            throw new IllegalArgumentException("unexpected text after JSON value at " + parser.pos);
        }
        return root;
    }

    /** Returns JSON text with two-space indentation, preserving scalar spelling. */
    public static String pretty(String json) {
        Node root = parse(json);
        StringBuilder out = new StringBuilder();
        prettyNode(root, out, 0);
        return out.toString();
    }

    private static void prettyNode(Node node, StringBuilder out, int indent) {
        if (node.isObject()) {
            if (node.getEntries().isEmpty()) {
                out.append("{}");
                return;
            }
            out.append("{\n");
            for (int i = 0; i < node.getEntries().size(); i++) {
                Entry entry = node.getEntries().get(i);
                indent(out, indent + 1);
                out.append(quote(entry.getKey())).append(": ");
                prettyNode(entry.getValue(), out, indent + 1);
                if (i < node.getEntries().size() - 1) {
                    out.append(',');
                }
                out.append('\n');
            }
            indent(out, indent);
            out.append('}');
        } else if (node.isArray()) {
            if (node.getElements().isEmpty()) {
                out.append("[]");
                return;
            }
            out.append("[\n");
            for (int i = 0; i < node.getElements().size(); i++) {
                indent(out, indent + 1);
                prettyNode(node.getElements().get(i), out, indent + 1);
                if (i < node.getElements().size() - 1) {
                    out.append(',');
                }
                out.append('\n');
            }
            indent(out, indent);
            out.append(']');
        } else {
            out.append(node.getRaw());
        }
    }

    private static void indent(StringBuilder out, int count) {
        for (int i = 0; i < count; i++) {
            out.append("  ");
        }
    }

    /**
     * Encodes a string as a JSON string literal.
     *
     * @param value text or null
     * @return the quoted JSON string
     */
    public static String quote(String value) {
        String text = value == null ? "" : value;
        StringBuilder out = new StringBuilder(text.length() + 2);
        out.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                case '\b':
                    out.append("\\b");
                    break;
                case '\f':
                    out.append("\\f");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                    break;
            }
        }
        out.append('"');
        return out.toString();
    }

    /**
     * Splits a dot and bracket path into keys and integer array indexes.
     *
     * @param path such as {@code items[0].name} or {@code items.0.name}
     * @return tokens, a String for a key or an Integer for a bracket index
     */
    public static List<Object> tokens(String path) {
        List<Object> out = new ArrayList<>();
        if (path == null) {
            return out;
        }
        Matcher matcher = PATH_TOKEN.matcher(path);
        while (matcher.find()) {
            if (matcher.group(1) != null) {
                out.add(matcher.group(1));
            } else {
                out.add(Integer.valueOf(matcher.group(2)));
            }
        }
        return out;
    }

    /**
     * Looks up a node by path. Dotted numeric parts also index arrays, so {@code items.0} and
     * {@code items[0]} both work.
     *
     * @param root root node
     * @param path path text
     * @return the node, or null when it does not exist
     */
    public static Node lookup(Node root, String path) {
        if (root == null) {
            return null;
        }
        List<Object> parts = tokens(path);
        Node current = root;
        for (Object part : parts) {
            if (current == null) {
                return null;
            }
            if (current.isObject()) {
                current = current.get(String.valueOf(part));
            } else if (current.isArray()) {
                Integer index = asIndex(part);
                if (index == null || index < 0 || index >= current.elements.size()) {
                    return null;
                }
                current = current.elements.get(index);
            } else {
                return null;
            }
        }
        return current;
    }

    /** Returns the scalar text of a node, or null for null and container nodes. */
    public static String scalarString(Node node) {
        if (node == null || node.isNull() || node.isObject() || node.isArray()) {
            return null;
        }
        if (node.isString()) {
            return node.stringValue;
        }
        return node.getRaw();
    }

    /** Returns a node as a string value, or null when absent. */
    public static String string(Node node) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isString()) {
            return node.stringValue;
        }
        return node.getRaw();
    }

    /** Returns a node as an integer, or null when absent or not a number. */
    public static Integer integer(Node node) {
        if (node == null || node.isNull()) {
            return null;
        }
        String text = node.isString() ? node.stringValue : node.getRaw();
        try {
            return Integer.valueOf(text.trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Returns a node as a boolean, or null when absent or not a boolean. */
    public static Boolean bool(Node node) {
        if (node == null || node.isNull()) {
            return null;
        }
        String text = node.isString() ? node.stringValue : node.getRaw();
        if ("true".equalsIgnoreCase(text)) {
            return Boolean.TRUE;
        }
        if ("false".equalsIgnoreCase(text)) {
            return Boolean.FALSE;
        }
        return null;
    }

    /**
     * Replaces one value at a path and returns the changed source text.
     *
     * @param json JSON source
     * @param path path to the value
     * @param encodedValue JSON text for the new value
     * @param createMissing true to create missing object fields along the path
     * @return the changed JSON text
     * @throws IllegalArgumentException when the path does not resolve and cannot be created
     */
    public static String set(String json, String path, String encodedValue, boolean createMissing) {
        Node root = parse(json);
        List<Object> parts = tokens(path);
        if (parts.isEmpty()) {
            throw new IllegalArgumentException("path must name at least one field: " + path);
        }
        String result = setAt(json, root, parts, 0, encodedValue, createMissing, path);
        if (result == null) {
            throw new IllegalArgumentException("path does not exist in the template: " + path);
        }
        return result;
    }

    private static String setAt(
            String text,
            Node current,
            List<Object> parts,
            int index,
            String encodedValue,
            boolean createMissing,
            String path) {
        Object token = parts.get(index);
        boolean last = index == parts.size() - 1;
        if (current.isObject()) {
            String key = String.valueOf(token);
            Entry entry = current.entry(key);
            if (entry == null) {
                if (!createMissing) {
                    return null;
                }
                String nested =
                        last ? encodedValue : buildNested(parts, index + 1, encodedValue);
                return insertIntoObject(text, current, key, nested);
            }
            if (last) {
                return replace(text, entry.value.start, entry.value.end, encodedValue);
            }
            String childResult =
                    setAt(text, entry.value, parts, index + 1, encodedValue, createMissing, path);
            if (childResult != null) {
                return childResult;
            }
            if (!createMissing) {
                return null;
            }
            // The existing child is a scalar. Replace it with an object holding the rest.
            String nested = buildNested(parts, index + 1, encodedValue);
            return replace(text, entry.value.start, entry.value.end, nested);
        }
        if (current.isArray()) {
            Integer arrayIndex = asIndex(token);
            if (arrayIndex == null || arrayIndex < 0 || arrayIndex >= current.elements.size()) {
                return null;
            }
            Node element = current.elements.get(arrayIndex);
            if (last) {
                return replace(text, element.start, element.end, encodedValue);
            }
            String childResult =
                    setAt(text, element, parts, index + 1, encodedValue, createMissing, path);
            if (childResult != null) {
                return childResult;
            }
            if (!createMissing) {
                return null;
            }
            Object next = parts.get(index + 1);
            if (next instanceof Integer) {
                return null;
            }
            String nested = buildNested(parts, index + 1, encodedValue);
            return replace(text, element.start, element.end, nested);
        }
        return null;
    }

    private static String buildNested(List<Object> parts, int from, String encodedValue) {
        String value = encodedValue;
        for (int i = parts.size() - 1; i >= from; i--) {
            Object token = parts.get(i);
            if (token instanceof Integer) {
                throw new IllegalArgumentException("cannot create an array item by index");
            }
            value = "{" + quote(String.valueOf(token)) + ":" + value + "}";
        }
        return value;
    }

    private static String insertIntoObject(String text, Node object, String key, String value) {
        int insertAt;
        String prefix;
        if (object.entries.isEmpty()) {
            insertAt = object.end - 1;
            prefix = "";
        } else {
            Entry lastEntry = object.entries.get(object.entries.size() - 1);
            insertAt = lastEntry.value.end;
            prefix = ",";
        }
        String property = prefix + quote(key) + ":" + value;
        return text.substring(0, insertAt) + property + text.substring(insertAt);
    }

    /**
     * Removes one object field or array item and returns the changed source text.
     *
     * @param json JSON source
     * @param path path to the field or item
     * @return the changed JSON text, or null when the path does not exist
     */
    public static String remove(String json, String path) {
        String text = json;
        Node root;
        try {
            root = parse(json);
        } catch (RuntimeException e) {
            return null;
        }
        List<Object> parts = tokens(path);
        if (parts.isEmpty()) {
            return null;
        }
        Node current = root;
        for (int i = 0; i < parts.size() - 1; i++) {
            Object token = parts.get(i);
            if (current.isObject()) {
                current = current.get(String.valueOf(token));
            } else if (current.isArray()) {
                Integer idx = asIndex(token);
                current =
                        idx == null || idx < 0 || idx >= current.elements.size()
                                ? null
                                : current.elements.get(idx);
            } else {
                current = null;
            }
            if (current == null) {
                return null;
            }
        }
        Object last = parts.get(parts.size() - 1);
        if (current.isObject()) {
            String key = String.valueOf(last);
            int idx = -1;
            for (int i = 0; i < current.entries.size(); i++) {
                if (key.equals(current.entries.get(i).key)) {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) {
                return null;
            }
            Entry entry = current.entries.get(idx);
            int start;
            int end;
            if (idx > 0) {
                Entry previous = current.entries.get(idx - 1);
                int comma = findComma(text, previous.value.end, entry.keyStart);
                start = comma >= 0 ? comma : entry.keyStart;
                end = entry.value.end;
            } else if (current.entries.size() > 1) {
                Entry next = current.entries.get(1);
                start = entry.keyStart;
                // Include the comma after the removed property but leave the next key.
                int comma = findComma(text, entry.value.end, next.keyStart);
                end = comma >= 0 ? comma + 1 : next.keyStart;
            } else {
                start = entry.keyStart;
                end = entry.value.end;
            }
            return removeRange(text, start, end);
        }
        if (current.isArray()) {
            Integer idx = asIndex(last);
            if (idx == null || idx < 0 || idx >= current.elements.size()) {
                return null;
            }
            Node element = current.elements.get(idx);
            int start;
            int end;
            if (idx > 0) {
                Node previous = current.elements.get(idx - 1);
                int comma = findComma(text, previous.end, element.start);
                start = comma >= 0 ? comma : element.start;
                end = element.end;
            } else if (current.elements.size() > 1) {
                Node next = current.elements.get(1);
                start = element.start;
                int comma = findComma(text, element.end, next.start);
                end = comma >= 0 ? comma + 1 : next.start;
            } else {
                start = element.start;
                end = element.end;
            }
            return removeRange(text, start, end);
        }
        return null;
    }

    private static String removeRange(String text, int start, int end) {
        int from = Math.max(0, start);
        int to = Math.min(text.length(), end);
        if (from >= to) {
            return text;
        }
        return text.substring(0, from) + text.substring(to);
    }

    private static int findComma(String text, int from, int to) {
        int limit = Math.min(to, text.length());
        for (int i = Math.max(0, from); i < limit; i++) {
            if (text.charAt(i) == ',') {
                return i;
            }
        }
        return -1;
    }

    private static String replace(String text, int start, int end, String value) {
        return text.substring(0, start) + value + text.substring(end);
    }

    private static Integer asIndex(Object token) {
        if (token instanceof Integer integer) {
            return integer;
        }
        String text = String.valueOf(token);
        if (text.matches("\\d+")) {
            try {
                return Integer.valueOf(text);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static final class Parser {
        private final String text;
        private int pos;
        private int depth;

        Parser(String text) {
            this.text = text;
        }

        boolean atEnd() {
            return pos >= text.length();
        }

        void skipWhitespace() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Node readValue() {
            skipWhitespace();
            if (pos >= text.length()) {
                throw error("unexpected end of JSON");
            }
            char c = text.charAt(pos);
            switch (c) {
                case '{':
                    enter();
                    try {
                        return readObject();
                    } finally {
                        depth--;
                    }
                case '[':
                    enter();
                    try {
                        return readArray();
                    } finally {
                        depth--;
                    }
                case '"':
                    return readStringNode();
                case 't':
                    return readLiteral("true", Kind.BOOLEAN);
                case 'f':
                    return readLiteral("false", Kind.BOOLEAN);
                case 'n':
                    return readLiteral("null", Kind.NULL);
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return readNumber();
                    }
                    throw error("unexpected character '" + c + "'");
            }
        }

        private void enter() {
            depth++;
            if (depth > MAX_DEPTH) {
                throw error("JSON nesting is deeper than " + MAX_DEPTH);
            }
        }

        private Node readObject() {
            int start = pos;
            pos++;
            List<Entry> entries = new ArrayList<>();
            skipWhitespace();
            if (pos < text.length() && text.charAt(pos) == '}') {
                pos++;
                return new Node(
                        Kind.OBJECT, start, pos, text, null, entries, null);
            }
            while (true) {
                skipWhitespace();
                if (pos >= text.length() || text.charAt(pos) != '"') {
                    throw error("object key must be a string");
                }
                int keyStart = pos;
                String key = readStringValue();
                skipWhitespace();
                if (pos >= text.length() || text.charAt(pos) != ':') {
                    throw error("expected ':' after object key");
                }
                pos++;
                Node value = readValue();
                entries.add(new Entry(key, keyStart, value));
                skipWhitespace();
                if (pos >= text.length()) {
                    throw error("unterminated object");
                }
                char c = text.charAt(pos);
                if (c == ',') {
                    pos++;
                    skipWhitespace();
                    if (pos < text.length() && text.charAt(pos) == '}') {
                        throw error("trailing comma in object");
                    }
                    continue;
                }
                if (c == '}') {
                    pos++;
                    return new Node(
                            Kind.OBJECT,
                            start,
                            pos,
                            text,
                            null,
                            entries,
                            null);
                }
                throw error("expected ',' or '}' in object");
            }
        }

        private Node readArray() {
            int start = pos;
            pos++;
            List<Node> elements = new ArrayList<>();
            skipWhitespace();
            if (pos < text.length() && text.charAt(pos) == ']') {
                pos++;
                return new Node(
                        Kind.ARRAY, start, pos, text, null, null, elements);
            }
            while (true) {
                Node value = readValue();
                elements.add(value);
                skipWhitespace();
                if (pos >= text.length()) {
                    throw error("unterminated array");
                }
                char c = text.charAt(pos);
                if (c == ',') {
                    pos++;
                    skipWhitespace();
                    if (pos < text.length() && text.charAt(pos) == ']') {
                        throw error("trailing comma in array");
                    }
                    continue;
                }
                if (c == ']') {
                    pos++;
                    return new Node(
                            Kind.ARRAY,
                            start,
                            pos,
                            text,
                            null,
                            null,
                            elements);
                }
                throw error("expected ',' or ']' in array");
            }
        }

        private Node readStringNode() {
            int start = pos;
            String value = readStringValue();
            return new Node(
                    Kind.STRING, start, pos, text, value, null, null);
        }

        private String readStringValue() {
            if (pos >= text.length() || text.charAt(pos) != '"') {
                throw error("expected string");
            }
            pos++;
            StringBuilder out = new StringBuilder();
            while (pos < text.length()) {
                char c = text.charAt(pos++);
                if (c == '"') {
                    return out.toString();
                }
                if (c == '\\') {
                    if (pos >= text.length()) {
                        throw error("unterminated escape");
                    }
                    char esc = text.charAt(pos++);
                    switch (esc) {
                        case '"':
                            out.append('"');
                            break;
                        case '\\':
                            out.append('\\');
                            break;
                        case '/':
                            out.append('/');
                            break;
                        case 'b':
                            out.append('\b');
                            break;
                        case 'f':
                            out.append('\f');
                            break;
                        case 'n':
                            out.append('\n');
                            break;
                        case 'r':
                            out.append('\r');
                            break;
                        case 't':
                            out.append('\t');
                            break;
                        case 'u':
                            if (pos + 4 > text.length()) {
                                throw error("bad unicode escape");
                            }
                            String hex = text.substring(pos, pos + 4);
                            try {
                                out.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                throw error("bad unicode escape");
                            }
                            pos += 4;
                            break;
                        default:
                            throw error("bad escape \\" + esc);
                    }
                } else if (c < 0x20) {
                    throw error("control character in string");
                } else {
                    out.append(c);
                }
            }
            throw error("unterminated string");
        }

        private Node readLiteral(String literal, Kind kind) {
            int start = pos;
            if (!text.startsWith(literal, pos)) {
                throw error("expected " + literal);
            }
            pos += literal.length();
            return new Node(
                    kind, start, pos, text, null, null, null);
        }

        private Node readNumber() {
            int start = pos;
            if (text.charAt(pos) == '-') {
                pos++;
            }
            if (pos >= text.length()) {
                throw error("bad number");
            }
            if (text.charAt(pos) == '0') {
                pos++;
            } else if (text.charAt(pos) >= '1' && text.charAt(pos) <= '9') {
                while (pos < text.length()
                        && text.charAt(pos) >= '0'
                        && text.charAt(pos) <= '9') {
                    pos++;
                }
            } else {
                throw error("bad number");
            }
            if (pos < text.length() && text.charAt(pos) == '.') {
                pos++;
                int digits = pos;
                while (pos < text.length()
                        && text.charAt(pos) >= '0'
                        && text.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == digits) {
                    throw error("bad number fraction");
                }
            }
            if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
                pos++;
                if (pos < text.length()
                        && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) {
                    pos++;
                }
                int digits = pos;
                while (pos < text.length()
                        && text.charAt(pos) >= '0'
                        && text.charAt(pos) <= '9') {
                    pos++;
                }
                if (pos == digits) {
                    throw error("bad number exponent");
                }
            }
            return new Node(
                    Kind.NUMBER, start, pos, text, null, null, null);
        }

        private IllegalArgumentException error(String message) {
            return new IllegalArgumentException(message + " at " + pos);
        }
    }

    /**
     * Duplicates one object field, keeping the original key and value text. The duplicate is
     * inserted just before the parent object's closing brace. Duplicate keys are valid JSON
     * syntax and exercise parser differences between clients and servers.
     *
     * @param json JSON source
     * @param path path to the field to duplicate
     * @return changed JSON text, or null when the path is not an object field
     */
    public static String duplicate(String json, String path) {
        if (json == null) {
            return null;
        }
        Node root;
        try {
            root = parse(json);
        } catch (RuntimeException e) {
            return null;
        }
        List<Object> parts = tokens(path);
        if (parts.isEmpty()) {
            return null;
        }
        Node parent = root;
        for (int i = 0; i < parts.size() - 1; i++) {
            Object token = parts.get(i);
            if (parent == null) {
                return null;
            }
            if (parent.isObject()) {
                parent = parent.get(String.valueOf(token));
            } else if (parent.isArray()) {
                Integer index = asIndex(token);
                parent =
                        index == null || index < 0 || index >= parent.elements.size()
                                ? null
                                : parent.elements.get(index);
            } else {
                return null;
            }
        }
        if (parent == null || !parent.isObject()) {
            return null;
        }
        Object last = parts.get(parts.size() - 1);
        if (!(last instanceof String key)) {
            return null;
        }
        Entry entry = parent.entry(key);
        if (entry == null) {
            return null;
        }
        int insertAt = parent.end - 1;
        String member = quote(entry.getKey()) + ":" + entry.getValue().getRaw();
        String prefix = parent.entries.isEmpty() ? "" : ",";
        return json.substring(0, insertAt) + prefix + member + json.substring(insertAt);
    }
}
