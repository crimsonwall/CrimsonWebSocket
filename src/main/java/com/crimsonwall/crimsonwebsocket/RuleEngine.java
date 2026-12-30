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

import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Applies data-driven mutation rules to frames. */
public final class RuleEngine {

    /** Result of applying the rules to one payload. */
    public static final class Applied {

        private final String payload;
        private final boolean changed;
        private final List<String> errors;

        /**
         * Creates a result.
         *
         * @param payload payload after the rules
         * @param changed true when at least one rule changed the payload
         */
        public Applied(String payload, boolean changed) {
            this(payload, changed, List.of());
        }

        /**
         * Creates a result with rule errors.
         *
         * @param payload payload after the rules
         * @param changed true when at least one rule changed the payload
         * @param errors error messages from rules that failed
         */
        public Applied(String payload, boolean changed, List<String> errors) {
            this.payload = payload;
            this.changed = changed;
            this.errors = errors == null ? List.of() : List.copyOf(errors);
        }

        public String getPayload() {
            return payload;
        }

        public boolean isChanged() {
            return changed;
        }

        public List<String> getErrors() {
            return errors;
        }

        public String getErrorText() {
            return String.join("; ", errors);
        }
    }

    /** Runtime status of one rule. */
    public static final class RuleStatus {
        private final String id;
        private final int seen;
        private final int failures;
        private final String lastError;

        RuleStatus(String id, int seen, int failures, String lastError) {
            this.id = id;
            this.seen = seen;
            this.failures = failures;
            this.lastError = lastError == null ? "" : lastError;
        }

        public String getId() {
            return id;
        }

        public int getSeen() {
            return seen;
        }

        public int getFailures() {
            return failures;
        }

        public String getLastError() {
            return lastError;
        }
    }

    private static final int MAX_MUTATED_CHARS = 8_000_000;

    private static final class Rule {

        private final String id;
        private final String direction;
        private final Integer opcode;
        private final Integer channelId;
        private final String jsonField;
        private final String jsonValue;
        private final boolean matchJsonValue;
        private final Pattern regex;
        private final int maxMatches;
        private final String actionType;
        private final String path;
        private final String value;
        private final String encodedValue;
        private final Pattern replacementPattern;
        private final String replacement;
        private final String sourceJson;
        private final java.util.concurrent.atomic.AtomicInteger seen =
                new java.util.concurrent.atomic.AtomicInteger();
        private final java.util.concurrent.atomic.AtomicInteger failures =
                new java.util.concurrent.atomic.AtomicInteger();
        private volatile String lastError = "";

        Rule(JsonText.Node source, int index) {
            if (!source.isObject()) {
                throw new IllegalArgumentException("rule " + index + " is not a JSON object");
            }
            this.sourceJson = source.getRaw();
            String displayId = JsonText.string(source.get("id"));
            this.id = displayId == null ? "" : displayId;
            String label = this.id.isBlank() ? "#" + index : this.id;
            JsonText.Node match = source.get("match");
            if (match != null && !match.isNull() && !match.isObject()) {
                throw new IllegalArgumentException("rule " + label + " match must be an object");
            }
            JsonText.Node action = source.get("action");
            if (action != null && !action.isNull() && !action.isObject()) {
                throw new IllegalArgumentException("rule " + label + " action must be an object");
            }
            this.direction = optionalString(match, "direction", label, "match.direction");
            this.opcode = optionalInteger(match, "opcode", label, "match.opcode");
            this.channelId = optionalInteger(match, "channelId", label, "match.channelId");
            this.jsonField = optionalString(match, "jsonField", label, "match.jsonField");
            JsonText.Node valueNode = match == null ? null : match.get("jsonValue");
            this.matchJsonValue = valueNode != null && !valueNode.isNull();
            this.jsonValue =
                    valueNode == null || valueNode.isNull() ? "" : JsonText.scalarString(valueNode);
            String regexText = optionalString(match, "regex", label, "match.regex");
            this.regex = compile("rule " + label + " match regex", regexText);
            Integer count = optionalInteger(match, "count", label, "match.count");
            this.maxMatches = count == null ? 0 : count;
            String type = optionalString(action, "type", label, "action.type");
            if (type.isEmpty()) {
                throw new IllegalArgumentException("rule " + label + " has unknown action type: ");
            }
            this.actionType = type;
            if (!isKnownAction(this.actionType)) {
                throw new IllegalArgumentException(
                        "rule " + label + " has unknown action type: " + actionType);
            }
            this.path = optionalString(action, "path", label, "action.path");
            this.value = optionalString(action, "value", label, "action.value");
            boolean rawJson = optionalBoolean(action, "rawJson", label, "action.rawJson");
            if (rawJson) {
                String literal = this.value.trim();
                try {
                    JsonText.parse(literal);
                } catch (RuntimeException e) {
                    throw new IllegalArgumentException(
                            "rule " + label + " rawJson value is not valid JSON: " + value, e);
                }
                this.encodedValue = literal;
            } else {
                this.encodedValue = JsonText.quote(this.value);
            }
            String patternText = optionalString(action, "pattern", label, "action.pattern");
            this.replacementPattern = compile("rule " + label + " action pattern", patternText);
            this.replacement = optionalString(action, "replacement", label, "action.replacement");
            if (replacementPattern != null && !replacement.isEmpty()) {
                validateReplacement(label, replacementPattern, replacement);
            }
        }

        private static String optionalString(
                JsonText.Node object, String key, String label, String field) {
            if (object == null) {
                return "";
            }
            JsonText.Node node = object.get(key);
            if (node == null || node.isNull()) {
                return "";
            }
            String text = JsonText.string(node);
            if (text == null) {
                throw new IllegalArgumentException(
                        "rule " + label + " " + field + " must be a string");
            }
            return text;
        }

        private static Integer optionalInteger(
                JsonText.Node object, String key, String label, String field) {
            if (object == null) {
                return null;
            }
            JsonText.Node node = object.get(key);
            if (node == null || node.isNull()) {
                return null;
            }
            Integer value = JsonText.integer(node);
            if (value == null) {
                throw new IllegalArgumentException(
                        "rule " + label + " " + field + " must be a number");
            }
            return value;
        }

        private static boolean optionalBoolean(
                JsonText.Node object, String key, String label, String field) {
            if (object == null) {
                return false;
            }
            JsonText.Node node = object.get(key);
            if (node == null || node.isNull()) {
                return false;
            }
            Boolean value = JsonText.bool(node);
            if (value == null) {
                throw new IllegalArgumentException(
                        "rule " + label + " " + field + " must be true or false");
            }
            return value;
        }

        private static boolean isKnownAction(String type) {
            return "setJson".equals(type)
                    || "removeJson".equals(type)
                    || "regexReplace".equals(type)
                    || "prefix".equals(type)
                    || "append".equals(type)
                    || "drop".equals(type);
        }

        private static Pattern compile(String label, String text) {
            if (text.isEmpty()) {
                return null;
            }
            try {
                return Pattern.compile(text);
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException(label + " is not valid: " + e.getMessage(), e);
            }
        }

        /**
         * Checks that every group reference in a replacement exists. Java throws when
         * {@code replaceAll} runs, which would otherwise lose the frame or the whole rule list.
         */
        private static void validateReplacement(String label, Pattern pattern, String text) {
            int groups = pattern.matcher("").groupCount();
            java.util.Set<String> named = new java.util.HashSet<>();
            Matcher namedMatcher =
                    Pattern.compile("\\(\\?<([A-Za-z][A-Za-z0-9]*)>").matcher(pattern.pattern());
            while (namedMatcher.find()) {
                named.add(namedMatcher.group(1));
            }
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                if (c == '\\') {
                    if (i + 1 >= text.length()) {
                        throw new IllegalArgumentException(
                                "rule " + label + " action replacement ends with a backslash");
                    }
                    i++;
                    continue;
                }
                if (c != '$') {
                    continue;
                }
                if (i + 1 >= text.length()) {
                    throw new IllegalArgumentException(
                            "rule " + label + " action replacement has a dangling $");
                }
                char next = text.charAt(i + 1);
                if (next == '{') {
                    int close = text.indexOf('}', i + 2);
                    if (close < 0) {
                        throw new IllegalArgumentException(
                                "rule " + label + " action replacement has an unclosed ${...}");
                    }
                    String name = text.substring(i + 2, close);
                    if (!named.contains(name)) {
                        throw new IllegalArgumentException(
                                "rule " + label + " action replacement refers to missing group ${"
                                        + name + "}");
                    }
                    i = close;
                    continue;
                }
                if (next >= '0' && next <= '9') {
                    int end = i + 1;
                    while (end < text.length()
                            && text.charAt(end) >= '0'
                            && text.charAt(end) <= '9') {
                        end++;
                    }
                    int group;
                    try {
                        group = Integer.parseInt(text.substring(i + 1, end));
                    } catch (NumberFormatException e) {
                        throw new IllegalArgumentException(
                                "rule " + label + " action replacement has a bad group reference",
                                e);
                    }
                    if (group > groups) {
                        throw new IllegalArgumentException(
                                "rule " + label + " action replacement refers to missing group $"
                                        + group);
                    }
                    i = end - 1;
                    continue;
                }
                throw new IllegalArgumentException(
                        "rule " + label + " action replacement has an invalid $ reference");
            }
        }

        boolean exhausted() {
            return maxMatches > 0 && seen.get() >= maxMatches;
        }

        boolean matches(String frameDirection, int frameOpcode, int frameChannel, String payload) {
            if (!direction.isEmpty() && !direction.equalsIgnoreCase(frameDirection)) {
                return false;
            }
            if (opcode != null) {
                if (opcode != frameOpcode) {
                    return false;
                }
            } else if (isControlOpcode(frameOpcode)) {
                // A rule that names no opcode changes data frames only, never ping/pong/close.
                return false;
            }
            if (channelId != null && channelId != frameChannel) {
                return false;
            }
            if (regex != null && !RegexGuard.find(regex, payload, RegexGuard.DEFAULT_TIMEOUT_MS)) {
                return false;
            }
            if (!jsonField.isEmpty()) {
                try {
                    String body = ProtocolDecoders.jsonPayload(payload);
                    JsonText.Node root = JsonText.parse(body == null ? payload : body);
                    JsonText.Node node = JsonText.lookup(root, jsonField);
                    if (node == null) {
                        return false;
                    }
                    if (matchJsonValue) {
                        String found = JsonText.scalarString(node);
                        if (found == null || !jsonValue.equals(found)) {
                            return false;
                        }
                    }
                } catch (RuntimeException e) {
                    return false;
                }
            }
            return true;
        }

        private static boolean isControlOpcode(int opcode) {
            return opcode >= 8;
        }

        String apply(String payload) {
            switch (actionType) {
                case "setJson":
                    return setJson(payload);
                case "removeJson":
                    return removeJson(payload);
                case "regexReplace":
                    if (replacementPattern == null) {
                        return null;
                    }
                    return RegexGuard.replaceAll(
                            replacementPattern, payload, replacement);
                case "prefix":
                    return value + payload;
                case "append":
                    return payload + value;
                default:
                    return null;
            }
        }

        private String setJson(String payload) {
            if (path.isEmpty()) {
                return null;
            }
            try {
                String body = ProtocolDecoders.jsonPayload(payload);
                String source = body == null ? payload : body.trim();
                String mutated = JsonText.set(source, path, encodedValue, true);
                if (body != null && ProtocolDecoders.isKnownProtocol(payload)) {
                    return ProtocolDecoders.applyJsonBody(payload, mutated);
                }
                return mutated;
            } catch (RuntimeException | StackOverflowError e) {
                return null;
            }
        }

        private String removeJson(String payload) {
            if (path.isEmpty()) {
                return null;
            }
            try {
                String body = ProtocolDecoders.jsonPayload(payload);
                String source = body == null ? payload : body.trim();
                String mutated = JsonText.remove(source, path);
                if (mutated == null) {
                    return null;
                }
                if (body != null && ProtocolDecoders.isKnownProtocol(payload)) {
                    return ProtocolDecoders.applyJsonBody(payload, mutated);
                }
                return mutated;
            } catch (RuntimeException | StackOverflowError e) {
                return null;
            }
        }

        String describe() {
            return id;
        }
    }

    private volatile List<Rule> rules = List.of();

    /**
     * Replaces the rules from a JSON array.
     *
     * @param json JSON array of rule objects
     * @return the number of rules loaded
     * @throws IllegalArgumentException when the JSON is not an array of objects
     */
    public int setFromJson(String json) {
        JsonText.Node array;
        try {
            array = JsonText.parse(json);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("rules must be a JSON array", e);
        }
        if (!array.isArray()) {
            throw new IllegalArgumentException("rules must be a JSON array");
        }
        List<Rule> next = new ArrayList<>();
        List<JsonText.Node> elements = array.getElements();
        for (int i = 0; i < elements.size(); i++) {
            JsonText.Node element = elements.get(i);
            try {
                next.add(new Rule(element, i));
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (RuntimeException e) {
                throw new IllegalArgumentException(
                        "rule " + i + " is not a valid rule: " + e.getMessage(), e);
            }
        }
        // Publish the whole list in one write so a concurrent frame sees old or new rules only.
        this.rules = List.copyOf(next);
        return this.rules.size();
    }

    /** Returns the rules as a JSON array string. */
    public String toJson() {
        StringBuilder out = new StringBuilder("[");
        List<Rule> snapshot = rules;
        for (int i = 0; i < snapshot.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            out.append(snapshot.get(i).sourceJson);
        }
        out.append(']');
        return out.toString();
    }

    /** Returns the number of rules. */
    public int size() {
        return rules.size();
    }

    /** Returns runtime hit and error counts for each rule. */
    public List<RuleStatus> status() {
        List<RuleStatus> out = new ArrayList<>();
        for (Rule rule : rules) {
            out.add(
                    new RuleStatus(
                            rule.describe(),
                            rule.seen.get(),
                            rule.failures.get(),
                            rule.lastError));
        }
        return out;
    }

    /** Removes all rules. */
    public void clear() {
        rules = List.of();
    }

    /**
     * Returns true when a drop rule matches the frame. This is evaluated by the ZAP observer
     * before the frame is forwarded, because the sender listener cannot drop a frame.
     *
     * @param payload frame payload
     * @param channelId frame channel
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode frame opcode
     * @return true when a drop rule matches
     */
    public boolean shouldDrop(String payload, int channelId, String direction, int opcode) {
        List<Rule> snapshot = rules;
        for (Rule rule : snapshot) {
            if (!"drop".equals(rule.actionType) || rule.exhausted()) {
                continue;
            }
            try {
                if (rule.matches(direction, opcode, channelId, payload)) {
                    rule.seen.incrementAndGet();
                    return true;
                }
            } catch (RuntimeException | StackOverflowError e) {
                rule.failures.incrementAndGet();
                rule.lastError =
                        rule.describe()
                                + ": "
                                + (e.getMessage() == null
                                        ? e.getClass().getSimpleName()
                                        : e.getMessage());
            }
        }
        return false;
    }

    /**
     * Applies every matching rule to a payload.
     *
     * @param payload input payload
     * @param channelId frame channel
     * @param direction {@code c2s} or {@code s2c}
     * @param opcode frame opcode
     * @return the final payload and whether any rule changed it
     */
    public Applied apply(String payload, int channelId, String direction, int opcode) {
        String current = payload;
        boolean changed = false;
        List<String> errors = new ArrayList<>();
        List<Rule> snapshot = rules;
        for (Rule rule : snapshot) {
            try {
                if (rule.exhausted() || "drop".equals(rule.actionType)) {
                    continue;
                }
                if (!rule.matches(direction, opcode, channelId, current)) {
                    continue;
                }
                String next = rule.apply(current);
                if (next != null && next.length() > MAX_MUTATED_CHARS) {
                    throw new IllegalStateException(
                            "rule output is larger than " + MAX_MUTATED_CHARS + " characters");
                }
                if (next != null && !next.equals(current)) {
                    current = next;
                    changed = true;
                    rule.seen.incrementAndGet();
                }
            } catch (RuntimeException | StackOverflowError e) {
                String message =
                        rule.describe()
                                + ": "
                                + (e.getMessage() == null
                                        ? e.getClass().getSimpleName()
                                        : e.getMessage());
                rule.failures.incrementAndGet();
                rule.lastError = message;
                errors.add(message);
            }
        }
        return new Applied(current, changed, errors);
    }
}
