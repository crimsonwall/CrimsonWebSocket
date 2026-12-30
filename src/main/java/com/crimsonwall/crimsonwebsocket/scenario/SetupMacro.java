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
package com.crimsonwall.crimsonwebsocket.scenario;

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.RegexGuard;
import com.crimsonwall.crimsonwebsocket.active.ActiveSession;
import com.crimsonwall.crimsonwebsocket.active.Reply;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Ordered setup frames run after a WebSocket handshake.
 *
 * <p>A step sends one frame. It may extract values from the reply with a regular expression or a
 * {@code $.path} JSON path, so later frames and the fuzz template can use {@code ${name}}.
 */
public final class SetupMacro {

    /** One setup frame and its optional extractions. */
    public static final class Step {
        private final String frame;
        private final Map<String, String> extract;

        Step(String frame, Map<String, String> extract) {
            this.frame = frame == null ? "" : frame;
            this.extract = new LinkedHashMap<>(extract == null ? Map.of() : extract);
        }

        public String getFrame() {
            return frame;
        }

        public Map<String, String> getExtract() {
            return new LinkedHashMap<>(extract);
        }
    }

    private final List<Step> steps;
    private final String sourceJson;

    private SetupMacro(List<Step> steps, String sourceJson) {
        this.steps = List.copyOf(steps);
        this.sourceJson = sourceJson;
    }

    /** Returns an empty macro. */
    public static SetupMacro empty() {
        return new SetupMacro(List.of(), "[]");
    }

    /**
     * Parses a macro from a JSON array.
     *
     * <p>An item may be a frame string, or an object with {@code frame} and optional
     * {@code extract} (a map from variable name to a regex or {@code $.json.path}).
     *
     * @param json macro JSON; null or blank means an empty macro
     * @return the macro
     * @throws IllegalArgumentException when the JSON is not a valid macro
     */
    public static SetupMacro fromJson(String json) {
        if (json == null || json.isBlank()) {
            return empty();
        }
        JsonText.Node root;
        try {
            root = JsonText.parse(json);
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("setupFrames must be a JSON array", e);
        }
        if (!root.isArray()) {
            throw new IllegalArgumentException("setupFrames must be a JSON array");
        }
        List<Step> steps = new ArrayList<>();
        for (JsonText.Node item : root.getElements()) {
            if (item.isString()) {
                steps.add(new Step(JsonText.string(item), Map.of()));
                continue;
            }
            if (!item.isObject()) {
                throw new IllegalArgumentException(
                        "each setup frame must be a string or an object");
            }
            String frame = JsonText.string(item.get("frame"));
            if (frame == null) {
                throw new IllegalArgumentException("setup frame object needs a frame string");
            }
            Map<String, String> extract = new LinkedHashMap<>();
            JsonText.Node extractNode = item.get("extract");
            if (extractNode != null && !extractNode.isNull()) {
                if (!extractNode.isObject()) {
                    throw new IllegalArgumentException("setup frame extract must be an object");
                }
                for (JsonText.Entry entry : extractNode.getEntries()) {
                    String expression = JsonText.scalarString(entry.getValue());
                    if (expression == null || expression.isBlank()) {
                        throw new IllegalArgumentException(
                                "setup extract " + entry.getKey() + " must be a string");
                    }
                    extract.put(entry.getKey(), expression);
                }
            }
            steps.add(new Step(frame, extract));
        }
        return new SetupMacro(steps, root.getRaw());
    }

    public boolean isEmpty() {
        return steps.isEmpty();
    }

    public List<Step> getSteps() {
        return steps;
    }

    public String toJson() {
        return sourceJson;
    }

    /**
     * Runs the setup frames on an open session and returns extracted variables.
     *
     * @param session open session
     * @param timeout time to wait for each reply
     * @return variables extracted so far
     */
    public Map<String, String> execute(ActiveSession session, Duration timeout) {
        Map<String, String> variables = new LinkedHashMap<>();
        if (session == null) {
            return variables;
        }
        for (Step step : steps) {
            if (!session.isOpen()) {
                break;
            }
            String frame = applyVariables(step.frame, variables);
            Reply reply = session.sendTextAndWait(frame, timeout);
            String text = reply.getText();
            if (text == null) {
                continue;
            }
            for (Map.Entry<String, String> entry : step.extract.entrySet()) {
                String value = extractValue(text, entry.getValue());
                if (value != null) {
                    variables.put(entry.getKey(), value);
                }
            }
        }
        return variables;
    }

    /** Replaces {@code ${name}} placeholders in a frame with extracted values. */
    public static String applyVariables(String template, Map<String, String> variables) {
        if (template == null) {
            return null;
        }
        if (variables == null || variables.isEmpty()) {
            return template;
        }
        String out = template;
        for (Map.Entry<String, String> entry : variables.entrySet()) {
            if (entry.getKey() == null || entry.getValue() == null) {
                continue;
            }
            out = out.replace("${" + entry.getKey() + "}", entry.getValue());
        }
        return out;
    }

    private static String extractValue(String text, String expression) {
        if (expression.startsWith("$.")) {
            try {
                JsonText.Node root = JsonText.parse(text.trim());
                return JsonText.scalarString(
                        JsonText.lookup(root, expression.substring(2)));
            } catch (RuntimeException e) {
                return null;
            }
        }
        try {
            Pattern pattern = Pattern.compile(expression);
            Matcher matcher = RegexGuard.matcher(pattern, text, RegexGuard.DEFAULT_TIMEOUT_MS);
            if (!matcher.find()) {
                return null;
            }
            if (matcher.groupCount() >= 1) {
                return matcher.group(1);
            }
            return matcher.group();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
