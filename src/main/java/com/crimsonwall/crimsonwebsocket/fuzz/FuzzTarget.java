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

import com.crimsonwall.crimsonwebsocket.RegexGuard;
import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Names the field a fuzz run changes in a template frame.
 *
 * <p>A target picks a field by a JSON path or by a regular expression. Build one with
 * {@link #jsonPath(String)} or {@link #regex(String)}, then call {@link #apply(String, String)}
 * for each payload.
 */
public final class FuzzTarget {

    /** How a target locates the field to change. */
    public enum Mode {
        /** The field is named by a JSON path, such as {@code user.name}. */
        JSON_PATH,
        /** The field is the first match of a regular expression. */
        REGEX
    }

    private final Mode mode;
    private final String expression;
    private final Pattern pattern;

    private FuzzTarget(Mode mode, String expression, Pattern pattern) {
        this.mode = mode;
        this.expression = expression;
        this.pattern = pattern;
    }

    /**
     * Creates a target that locates a field by a JSON path.
     *
     * @param path the path, such as {@code items[0].id}
     * @return the target
     */
    public static FuzzTarget jsonPath(String path) {
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("jsonPath target must not be blank");
        }
        return new FuzzTarget(Mode.JSON_PATH, path, null);
    }

    /**
     * Creates a target that locates a field by a regular expression.
     *
     * @param pattern the regular expression; its first match is replaced
     * @return the target
     */
    public static FuzzTarget regex(String pattern) {
        if (pattern == null || pattern.isBlank()) {
            throw new IllegalArgumentException("regex target must not be blank");
        }
        try {
            return new FuzzTarget(Mode.REGEX, pattern, Pattern.compile(pattern));
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("regex target is not valid: " + e.getMessage(), e);
        }
    }

    /** Returns the targeting mode. */
    public Mode getMode() {
        return mode;
    }

    /** Returns the path or pattern text. */
    public String getExpression() {
        return expression;
    }

    /**
     * Applies one payload to a template and returns the changed frame text.
     *
     * @param template the template frame payload
     * @param payload the value to inject
     * @return the changed frame payload
     * @throws IllegalArgumentException when the target does not match the template
     */
    public String apply(String template, String payload) {
        if (mode == Mode.JSON_PATH) {
            try {
                // Use the same body that path discovery uses.
                String edited =
                        ProtocolDecoders.editJson(
                                template, body -> JsonPathTool.set(body, expression, payload));
                return edited != null
                        ? edited
                        : JsonPathTool.set(template, expression, payload);
            } catch (IllegalArgumentException directError) {
                String viaProtocol =
                        ProtocolDecoders.applyJsonPath(
                                template,
                                expression,
                                JsonPathTool.encodeValue(payload),
                                false);
                if (viaProtocol != null) {
                    return viaProtocol;
                }
                throw directError;
            }
        }
        Matcher guarded = RegexGuard.matcher(pattern, template, RegexGuard.DEFAULT_TIMEOUT_MS);
        if (!guarded.find()) {
            throw new IllegalArgumentException(
                    "regex target did not match the template: " + expression);
        }
        return guarded.replaceFirst(Matcher.quoteReplacement(payload));
    }
}
