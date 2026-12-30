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
import com.crimsonwall.crimsonwebsocket.active.Reply;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Decides the signals for one fuzz payload by comparing its reply to baseline replies.
 *
 * <p>Reflection, known error strings that the baseline does not contain, early close, no reply,
 * a confirmed timing delta and a structural difference can all be reported together. Parts of
 * the baseline reply that change between baseline samples, such as a counter, are masked before
 * the structural comparison.
 */
public final class ResponseOracle {

    private static final int MIN_REFLECTED_LENGTH = 4;

    private final List<String> errorStrings;
    private final long timingThresholdMs;

    /**
     * Creates an oracle from profile settings.
     *
     * @param oracle the oracle settings from a {@link Profile}
     */
    public ResponseOracle(Profile.OracleSettings oracle) {
        this.errorStrings = oracle.getErrorStrings();
        this.timingThresholdMs = oracle.getTimingThresholdMs();
    }

    /**
     * Decides a primary verdict for one payload reply.
     *
     * @param payload the payload that produced this reply
     * @param baseline the reply to the unmodified template
     * @param reply the reply to the payload
     * @return the primary verdict, with {@link FuzzVerdict#NONE} when nothing of note was seen
     */
    public FuzzVerdict evaluate(String payload, Reply baseline, Reply reply) {
        return primary(evaluateSignals(payload, List.of(baseline), reply));
    }

    /** A short payload or a JSON literal appears in replies by chance. */
    private static boolean isDistinctPayload(String payload) {
        return payload.length() >= MIN_REFLECTED_LENGTH
                && !payload.matches("(?i)true|false|null|-?[0-9.eE+-]+|\\[\\s*]|\\{\\s*}");
    }

    /**
     * Returns every signal seen for one payload reply.
     *
     * @param payload the payload that produced this reply
     * @param baseline the baseline reply
     * @param reply the reply to the payload
     * @return the set of signals, or a set holding {@link FuzzVerdict#NONE}
     */
    public Set<FuzzVerdict> evaluateSignals(String payload, Reply baseline, Reply reply) {
        return evaluateSignals(payload, List.of(baseline), reply);
    }

    /**
     * Returns every signal seen for one payload reply against several baseline samples.
     *
     * @param payload the payload that produced this reply
     * @param baselines the baseline samples
     * @param reply the reply to the payload
     * @return the set of signals, or a set holding {@link FuzzVerdict#NONE}
     */
    public Set<FuzzVerdict> evaluateSignals(
            String payload, List<Reply> baselines, Reply reply) {
        List<Reply> samples = new ArrayList<>();
        if (baselines != null) {
            for (Reply sample : baselines) {
                if (sample != null) {
                    samples.add(sample);
                }
            }
        }
        Reply baseline = medianSample(samples);
        if (baseline == null || reply == null) {
            return Set.of(FuzzVerdict.NONE);
        }
        Set<FuzzVerdict> signals = new LinkedHashSet<>();
        String replyText = reply.getText();
        if (replyText != null
                && payload != null
                && isDistinctPayload(payload)
                && containsText(replyText, payload, true)
                && !anyContains(samples, payload, true)) {
            signals.add(FuzzVerdict.REFLECTED);
        }
        if (replyText != null) {
            String lowerReply = replyText.toLowerCase(Locale.ROOT);
            for (String marker : errorStrings) {
                if (marker == null || marker.isBlank()) {
                    continue;
                }
                String lowerMarker = marker.toLowerCase(Locale.ROOT);
                if (lowerReply.contains(lowerMarker) && !anyContains(samples, marker, false)) {
                    signals.add(FuzzVerdict.ERROR_MATCH);
                    break;
                }
            }
        }
        if (reply.isTimedOut()) {
            if (!allTimedOut(samples)) {
                signals.add(FuzzVerdict.NO_REPLY);
            }
        } else if (reply.isClosed() && !baseline.isClosed()) {
            signals.add(FuzzVerdict.CONNECTION_CLOSED);
        }
        if (!reply.isTimedOut()
                && timingThresholdMs > 0
                && reply.getElapsedMs() - baseline.getElapsedMs() >= timingThresholdMs) {
            signals.add(FuzzVerdict.TIMING);
        }
        if (!reply.isTimedOut() && !reply.isClosed()) {
            if (!sameStructure(samples, reply)) {
                signals.add(FuzzVerdict.DIFFERENTIAL);
            }
        }
        if (signals.isEmpty()) {
            signals.add(FuzzVerdict.NONE);
        }
        return signals;
    }

    /** Chooses the primary verdict from a signal set. Timing is the strongest confirmed signal. */
    public static FuzzVerdict primary(Set<FuzzVerdict> signals) {
        if (signals == null || signals.isEmpty()) {
            return FuzzVerdict.NONE;
        }
        if (signals.contains(FuzzVerdict.TIMING)) {
            return FuzzVerdict.TIMING;
        }
        if (signals.contains(FuzzVerdict.ERROR_MATCH)) {
            return FuzzVerdict.ERROR_MATCH;
        }
        if (signals.contains(FuzzVerdict.REFLECTED)) {
            return FuzzVerdict.REFLECTED;
        }
        if (signals.contains(FuzzVerdict.CONNECTION_CLOSED)) {
            return FuzzVerdict.CONNECTION_CLOSED;
        }
        if (signals.contains(FuzzVerdict.NO_REPLY)) {
            return FuzzVerdict.NO_REPLY;
        }
        if (signals.contains(FuzzVerdict.DIFFERENTIAL)) {
            return FuzzVerdict.DIFFERENTIAL;
        }
        return FuzzVerdict.NONE;
    }

    private static boolean anyContains(
            List<Reply> samples, String text, boolean caseSensitive) {
        for (Reply sample : samples) {
            String baselineText = sample.getText();
            if (baselineText != null && containsText(baselineText, text, caseSensitive)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsText(String haystack, String needle, boolean caseSensitive) {
        if (haystack == null || needle == null || needle.isEmpty()) {
            return false;
        }
        if (caseSensitive) {
            if (haystack.contains(needle)) {
                return true;
            }
            String unescaped = jsonUnescape(haystack);
            return !unescaped.equals(haystack) && unescaped.contains(needle);
        }
        String lowerHaystack = haystack.toLowerCase(Locale.ROOT);
        String lowerNeedle = needle.toLowerCase(Locale.ROOT);
        if (lowerHaystack.contains(lowerNeedle)) {
            return true;
        }
        String unescaped = jsonUnescape(haystack).toLowerCase(Locale.ROOT);
        return unescaped.contains(lowerNeedle);
    }

    /** Decodes common JSON string escapes for reflection comparison. */
    static String jsonUnescape(String text) {
        if (text == null || text.indexOf('\\') < 0) {
            return text == null ? "" : text;
        }
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c != '\\' || i + 1 >= text.length()) {
                out.append(c);
                continue;
            }
            char next = text.charAt(++i);
            switch (next) {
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
                    if (i + 4 < text.length()) {
                        try {
                            out.append((char) Integer.parseInt(text.substring(i + 1, i + 5), 16));
                            i += 4;
                        } catch (NumberFormatException e) {
                            out.append('\\').append('u');
                        }
                    } else {
                        out.append('\\').append('u');
                    }
                    break;
                default:
                    out.append(next);
                    break;
            }
        }
        return out.toString();
    }

    private static boolean allTimedOut(List<Reply> samples) {
        if (samples.isEmpty()) {
            return false;
        }
        for (Reply sample : samples) {
            if (!sample.isTimedOut()) {
                return false;
            }
        }
        return true;
    }

    private static Reply medianSample(List<Reply> samples) {
        if (samples.isEmpty()) {
            return null;
        }
        List<Reply> sorted = new ArrayList<>(samples);
        sorted.sort(java.util.Comparator.comparingLong(Reply::getElapsedMs));
        return sorted.get(sorted.size() / 2);
    }

    /**
     * Compares the reply structure to the baseline samples after masking values that change
     * between baseline samples.
     */
    private static boolean sameStructure(List<Reply> samples, Reply reply) {
        if (samples.size() <= 1) {
            return sameReply(samples.get(0), reply);
        }
        List<String> texts = new ArrayList<>();
        boolean allText = true;
        for (Reply sample : samples) {
            if (sample.getText() == null) {
                allText = false;
                break;
            }
            texts.add(sample.getText());
        }
        if (allText && reply.getText() != null) {
            boolean allSame = true;
            for (String text : texts) {
                if (!texts.get(0).equals(text)) {
                    allSame = false;
                    break;
                }
            }
            if (allSame) {
                return texts.get(0).equals(reply.getText());
            }
            boolean allJson = true;
            List<JsonText.Node> nodes = new ArrayList<>();
            for (String text : texts) {
                try {
                    nodes.add(JsonText.parse(text));
                } catch (RuntimeException e) {
                    allJson = false;
                    break;
                }
            }
            if (allJson) {
                try {
                    JsonText.Node replyNode = JsonText.parse(reply.getText());
                    return jsonMatches(nodes, replyNode);
                } catch (RuntimeException e) {
                    return false;
                }
            }
            return textMaskMatches(texts, reply.getText());
        }
        if (reply.getText() != null) {
            return false;
        }
        byte[] data = reply.getData();
        if (data == null) {
            return sameReply(samples.get(0), reply);
        }
        boolean allSameData = true;
        for (Reply sample : samples) {
            byte[] baselineData = sample.getData();
            if (baselineData == null || !Arrays.equals(samples.get(0).getData(), baselineData)) {
                allSameData = false;
                break;
            }
        }
        if (allSameData) {
            return Arrays.equals(samples.get(0).getData(), data);
        }
        int length = samples.get(0).getData() == null ? -1 : samples.get(0).getData().length;
        boolean sameLengths = length >= 0;
        for (Reply sample : samples) {
            if (sample.getData() == null || sample.getData().length != length) {
                sameLengths = false;
                break;
            }
        }
        return !sameLengths || data.length == length;
    }

    private static boolean sameReply(Reply baseline, Reply reply) {
        if (baseline == null) {
            return false;
        }
        if (baseline.isClosed() != reply.isClosed()
                || baseline.isTimedOut() != reply.isTimedOut()) {
            return false;
        }
        return Objects.equals(baseline.getText(), reply.getText())
                && Arrays.equals(baseline.getData(), reply.getData());
    }

    /** Recursively compares JSON structure, treating changing baseline leaves as wildcards. */
    private static boolean jsonMatches(List<JsonText.Node> baselines, JsonText.Node reply) {
        JsonText.Node first = baselines.get(0);
        boolean sameKind = true;
        for (JsonText.Node node : baselines) {
            if (node.getKind() != first.getKind()) {
                sameKind = false;
                break;
            }
        }
        if (!sameKind) {
            return true;
        }
        switch (first.getKind()) {
            case OBJECT: {
                List<String> firstKeys = keys(first);
                boolean sameKeys = true;
                for (JsonText.Node node : baselines) {
                    if (!keys(node).equals(firstKeys)) {
                        sameKeys = false;
                        break;
                    }
                }
                if (!sameKeys) {
                    return reply.isObject();
                }
                if (!reply.isObject() || !keys(reply).equals(firstKeys)) {
                    return false;
                }
                for (String key : firstKeys) {
                    List<JsonText.Node> childBaselines = new ArrayList<>();
                    for (JsonText.Node node : baselines) {
                        childBaselines.add(node.get(key));
                    }
                    if (!jsonMatches(childBaselines, reply.get(key))) {
                        return false;
                    }
                }
                return true;
            }
            case ARRAY: {
                int firstSize = first.getElements().size();
                boolean sameSize = true;
                for (JsonText.Node node : baselines) {
                    if (node.getElements().size() != firstSize) {
                        sameSize = false;
                        break;
                    }
                }
                if (!reply.isArray()) {
                    return false;
                }
                if (!sameSize) {
                    return true;
                }
                if (reply.getElements().size() != firstSize) {
                    return false;
                }
                for (int i = 0; i < firstSize; i++) {
                    List<JsonText.Node> childBaselines = new ArrayList<>();
                    for (JsonText.Node node : baselines) {
                        childBaselines.add(node.getElements().get(i));
                    }
                    if (!jsonMatches(childBaselines, reply.getElements().get(i))) {
                        return false;
                    }
                }
                return true;
            }
            case STRING:
            case NUMBER:
            case BOOLEAN:
            case NULL:
            default: {
                String expected = scalarSignature(first);
                boolean sameValue = true;
                for (JsonText.Node node : baselines) {
                    if (!Objects.equals(expected, scalarSignature(node))) {
                        sameValue = false;
                        break;
                    }
                }
                if (!sameValue) {
                    // A changing scalar is masked, but stay within the same broad kind.
                    return first.getKind() == reply.getKind()
                            || (isNumeric(first) && isNumeric(reply));
                }
                return first.getKind() == reply.getKind()
                        && Objects.equals(expected, scalarSignature(reply));
            }
        }
    }

    private static boolean isNumeric(JsonText.Node node) {
        return node.getKind() == JsonText.Kind.NUMBER;
    }

    private static String scalarSignature(JsonText.Node node) {
        if (node.getKind() == JsonText.Kind.STRING) {
            return JsonText.string(node);
        }
        return node.getRaw();
    }

    private static List<String> keys(JsonText.Node object) {
        List<String> keys = new ArrayList<>();
        for (JsonText.Entry entry : object.getEntries()) {
            keys.add(entry.getKey());
        }
        return keys;
    }

    /** Masks the changing middle of plain-text baseline replies and checks the reply fits. */
    private static boolean textMaskMatches(List<String> baselines, String reply) {
        String prefix = longestCommonPrefix(baselines);
        String suffix = longestCommonSuffix(baselines, prefix.length());
        if (reply.length() < prefix.length() + suffix.length()) {
            return false;
        }
        if (!reply.startsWith(prefix)) {
            return false;
        }
        return reply.endsWith(suffix);
    }

    private static String longestCommonPrefix(List<String> texts) {
        String first = texts.get(0);
        int limit = first.length();
        for (String text : texts) {
            limit = Math.min(limit, text.length());
        }
        int end = 0;
        while (end < limit) {
            char c = first.charAt(end);
            boolean same = true;
            for (int i = 1; i < texts.size(); i++) {
                if (texts.get(i).charAt(end) != c) {
                    same = false;
                    break;
                }
            }
            if (!same) {
                break;
            }
            end++;
        }
        return first.substring(0, end);
    }

    private static String longestCommonSuffix(List<String> texts, int prefixLength) {
        String first = texts.get(0);
        int maxSuffix = first.length() - prefixLength;
        for (String text : texts) {
            maxSuffix = Math.min(maxSuffix, text.length() - prefixLength);
        }
        int length = 0;
        while (length < maxSuffix) {
            char c = first.charAt(first.length() - 1 - length);
            boolean same = true;
            for (int i = 1; i < texts.size(); i++) {
                String text = texts.get(i);
                if (text.charAt(text.length() - 1 - length) != c) {
                    same = false;
                    break;
                }
            }
            if (!same) {
                break;
            }
            length++;
        }
        return length == 0 ? "" : first.substring(first.length() - length);
    }
}
