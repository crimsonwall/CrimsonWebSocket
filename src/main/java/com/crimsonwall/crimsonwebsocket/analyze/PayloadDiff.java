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

/** Builds a text diff of two payloads. */
public final class PayloadDiff {

    private PayloadDiff() {}

    /**
     * Compares two payloads line by line.
     *
     * <p>A line that both payloads hold starts with two spaces. A removed line starts with "- ".
     * An added line starts with "+ ". When both payloads have one line, the output adds a line
     * that shows the changed part.
     *
     * @param original the original payload, or null
     * @param forwarded the forwarded payload, or null
     * @return the diff text
     */
    public static String diff(String original, String forwarded) {
        String a = original == null ? "" : original;
        String b = forwarded == null ? "" : forwarded;
        if (a.equals(b)) {
            return "(no change)";
        }
        String[] left = a.split("\n", -1);
        String[] right = b.split("\n", -1);
        // Longest common subsequence table for the lines.
        int[][] table = new int[left.length + 1][right.length + 1];
        for (int i = left.length - 1; i >= 0; i--) {
            for (int j = right.length - 1; j >= 0; j--) {
                table[i][j] =
                        left[i].equals(right[j])
                                ? table[i + 1][j + 1] + 1
                                : Math.max(table[i + 1][j], table[i][j + 1]);
            }
        }
        StringBuilder out = new StringBuilder();
        int i = 0;
        int j = 0;
        while (i < left.length && j < right.length) {
            if (left[i].equals(right[j])) {
                out.append("  ").append(left[i]).append('\n');
                i++;
                j++;
            } else if (table[i + 1][j] >= table[i][j + 1]) {
                out.append("- ").append(left[i++]).append('\n');
            } else {
                out.append("+ ").append(right[j++]).append('\n');
            }
        }
        while (i < left.length) {
            out.append("- ").append(left[i++]).append('\n');
        }
        while (j < right.length) {
            out.append("+ ").append(right[j++]).append('\n');
        }
        if (left.length == 1 && right.length == 1) {
            out.append(changedSpan(a, b));
        }
        return out.toString();
    }

    /** Shows the part of a line that changed. */
    private static String changedSpan(String a, String b) {
        int prefix = 0;
        int max = Math.min(a.length(), b.length());
        while (prefix < max && a.charAt(prefix) == b.charAt(prefix)) {
            prefix++;
        }
        int suffix = 0;
        while (suffix < max - prefix
                && a.charAt(a.length() - 1 - suffix) == b.charAt(b.length() - 1 - suffix)) {
            suffix++;
        }
        return "~ changed at "
                + prefix
                + ": ["
                + a.substring(prefix, a.length() - suffix)
                + "] -> ["
                + b.substring(prefix, b.length() - suffix)
                + "]\n";
    }
}
