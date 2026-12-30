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

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Runs a regular expression with a wall-clock deadline.
 *
 * <p>Java regex backtracking does not respond to thread interruption. This wrapper makes the
 * input {@link CharSequence} check a deadline on every character access, so a catastrophic
 * pattern throws {@link RegexTimeoutException} instead of hanging a worker or the proxy thread.
 */
public final class RegexGuard {

    /** Default timeout for one regex operation. */
    public static final long DEFAULT_TIMEOUT_MS = 750L;

    private RegexGuard() {}

    /** Thrown when a regex takes longer than its deadline. */
    public static final class RegexTimeoutException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        RegexTimeoutException(String message) {
            super(message);
        }
    }

    /** Runs {@link Matcher#find()} with a deadline. */
    public static boolean find(Pattern pattern, CharSequence input) {
        return find(pattern, input, DEFAULT_TIMEOUT_MS);
    }

    /** Runs {@link Matcher#find()} with a deadline. */
    public static boolean find(Pattern pattern, CharSequence input, long timeoutMs) {
        return matcher(pattern, input, timeoutMs).find();
    }

    /** Runs {@link Matcher#matches()} with a deadline. */
    public static boolean matches(Pattern pattern, CharSequence input) {
        return matcher(pattern, input, DEFAULT_TIMEOUT_MS).matches();
    }

    /** Runs {@link Matcher#matches()} with a deadline. */
    public static boolean matches(Pattern pattern, CharSequence input, long timeoutMs) {
        return matcher(pattern, input, timeoutMs).matches();
    }

    /** Runs {@link Matcher#replaceAll(String)} with a deadline. */
    public static String replaceAll(Pattern pattern, CharSequence input, String replacement) {
        return matcher(pattern, input, DEFAULT_TIMEOUT_MS).replaceAll(replacement);
    }

    /** Runs {@link Matcher#replaceFirst(String)} with a deadline. */
    public static String replaceFirst(Pattern pattern, CharSequence input, String replacement) {
        return matcher(pattern, input, DEFAULT_TIMEOUT_MS).replaceFirst(replacement);
    }

    /**
     * Creates a matcher over a deadline-checked view of the input. The caller must finish using
     * the matcher before the deadline. Character access after the deadline throws.
     *
     * @param pattern compiled pattern
     * @param input input text
     * @param timeoutMs timeout in milliseconds
     * @return the matcher
     */
    public static Matcher matcher(Pattern pattern, CharSequence input, long timeoutMs) {
        long deadline = System.nanoTime() + Math.max(1L, timeoutMs) * 1_000_000L;
        return pattern.matcher(new DeadlineCharSequence(input == null ? "" : input, deadline));
    }

    private static final class DeadlineCharSequence implements CharSequence {
        private final CharSequence delegate;
        private final long deadline;

        DeadlineCharSequence(CharSequence delegate, long deadline) {
            this.delegate = delegate;
            this.deadline = deadline;
        }

        private void check() {
            if (System.nanoTime() > deadline) {
                throw new RegexTimeoutException(
                        "regular expression exceeded " + DEFAULT_TIMEOUT_MS + " ms");
            }
        }

        @Override
        public int length() {
            return delegate.length();
        }

        @Override
        public char charAt(int index) {
            check();
            return delegate.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            check();
            return new DeadlineCharSequence(delegate.subSequence(start, end), deadline);
        }

        @Override
        public String toString() {
            return delegate.toString();
        }
    }
}
