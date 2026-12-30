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

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * The outcome of sending one fuzz payload. Immutable.
 *
 * <p>A result ties one payload to one verdict, the full set of oracle signals seen, the reply
 * text seen, and the round-trip time.
 */
public final class FuzzResult {

    private final String payload;
    private final FuzzVerdict verdict;
    private final Set<FuzzVerdict> signals;
    private final String replyText;
    private final long elapsedMs;
    private final String baselineText;

    /**
     * Creates a result.
     *
     * @param payload the payload that was sent
     * @param verdict the oracle verdict
     * @param replyText the reply text seen, or null
     * @param elapsedMs the round-trip time in milliseconds
     */
    public FuzzResult(String payload, FuzzVerdict verdict, String replyText, long elapsedMs) {
        this(payload, verdict, replyText, elapsedMs, null);
    }

    /**
     * Creates a result that also holds the baseline reply, for a diff.
     *
     * @param payload the payload that was sent
     * @param verdict the oracle verdict
     * @param replyText the reply text seen, or null
     * @param elapsedMs the round-trip time in milliseconds
     * @param baselineText the reply text of the unchanged template, or null
     */
    public FuzzResult(
            String payload,
            FuzzVerdict verdict,
            String replyText,
            long elapsedMs,
            String baselineText) {
        this(payload, verdict, Set.of(verdict), replyText, elapsedMs, baselineText);
    }

    /**
     * Creates a result with the full set of oracle signals.
     *
     * @param payload the payload that was sent
     * @param verdict the primary oracle verdict
     * @param signals all signals seen for this reply
     * @param replyText the reply text seen, or null
     * @param elapsedMs the round-trip time in milliseconds
     * @param baselineText the reply text of the unchanged template, or null
     */
    public FuzzResult(
            String payload,
            FuzzVerdict verdict,
            Set<FuzzVerdict> signals,
            String replyText,
            long elapsedMs,
            String baselineText) {
        this.payload = payload;
        this.verdict = verdict;
        Set<FuzzVerdict> copy = new LinkedHashSet<>();
        if (signals != null) {
            copy.addAll(signals);
        }
        if (copy.isEmpty() && verdict != null) {
            copy.add(verdict);
        }
        this.signals = Collections.unmodifiableSet(copy);
        this.replyText = replyText;
        this.elapsedMs = elapsedMs;
        this.baselineText = baselineText;
    }

    /** Returns the reply text of the unchanged template, or null when it is not known. */
    public String getBaselineText() {
        return baselineText;
    }

    /** Returns the payload that was sent. */
    public String getPayload() {
        return payload;
    }

    /** Returns the primary oracle verdict. */
    public FuzzVerdict getVerdict() {
        return verdict;
    }

    /** Returns every oracle signal seen for this reply. */
    public Set<FuzzVerdict> getSignals() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(signals));
    }

    /** Returns the reply text seen, or null when none arrived. */
    public String getReplyText() {
        return replyText;
    }

    /** Returns the round-trip time in milliseconds. */
    public long getElapsedMs() {
        return elapsedMs;
    }

    /**
     * Returns true when the result is worth a finding. A plain differential alone is not
     * interesting because changing counters and timestamps are common.
     */
    public boolean isInteresting() {
        for (FuzzVerdict signal : signals) {
            if (signal != FuzzVerdict.NONE && signal != FuzzVerdict.DIFFERENTIAL) {
                return true;
            }
        }
        return false;
    }
}
