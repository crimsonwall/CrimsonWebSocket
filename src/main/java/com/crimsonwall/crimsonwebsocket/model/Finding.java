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
package com.crimsonwall.crimsonwebsocket.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One security finding. Immutable.
 *
 * <p>A check or an active test creates a finding. The finding sink stores it and raises a ZAP
 * alert. Build a finding with {@link Builder}.
 */
public final class Finding {

    private final String checkId;
    private final Severity severity;
    private final Confidence confidence;
    private final String title;
    private final String description;
    private final int channelId;
    private final long frameId;
    private final String evidence;
    private final int cwe;
    private final int wascId;
    private final int count;
    private final String uri;
    private final Map<String, String> requestHeaders;
    private final String origin;
    private final String attack;
    private final String solution;
    private final String reference;

    private Finding(Builder builder) {
        this.checkId = builder.checkId;
        this.severity = builder.severity;
        this.confidence = builder.confidence;
        this.title = builder.title;
        this.description = builder.description;
        this.channelId = builder.channelId;
        this.frameId = builder.frameId;
        this.evidence = builder.evidence;
        this.cwe = builder.cwe;
        this.wascId = builder.wascId;
        this.count = builder.count;
        this.uri = builder.uri;
        this.requestHeaders =
                Collections.unmodifiableMap(new LinkedHashMap<>(builder.requestHeaders));
        this.origin = builder.origin;
        this.attack = builder.attack;
        this.solution = builder.solution;
        this.reference = builder.reference;
    }

    /** Returns the id of the check that found this. */
    public String getCheckId() {
        return checkId;
    }

    /** Returns the severity. */
    public Severity getSeverity() {
        return severity;
    }

    /** Returns the confidence. */
    public Confidence getConfidence() {
        return confidence;
    }

    /** Returns the short title. */
    public String getTitle() {
        return title;
    }

    /** Returns the long description. */
    public String getDescription() {
        return description;
    }

    /** Returns the channel id, or -1 when not tied to a channel. */
    public int getChannelId() {
        return channelId;
    }

    /** Returns the frame id, or -1 when not tied to a frame. */
    public long getFrameId() {
        return frameId;
    }

    /** Returns the evidence text. */
    public String getEvidence() {
        return evidence;
    }

    /** Returns the CWE id, or 0 when unset. */
    public int getCwe() {
        return cwe;
    }

    /** Returns the WASC id, or 0 when unset. */
    public int getWascId() {
        return wascId;
    }

    /** Returns how many times an equal finding was reported. */
    public int getCount() {
        return count;
    }

    /** Returns the target URI for a manual active test, or null to use the channel URI. */
    public String getUri() {
        return uri;
    }

    /** Returns the request headers of a manual active test handshake. */
    public Map<String, String> getRequestHeaders() {
        return requestHeaders;
    }

    /** Returns the Origin sent by a manual active test, or null. */
    public String getOrigin() {
        return origin;
    }

    /** Returns the payload used as an attack, or null to fall back to the evidence. */
    public String getAttack() {
        return attack;
    }

    /** Returns the suggested fix, or null to use the default. */
    public String getSolution() {
        return solution;
    }

    /** Returns references, or null to use the default. */
    public String getReference() {
        return reference;
    }

    /**
     * Creates a builder.
     *
     * @param checkId id of the check
     * @param severity finding severity
     * @return a new builder
     */
    public static Builder builder(String checkId, Severity severity) {
        return new Builder(checkId, severity);
    }

    /** Returns the stable key used to collapse equal findings. */
    public String dedupeKey() {
        return checkId
                + "|"
                + channelId
                + "|"
                + (severity == null ? "" : severity.name())
                + "|"
                + (title == null ? "" : title)
                + "|"
                + (evidence == null ? "" : evidence);
    }

    /** Returns a builder filled from this finding. */
    public Builder toBuilder() {
        Builder builder = new Builder(checkId, severity);
        builder.confidence(confidence)
                .title(title)
                .description(description)
                .channelId(channelId)
                .frameId(frameId)
                .evidence(evidence)
                .cwe(cwe)
                .wascId(wascId)
                .count(count)
                .attack(attack)
                .solution(solution)
                .reference(reference);
        if (uri != null) {
            builder.uri(uri);
        }
        builder.requestHeaders(requestHeaders);
        if (origin != null) {
            builder.origin(origin);
        }
        return builder;
    }

    /** Returns a copy with a new occurrence count. */
    public Finding withCount(int newCount) {
        return toBuilder().count(newCount).build();
    }

    /** Returns a copy that carries the target URI and handshake of a manual or active test. */
    public Finding withTarget(String targetUri, Map<String, String> headers, String targetOrigin) {
        Builder builder = toBuilder();
        if (targetUri != null && !targetUri.isBlank()) {
            builder.uri(targetUri);
        }
        if (headers != null) {
            builder.requestHeaders(headers);
        }
        if (targetOrigin != null) {
            builder.origin(targetOrigin);
        }
        return builder.build();
    }

    /** Builds a {@link Finding}. Not thread-safe. */
    public static final class Builder {

        private final String checkId;
        private final Severity severity;
        private Confidence confidence = Confidence.MEDIUM;
        private String title = "";
        private String description = "";
        private int channelId = -1;
        private long frameId = -1;
        private String evidence = "";
        private int cwe;
        private int wascId;
        private int count = 1;
        private String uri;
        private final Map<String, String> requestHeaders = new LinkedHashMap<>();
        private String origin;
        private String attack;
        private String solution;
        private String reference;

        private Builder(String checkId, Severity severity) {
            this.checkId = checkId;
            this.severity = severity;
        }

        /** Sets the confidence. */
        public Builder confidence(Confidence value) {
            this.confidence = value;
            return this;
        }

        /** Sets the short title. */
        public Builder title(String value) {
            this.title = value;
            return this;
        }

        /** Sets the long description. */
        public Builder description(String value) {
            this.description = value;
            return this;
        }

        /** Sets the channel id. */
        public Builder channelId(int value) {
            this.channelId = value;
            return this;
        }

        /** Sets the frame id. */
        public Builder frameId(long value) {
            this.frameId = value;
            return this;
        }

        /** Sets the evidence text. */
        public Builder evidence(String value) {
            this.evidence = value;
            return this;
        }

        /** Sets the CWE id. */
        public Builder cwe(int value) {
            this.cwe = value;
            return this;
        }

        /** Sets the WASC id. */
        public Builder wascId(int value) {
            this.wascId = value;
            return this;
        }

        /** Sets how many times an equal finding was reported. */
        public Builder count(int value) {
            this.count = Math.max(1, value);
            return this;
        }

        /** Sets the target URI for a manual or active test finding. */
        public Builder uri(String value) {
            this.uri = value;
            return this;
        }

        /** Sets the request headers for a manual test handshake. */
        public Builder requestHeaders(Map<String, String> value) {
            this.requestHeaders.clear();
            if (value != null) {
                this.requestHeaders.putAll(SecretMask.maskHeaders(value));
            }
            return this;
        }

        /** Sets the Origin header for a manual test handshake. */
        public Builder origin(String value) {
            this.origin = value;
            return this;
        }

        /** Sets the payload that should appear as the alert attack. */
        public Builder attack(String value) {
            this.attack = value;
            return this;
        }

        /** Sets the suggested fix. */
        public Builder solution(String value) {
            this.solution = value;
            return this;
        }

        /** Sets references for the alert. */
        public Builder reference(String value) {
            this.reference = value;
            return this;
        }

        /** Builds the finding. */
        public Finding build() {
            return new Finding(this);
        }
    }
}
