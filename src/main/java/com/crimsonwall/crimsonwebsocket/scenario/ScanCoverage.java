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

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Coverage counters for one scenario or automatic scan. Immutable.
 *
 * <p>The counters show what was actually exercised, what was skipped, and which checks and
 * payload sets ran. They are exposed in API results, automation progress and scan status.
 */
public final class ScanCoverage {

    private final long durationMs;
    private final Set<Integer> channelIds;
    private final int framesAvailable;
    private final int fuzzPayloads;
    private final int fuzzInteresting;
    private final int fuzzSkipped;
    private final int findings;
    private final int warnings;
    private final int matrixRows;
    private final int authReplayRows;
    private final Set<String> checksRun;
    private final Set<String> payloadSets;
    private final Set<String> targets;

    private ScanCoverage(Builder builder) {
        this.durationMs = Math.max(0L, builder.durationMs);
        this.channelIds = Collections.unmodifiableSet(new LinkedHashSet<>(builder.channelIds));
        this.framesAvailable = Math.max(0, builder.framesAvailable);
        this.fuzzPayloads = Math.max(0, builder.fuzzPayloads);
        this.fuzzInteresting = Math.max(0, builder.fuzzInteresting);
        this.fuzzSkipped = Math.max(0, builder.fuzzSkipped);
        this.findings = Math.max(0, builder.findings);
        this.warnings = Math.max(0, builder.warnings);
        this.matrixRows = Math.max(0, builder.matrixRows);
        this.authReplayRows = Math.max(0, builder.authReplayRows);
        this.checksRun = Collections.unmodifiableSet(new LinkedHashSet<>(builder.checksRun));
        this.payloadSets = Collections.unmodifiableSet(new LinkedHashSet<>(builder.payloadSets));
        this.targets = Collections.unmodifiableSet(new LinkedHashSet<>(builder.targets));
    }

    /** Returns an empty coverage record. */
    public static ScanCoverage empty() {
        return builder().build();
    }

    /** Creates a builder. */
    public static Builder builder() {
        return new Builder();
    }

    /** Returns a copy of this coverage with a different warning count. */
    public ScanCoverage withWarnings(int count) {
        Builder copy = toBuilder();
        copy.warnings = Math.max(0, count);
        return copy.build();
    }

    /** Returns a copy of this coverage with an extra channel id. */
    public ScanCoverage withChannel(int channelId) {
        Builder copy = toBuilder();
        copy.channel(channelId);
        return copy.build();
    }

    /** Returns a builder copied from this coverage. */
    public Builder toBuilder() {
        Builder builder = new Builder();
        builder.durationMs = durationMs;
        builder.channelIds.addAll(channelIds);
        builder.framesAvailable = framesAvailable;
        builder.fuzzPayloads = fuzzPayloads;
        builder.fuzzInteresting = fuzzInteresting;
        builder.fuzzSkipped = fuzzSkipped;
        builder.findings = findings;
        builder.warnings = warnings;
        builder.matrixRows = matrixRows;
        builder.authReplayRows = authReplayRows;
        builder.checksRun.addAll(checksRun);
        builder.payloadSets.addAll(payloadSets);
        builder.targets.addAll(targets);
        return builder;
    }

    /**
     * Merges another coverage record into this one. Sets are unioned; counters are added, except
     * framesAvailable and durationMs which keep the larger value.
     */
    public ScanCoverage merge(ScanCoverage other) {
        if (other == null) {
            return this;
        }
        Builder out = toBuilder();
        out.durationMs = Math.max(durationMs, other.durationMs);
        out.channelIds.addAll(other.channelIds);
        out.framesAvailable = Math.max(framesAvailable, other.framesAvailable);
        out.fuzzPayloads += other.fuzzPayloads;
        out.fuzzInteresting += other.fuzzInteresting;
        out.fuzzSkipped += other.fuzzSkipped;
        out.findings += other.findings;
        out.warnings += other.warnings;
        out.matrixRows += other.matrixRows;
        out.authReplayRows += other.authReplayRows;
        out.checksRun.addAll(other.checksRun);
        out.payloadSets.addAll(other.payloadSets);
        out.targets.addAll(other.targets);
        return out.build();
    }

    /** Returns a map view for ZAP API responses. */
    public Map<String, String> toMap() {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("channels", join(channelIds));
        out.put("channelCount", String.valueOf(channelIds.size()));
        out.put("framesAvailable", String.valueOf(framesAvailable));
        out.put("checksRun", String.join(",", checksRun));
        out.put("payloadSets", String.join(",", payloadSets));
        out.put("targets", String.join(",", targets));
        out.put("fuzzPayloads", String.valueOf(fuzzPayloads));
        out.put("fuzzInteresting", String.valueOf(fuzzInteresting));
        out.put("fuzzSkipped", String.valueOf(fuzzSkipped));
        out.put("matrixRows", String.valueOf(matrixRows));
        out.put("authReplayRows", String.valueOf(authReplayRows));
        out.put("findings", String.valueOf(findings));
        out.put("warnings", String.valueOf(warnings));
        out.put("durationMs", String.valueOf(durationMs));
        return out;
    }

    /** Returns one compact human-readable summary line. */
    public String summary() {
        return "channels="
                + channelIds.size()
                + ", frames="
                + framesAvailable
                + ", checks="
                + (checksRun.isEmpty() ? "none" : String.join(",", checksRun))
                + ", payloadSets="
                + (payloadSets.isEmpty() ? "none" : String.join(",", payloadSets))
                + ", fuzzPayloads="
                + fuzzPayloads
                + ", interesting="
                + fuzzInteresting
                + ", skipped="
                + fuzzSkipped
                + ", findings="
                + findings
                + ", warnings="
                + warnings
                + ", durationMs="
                + durationMs;
    }

    private static String join(Set<Integer> values) {
        List<String> out = new ArrayList<>();
        for (Integer value : values) {
            out.add(String.valueOf(value));
        }
        return String.join(",", out);
    }

    public long getDurationMs() {
        return durationMs;
    }

    public Set<Integer> getChannelIds() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(channelIds));
    }

    public int getFramesAvailable() {
        return framesAvailable;
    }

    public int getFuzzPayloads() {
        return fuzzPayloads;
    }

    public int getFuzzInteresting() {
        return fuzzInteresting;
    }

    public int getFuzzSkipped() {
        return fuzzSkipped;
    }

    public int getFindings() {
        return findings;
    }

    public int getWarnings() {
        return warnings;
    }

    public int getMatrixRows() {
        return matrixRows;
    }

    public int getAuthReplayRows() {
        return authReplayRows;
    }

    public Set<String> getChecksRun() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(checksRun));
    }

    public Set<String> getPayloadSets() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(payloadSets));
    }

    public Set<String> getTargets() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(targets));
    }

    /** Builder for {@link ScanCoverage}. */
    public static final class Builder {
        private long durationMs;
        private final Set<Integer> channelIds = new LinkedHashSet<>();
        private int framesAvailable;
        private int fuzzPayloads;
        private int fuzzInteresting;
        private int fuzzSkipped;
        private int findings;
        private int warnings;
        private int matrixRows;
        private int authReplayRows;
        private final Set<String> checksRun = new LinkedHashSet<>();
        private final Set<String> payloadSets = new LinkedHashSet<>();
        private final Set<String> targets = new LinkedHashSet<>();

        public Builder durationMs(long value) {
            this.durationMs = Math.max(0L, value);
            return this;
        }

        public Builder channel(int channelId) {
            if (channelId >= 0) {
                channelIds.add(channelId);
            }
            return this;
        }

        public Builder framesAvailable(int count) {
            this.framesAvailable = Math.max(this.framesAvailable, count);
            return this;
        }

        public Builder check(String name) {
            if (name != null && !name.isBlank()) {
                checksRun.add(name);
            }
            return this;
        }

        public Builder payloadSet(String name) {
            if (name != null && !name.isBlank()) {
                payloadSets.add(name);
            }
            return this;
        }

        public Builder target(String description) {
            if (description != null && !description.isBlank()) {
                targets.add(description);
            }
            return this;
        }

        public Builder fuzzPayloads(int count) {
            this.fuzzPayloads = Math.max(0, count);
            return this;
        }

        public Builder fuzzInteresting(int count) {
            this.fuzzInteresting = Math.max(0, count);
            return this;
        }

        public Builder fuzzSkipped(int count) {
            this.fuzzSkipped = Math.max(0, count);
            return this;
        }

        public Builder findings(int count) {
            this.findings = Math.max(0, count);
            return this;
        }

        public Builder warnings(int count) {
            this.warnings = Math.max(0, count);
            return this;
        }

        public Builder matrixRows(int count) {
            this.matrixRows = Math.max(0, count);
            return this;
        }

        public Builder authReplayRows(int count) {
            this.authReplayRows = Math.max(0, count);
            return this;
        }

        public ScanCoverage build() {
            return new ScanCoverage(this);
        }
    }
}
