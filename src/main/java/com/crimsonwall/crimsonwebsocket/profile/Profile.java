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
package com.crimsonwall.crimsonwebsocket.profile;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A loaded test profile. Immutable.
 *
 * <p>A profile holds payload sets, check definitions and oracle settings. The core stays
 * generic. A profile carries the OWASP or target data. See {@code docs/profile-schema.md}.
 */
public final class Profile {

    /** One check definition from a profile. */
    public static final class CheckDef {

        private final String id;
        private final String kind;
        private final Map<String, String> params;

        /**
         * Creates a check definition.
         *
         * @param id unique check id
         * @param kind check kind that selects the check code
         * @param params check parameters
         */
        public CheckDef(String id, String kind, Map<String, String> params) {
            this.id = id;
            this.kind = kind;
            this.params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
        }

        /** Returns the check id. */
        public String getId() {
            return id;
        }

        /** Returns the check kind. */
        public String getKind() {
            return kind;
        }

        /** Returns the check parameters. */
        public Map<String, String> getParams() {
            return params;
        }
    }

    /** Oracle settings from a profile. */
    public static final class OracleSettings {

        private final List<String> errorStrings;
        private final long timingThresholdMs;

        /**
         * Creates oracle settings.
         *
         * @param errorStrings strings that mark a server error in a reply
         * @param timingThresholdMs delay in milliseconds that marks a timing signal
         */
        public OracleSettings(List<String> errorStrings, long timingThresholdMs) {
            this.errorStrings = Collections.unmodifiableList(new ArrayList<>(errorStrings));
            this.timingThresholdMs = timingThresholdMs;
        }

        /** Returns the error marker strings. */
        public List<String> getErrorStrings() {
            return errorStrings;
        }

        /** Returns the timing threshold in milliseconds. */
        public long getTimingThresholdMs() {
            return timingThresholdMs;
        }
    }

    private final String name;
    private final Map<String, List<String>> payloadSets;
    private final List<CheckDef> checks;
    private final OracleSettings oracle;

    /**
     * Creates a profile.
     *
     * @param name profile name
     * @param payloadSets payload sets by name
     * @param checks check definitions
     * @param oracle oracle settings
     */
    public Profile(
            String name,
            Map<String, List<String>> payloadSets,
            List<CheckDef> checks,
            OracleSettings oracle) {
        this.name = name;
        Map<String, List<String>> copy = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : payloadSets.entrySet()) {
            copy.put(entry.getKey(), Collections.unmodifiableList(new ArrayList<>(entry.getValue())));
        }
        this.payloadSets = Collections.unmodifiableMap(copy);
        this.checks = Collections.unmodifiableList(new ArrayList<>(checks));
        this.oracle =
                oracle == null
                        ? new OracleSettings(Collections.emptyList(), 0L)
                        : oracle;
    }

    /** Returns the profile name. */
    public String getName() {
        return name;
    }

    /** Returns the payload sets by name. */
    public Map<String, List<String>> getPayloadSets() {
        return payloadSets;
    }

    /**
     * Returns one payload set.
     *
     * @param setName the set name
     * @return the payloads, or an empty list when the set is absent
     */
    public List<String> getPayloadSet(String setName) {
        return payloadSets.getOrDefault(setName, Collections.emptyList());
    }

    /** Returns the check definitions. */
    public List<CheckDef> getChecks() {
        return checks;
    }

    /** Returns the oracle settings. */
    public OracleSettings getOracle() {
        return oracle;
    }
}
