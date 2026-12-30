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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.RoleCredential;
import com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Settings for one {@link ScenarioRunner} run. Immutable once built.
 *
 * <p>Use {@link Builder} to choose which checks run and which fuzz sets to try. The consent
 * gate defaults to closed, so a scenario never runs a destructive test by accident.
 */
public final class ScenarioOptions {

    private final boolean runCswsh;
    private final boolean runTransport;
    private final boolean sensitiveDataExpected;
    private final boolean runAuthReplay;
    private final String credentialHeader;
    private final String foreignCredentialValue;
    private final List<RoleCredential> roleCredentials;
    private final String fuzzTemplate;
    private final FuzzTarget fuzzTarget;
    private final List<String> payloadSets;
    private final ConsentGate consentGate;
    private final Duration replyTimeout;
    private final List<FrameRecord> frames;
    private final boolean changeIds;
    private final boolean allowWriteReplay;
    private final SetupMacro setupMacro;
    private final String oastCallback;
    private final ScanControl scanControl;
    private final boolean mutationFuzzing;

    private ScenarioOptions(Builder builder) {
        this.runCswsh = builder.runCswsh;
        this.runTransport = builder.runTransport;
        this.sensitiveDataExpected = builder.sensitiveDataExpected;
        this.runAuthReplay = builder.runAuthReplay;
        this.credentialHeader = builder.credentialHeader;
        this.foreignCredentialValue = builder.foreignCredentialValue;
        this.roleCredentials = List.copyOf(builder.roleCredentials);
        this.fuzzTemplate = builder.fuzzTemplate;
        this.fuzzTarget = builder.fuzzTarget;
        this.payloadSets = new ArrayList<>(builder.payloadSets);
        this.consentGate = builder.consentGate;
        this.replyTimeout = builder.replyTimeout;
        this.frames = new ArrayList<>(builder.frames);
        this.changeIds = builder.changeIds;
        this.allowWriteReplay = builder.allowWriteReplay;
        this.setupMacro = builder.setupMacro;
        this.oastCallback = builder.oastCallback;
        this.scanControl = builder.scanControl;
        this.mutationFuzzing = builder.mutationFuzzing;
    }

    /** Returns true when the CSWSH and handshake matrix should run. */
    public boolean isRunCswsh() {
        return runCswsh;
    }

    /** Returns true when the fresh-connection transport check should run. */
    public boolean isRunTransport() {
        return runTransport;
    }

    /** Returns true when the channel is known to carry sensitive data. */
    public boolean isSensitiveDataExpected() {
        return sensitiveDataExpected;
    }

    /** Returns true when the authorization replay checks should run. */
    public boolean isRunAuthReplay() {
        return runAuthReplay;
    }

    /** Returns the header that carries the session credential. */
    public String getCredentialHeader() {
        return credentialHeader;
    }

    /** Returns the test credential that stands in for another user, or null. */
    public String getForeignCredentialValue() {
        return foreignCredentialValue;
    }

    /** Returns extra role credentials for the role matrix, or an empty list. */
    public List<RoleCredential> getRoleCredentials() {
        return List.copyOf(roleCredentials);
    }

    /** Returns the fuzz template frame payload, or null when fuzzing is not requested. */
    public String getFuzzTemplate() {
        return fuzzTemplate;
    }

    /** Returns the fuzz target field, or null when fuzzing is not requested. */
    public FuzzTarget getFuzzTarget() {
        return fuzzTarget;
    }

    /** Returns the payload set names to run against the fuzz target. */
    public List<String> getPayloadSets() {
        return new ArrayList<>(payloadSets);
    }

    /** Returns the consent gate for this run. */
    public ConsentGate getConsentGate() {
        return consentGate;
    }

    /** Returns the time to wait for each reply. */
    public Duration getReplyTimeout() {
        return replyTimeout;
    }

    /** Returns captured frames used for the two-user authorization replay. */
    public List<FrameRecord> getFrames() {
        return new ArrayList<>(frames);
    }

    /** Returns true when id-like values are changed in the foreign user replay. */
    public boolean isChangeIds() {
        return changeIds;
    }

    /** Returns true when the operator consented to replaying write frames. */
    public boolean isAllowWriteReplay() {
        return allowWriteReplay;
    }

    /** Returns the ordered setup macro, or an empty macro. */
    public SetupMacro getSetupMacro() {
        return setupMacro == null ? SetupMacro.empty() : setupMacro;
    }

    /** Returns the OAST callback base URL, or null. */
    public String getOastCallback() {
        return oastCallback;
    }

    /** Returns the cooperative pause/stop control, or null for a synchronous scan. */
    public ScanControl getScanControl() {
        return scanControl;
    }

    /** Returns true when structural JSON/protocol mutations should also run on the template. */
    public boolean isMutationFuzzing() {
        return mutationFuzzing;
    }

    /** Returns a builder copied from these options. */
    public Builder toBuilder() {
        Builder builder =
                new Builder()
                        .runCswsh(runCswsh)
                        .runTransport(runTransport)
                        .sensitiveDataExpected(sensitiveDataExpected)
                        .runAuthReplay(runAuthReplay)
                        .credentialHeader(credentialHeader)
                        .foreignCredentialValue(foreignCredentialValue)
                        .roleCredentials(roleCredentials)
                        .fuzzTemplate(fuzzTemplate)
                        .fuzzTarget(fuzzTarget)
                        .consentGate(consentGate)
                        .replyTimeout(replyTimeout)
                        .frames(frames)
                        .changeIds(changeIds)
                        .allowWriteReplay(allowWriteReplay)
                        .setupMacro(setupMacro)
                        .oastCallback(oastCallback)
                        .scanControl(scanControl)
                        .mutationFuzzing(mutationFuzzing);
        for (String set : payloadSets) {
            builder.addPayloadSet(set);
        }
        return builder;
    }

    /** Creates a builder with every check off and a closed consent gate. */
    public static Builder builder() {
        return new Builder();
    }

    /** Builds a {@link ScenarioOptions}. */
    public static final class Builder {

        private boolean runCswsh;
        private boolean runTransport;
        private boolean sensitiveDataExpected;
        private boolean runAuthReplay;
        private String credentialHeader = "Cookie";
        private String foreignCredentialValue;
        private final List<RoleCredential> roleCredentials = new ArrayList<>();
        private String fuzzTemplate;
        private FuzzTarget fuzzTarget;
        private final List<String> payloadSets = new ArrayList<>();
        private ConsentGate consentGate = ConsentGate.closed();
        private Duration replyTimeout = Duration.ofSeconds(5);
        private final List<FrameRecord> frames = new ArrayList<>();
        private boolean changeIds = true;
        private boolean allowWriteReplay;
        private SetupMacro setupMacro = SetupMacro.empty();
        private String oastCallback;
        private ScanControl scanControl;
        private boolean mutationFuzzing;

        /** Turns on the CSWSH and handshake matrix. */
        public Builder runCswsh(boolean value) {
            this.runCswsh = value;
            return this;
        }

        /** Turns on the fresh-connection transport check. */
        public Builder runTransport(boolean value) {
            this.runTransport = value;
            return this;
        }

        /** Marks the channel as carrying sensitive data, for the transport check. */
        public Builder sensitiveDataExpected(boolean value) {
            this.sensitiveDataExpected = value;
            return this;
        }

        /** Turns on the authorization replay checks. */
        public Builder runAuthReplay(boolean value) {
            this.runAuthReplay = value;
            return this;
        }

        /** Sets the header that carries the session credential. */
        public Builder credentialHeader(String value) {
            this.credentialHeader = value;
            return this;
        }

        /** Sets the test credential that stands in for another user. */
        public Builder foreignCredentialValue(String value) {
            this.foreignCredentialValue = value;
            return this;
        }

        /** Adds one role credential for the authorization role matrix. */
        public Builder addRoleCredential(RoleCredential role) {
            if (role != null) {
                this.roleCredentials.add(role);
            }
            return this;
        }

        /** Replaces the role credentials for the authorization role matrix. */
        public Builder roleCredentials(List<RoleCredential> roles) {
            this.roleCredentials.clear();
            if (roles != null) {
                this.roleCredentials.addAll(roles);
            }
            return this;
        }

        /** Parses and replaces role credentials from a JSON array. */
        public Builder roleCredentialsJson(String json) {
            return roleCredentials(RoleCredential.fromJsonArray(json));
        }

        /** Sets the fuzz template frame payload. */
        public Builder fuzzTemplate(String value) {
            this.fuzzTemplate = value;
            return this;
        }

        /** Sets the fuzz target field. */
        public Builder fuzzTarget(FuzzTarget value) {
            this.fuzzTarget = value;
            return this;
        }

        /** Adds one payload set name to run against the fuzz target. */
        public Builder addPayloadSet(String name) {
            this.payloadSets.add(name);
            return this;
        }

        /** Removes all payload set names. */
        public Builder clearPayloadSets() {
            this.payloadSets.clear();
            return this;
        }

        /** Sets the consent gate for this run. */
        public Builder consentGate(ConsentGate value) {
            this.consentGate = value;
            return this;
        }

        /** Sets the time to wait for each reply. */
        public Builder replyTimeout(Duration value) {
            this.replyTimeout = value;
            return this;
        }

        /** Sets captured frames used for the two-user authorization replay. */
        public Builder frames(List<FrameRecord> value) {
            this.frames.clear();
            if (value != null) {
                this.frames.addAll(value);
            }
            return this;
        }

        /** Sets whether id-like values change in the foreign user replay. */
        public Builder changeIds(boolean value) {
            this.changeIds = value;
            return this;
        }

        /** Sets whether write frames may be replayed. */
        public Builder allowWriteReplay(boolean value) {
            this.allowWriteReplay = value;
            return this;
        }

        /** Sets the setup macro from its JSON array text. */
        public Builder setupFrames(String json) {
            this.setupMacro = SetupMacro.fromJson(json);
            return this;
        }

        /** Sets the setup macro. */
        public Builder setupMacro(SetupMacro value) {
            this.setupMacro = value == null ? SetupMacro.empty() : value;
            return this;
        }

        /** Sets the OAST callback base URL used to replace the OAST placeholder. */
        public Builder oastCallback(String value) {
            this.oastCallback = value;
            return this;
        }

        /** Sets the cooperative pause/stop control. */
        public Builder scanControl(ScanControl value) {
            this.scanControl = value;
            return this;
        }

        /** Enables structural mutation fuzzing on the template frame. */
        public Builder mutationFuzzing(boolean value) {
            this.mutationFuzzing = value;
            return this;
        }

        /** Builds the options. */
        public ScenarioOptions build() {
            return new ScenarioOptions(this);
        }
    }
}
