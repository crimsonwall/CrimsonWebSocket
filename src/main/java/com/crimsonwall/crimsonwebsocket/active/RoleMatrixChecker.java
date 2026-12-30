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
package com.crimsonwall.crimsonwebsocket.active;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Replays captured client frames against several test roles. Each role opens its own foreign
 * session and is compared with the original user baseline. Credential values are masked in all
 * findings and warnings.
 */
public final class RoleMatrixChecker {

    /** Aggregated role matrix outcome. */
    public static final class Report {
        private final List<AuthorizationReplayResult> results;
        private final List<Finding> findings;
        private final List<String> warnings;

        Report(
                List<AuthorizationReplayResult> results,
                List<Finding> findings,
                List<String> warnings) {
            this.results = List.copyOf(results);
            this.findings = List.copyOf(findings);
            this.warnings = List.copyOf(warnings);
        }

        public List<AuthorizationReplayResult> getResults() {
            return new ArrayList<>(results);
        }

        public List<Finding> getFindings() {
            return new ArrayList<>(findings);
        }

        public List<String> getWarnings() {
            return new ArrayList<>(warnings);
        }
    }

    private final ActiveWsClient client;
    private final Duration replyTimeout;
    private final boolean changeIds;
    private final boolean allowWrites;

    private Runnable checkpoint = () -> {};

    /** Sets the step that runs before each frame. It throws to stop the replay. */
    public RoleMatrixChecker withCheckpoint(Runnable step) {
        this.checkpoint = step == null ? () -> {} : step;
        return this;
    }

    /** Creates a role matrix checker with the default policy. */
    public RoleMatrixChecker(ActiveWsClient client) {
        this(client, Duration.ofSeconds(5), false, false);
    }

    /**
     * Creates a role matrix checker.
     *
     * @param client active client used for each fresh session
     * @param replyTimeout time to wait for each reply
     * @param changeIds true to mutate id-like fields in the foreign payload
     * @param allowWrites true only with consent for replaying write frames
     */
    public RoleMatrixChecker(
            ActiveWsClient client,
            Duration replyTimeout,
            boolean changeIds,
            boolean allowWrites) {
        this.client = client;
        this.replyTimeout = replyTimeout == null ? Duration.ofSeconds(5) : replyTimeout;
        this.changeIds = changeIds;
        this.allowWrites = allowWrites;
    }

    /**
     * Runs the role matrix.
     *
     * @param baseline captured handshake baseline
     * @param channelId channel id, or -1
     * @param roles roles to test
     * @param frames captured frames
     * @return aggregated rows, findings and warnings
     */
    public Report run(
            HandshakeContext baseline,
            int channelId,
            List<RoleCredential> roles,
            List<FrameRecord> frames) {
        List<AuthorizationReplayResult> results = new ArrayList<>();
        List<Finding> findings = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        if (roles == null || roles.isEmpty()) {
            warnings.add("Role matrix skipped: no roleCredentials given.");
            return new Report(results, findings, warnings);
        }
        AuthReplayChecker checker =
                new AuthReplayChecker(client, replyTimeout, changeIds, allowWrites)
                        .withCheckpoint(checkpoint);
        for (RoleCredential role : roles) {
            AuthReplayChecker.ReplayReport report =
                    checker.checkForeignDetailed(
                            baseline, channelId, role.getHeader(), role.getValue(), frames);
            for (AuthorizationReplayResult row : report.getResults()) {
                results.add(
                        new AuthorizationReplayResult(
                                row.getFrameId(),
                                row.getStatus(),
                                "role " + role.getName() + ": " + row.getDetail()));
            }
            for (String warning : report.getWarnings()) {
                warnings.add("role " + role.getName() + ": " + warning);
            }
            report.getFinding().ifPresent(finding -> findings.add(roleFinding(finding, role)));
        }
        return new Report(results, findings, warnings);
    }

    private static Finding roleFinding(Finding finding, RoleCredential role) {
        String masked = AuthReplayChecker.maskedCredential(role.getHeader(), role.getValue());
        String evidence =
                "role '"
                        + role.getName()
                        + "' ("
                        + masked
                        + "): "
                        + (finding.getEvidence() == null ? "" : finding.getEvidence());
        return finding.toBuilder()
                .title("Role '" + role.getName() + "' received the original user's reply")
                .description(
                        (finding.getDescription() == null ? "" : finding.getDescription())
                                + " The replayed test credential belonged to role '"
                                + role.getName()
                                + "'.")
                .evidence(evidence)
                .build();
    }
}
