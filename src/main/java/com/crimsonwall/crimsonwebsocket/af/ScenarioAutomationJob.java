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
package com.crimsonwall.crimsonwebsocket.af;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import com.crimsonwall.crimsonwebsocket.active.RoleCredential;
import org.zaproxy.addon.automation.AutomationJobException;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.scenario.ScanCoverage;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioRunner;
import com.crimsonwall.crimsonwebsocket.ui.analyze.FindingExport;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.zaproxy.addon.automation.AutomationData;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.jobs.JobData;
import org.zaproxy.addon.automation.jobs.JobUtils;
import org.zaproxy.addon.automation.tests.AbstractAutomationTest;
import org.zaproxy.addon.automation.tests.AutomationAlertTest;

/**
 * Automation Framework job. It loads a profile, runs a {@link ScenarioRunner} and reports each
 * finding to the plan progress.
 *
 * <p>The job type is {@code crimsonwebsocket-scenario}. Each finding also goes to the finding
 * sink of the extension, so ZAP raises an alert for it. Only {@link
 * ExtensionCrimsonWebSocketAutomation} creates this class. It needs the automation add-on.
 *
 * <p>Plan example:
 *
 * <pre>
 * - type: crimsonwebsocket-scenario
 *   parameters:
 *     channelId: 3
 *     profile: crimson-profile.json
 * </pre>
 */
public class ScenarioAutomationJob extends AutomationJob {

    /** The job type name in a plan. */
    public static final String JOB_NAME = "crimsonwebsocket-scenario";

    private final ExtensionCrimsonWebSocket extension;
    private final Parameters parameters = new Parameters();
    private final Data data;

    /**
     * Creates the job.
     *
     * @param extension the extension that gives the channels and the finding sink
     */
    public ScenarioAutomationJob(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;
        this.data = new Data(this, parameters);
    }

    @Override
    public AutomationJob newJob() throws AutomationJobException {
        return new ScenarioAutomationJob(extension);
    }

    @Override
    public String getTemplateDataMin() {
        return "- type: " + JOB_NAME + "\n"
                + "  parameters:\n"
                + "    urlRegex: \"https://crimsonwall.com/.*\"\n";
    }

    @Override
    public String getTemplateDataMax() {
        return "- type: " + JOB_NAME + "\n"
                + "  parameters:\n"
                + "    urlRegex: \"https://crimsonwall.com/.*\"\n"
                + "    uri: \"wss://crimsonwall.com/ws\"\n"
                + "    origin: \"https://crimsonwall.com\"\n"
                + "    profile: \"\"\n"
                + "    credentialHeader: \"Cookie\"\n"
                + "    credentialValue: \"\"\n"
                + "    foreignCredentialValue: \"\"\n"
                + "    roleCredentials: \"[]\"\n"
                + "    changeIds: false\n"
                + "    allowWriteReplay: false\n"
                + "    runCswsh: true\n"
                + "    runTransport: true\n"
                + "    runAuthReplay: true\n"
                + "    sensitiveDataExpected: false\n"
                + "    destructiveConsent: false\n"
                + "    insecureTls: false\n"
                + "    template: \"\"\n"
                + "    targetMode: \"jsonPath\"\n"
                + "    targetExpression: \"\"\n"
                + "    payloadSet: \"sqli\"\n"
                + "    mutationFuzzing: false\n"
                + "    replyTimeoutMs: 5000\n"
                + "    setupFrames: \"[]\"\n"
                + "    oastCallback: \"\"\n"
                + "    exportFile: \"\"\n"
                + "    exportFormat: \"\"\n";
    }

    @Override
    public int addDefaultTests(AutomationProgress progress) {
        int added = 0;
        for (Map.Entry<String, Integer> entry :
                com.crimsonwall.crimsonwebsocket.analyze.AlertFindingSink.knownPluginIds()
                        .entrySet()) {
            try {
                AutomationAlertTest test = new AutomationAlertTest(this, progress);
                test.getData().setScanRuleId(entry.getValue());
                test.getData().setAction(AutomationAlertTest.ACTION_PASS_IF_ABSENT);
                test.getData().setOnFail(AbstractAutomationTest.OnFail.ERROR);
                test.setName("Crimson WebSocket " + entry.getKey() + " alert absent");
                addTest(test);
                added++;
            } catch (RuntimeException e) {
                progress.warn(
                        "Cannot add default alert test for "
                                + entry.getKey()
                                + ": "
                                + e.getMessage());
            }
        }
        return added;
    }

    @Override
    public void verifyParameters(AutomationProgress progress) {
        Map<?, ?> jobData = getJobData();
        if (jobData == null) {
            return;
        }
        JobUtils.applyParamsToObject(
                (Map<?, ?>) jobData.get("parameters"), parameters, getName(), null, progress);
        if (parameters.getUrlRegex() != null && !parameters.getUrlRegex().isBlank()) {
            try {
                java.util.regex.Pattern.compile(parameters.getUrlRegex());
            } catch (RuntimeException e) {
                progress.error("Invalid urlRegex: " + e.getMessage());
            }
        }
        Long timeout = parameters.getReplyTimeoutMs();
        if (timeout != null && (timeout < 1 || timeout > 600_000)) {
            progress.error("replyTimeoutMs must be between 1 and 600000");
        }
        if (parameters.getSetupFrames() != null && !parameters.getSetupFrames().isBlank()) {
            try {
                com.crimsonwall.crimsonwebsocket.scenario.SetupMacro.fromJson(
                        parameters.getSetupFrames());
            } catch (RuntimeException e) {
                progress.error("Invalid setupFrames: " + e.getMessage());
            }
        }
        if (parameters.getRoleCredentials() != null
                && !parameters.getRoleCredentials().isBlank()) {
            try {
                RoleCredential.fromJsonArray(parameters.getRoleCredentials());
            } catch (RuntimeException e) {
                progress.error("Invalid roleCredentials: " + e.getMessage());
            }
        }
        if (parameters.getExportFormat() != null && !parameters.getExportFormat().isBlank()) {
            String format = parameters.getExportFormat().trim().toLowerCase(Locale.ROOT);
            if (!supportedExportFormat(format)) {
                progress.error("exportFormat must be csv, json, sarif or junit");
            }
            if (parameters.getExportFile() == null || parameters.getExportFile().isBlank()) {
                progress.error("exportFile is required when exportFormat is set");
            }
        }
    }

    private static boolean supportedExportFormat(String format) {
        return "csv".equals(format)
                || "json".equals(format)
                || "sarif".equals(format)
                || "junit".equals(format);
    }

    @Override
    public void applyParameters(AutomationProgress progress) {
        verifyParameters(progress);
    }

    @Override
    public void runJob(AutomationEnvironment env, AutomationProgress progress) {
        try {
            Profile profile;
            if (parameters.getProfile() == null || parameters.getProfile().isBlank()) {
                profile = extension == null ? null : extension.getActiveProfile();
                if (profile == null) {
                    profile = ScenarioJobSupport.loadProfile(null);
                }
            } else {
                profile = ScenarioJobSupport.loadProfile(parameters.getProfile());
            }
            List<ChannelTarget> targets = resolveTargets(progress);
            if (targets.isEmpty()) {
                return;
            }
            List<Finding> allFindings = new ArrayList<>();
            ScanCoverage coverage = ScanCoverage.empty();
            int completed = 0;
            for (ChannelTarget target : targets) {
                HandshakeContext captured = target.captured;
                HandshakeContext baseline =
                        HandshakeCapture.merge(
                                captured,
                                parameters.getUri(),
                                parameters.getOrigin(),
                                parameters.getCredentialHeader(),
                                parameters.getCredentialValue());
                if (baseline == null) {
                    progress.error(
                            "Channel "
                                    + target.channelId
                                    + " has no captured handshake and no uri was given.");
                    continue;
                }
                ScenarioOptions options =
                        buildOptions(profile, target.channelId, captured, baseline, progress);
                if (options == null) {
                    return;
                }
                ScenarioResult result =
                        new ScenarioRunner(
                                        new ActiveWsClient(
                                                Duration.ofSeconds(10),
                                                Boolean.TRUE.equals(parameters.getInsecureTls())),
                                        extension.getFindingSink())
                                .run(baseline, target.channelId, profile, options);
                report(result, progress, target.channelId);
                allFindings.addAll(result.getFindings());
                coverage =
                        coverage
                                .merge(result.getCoverage())
                                .withChannel(target.channelId);
                completed++;
            }
            if (completed == 0) {
                progress.error("No Crimson WebSocket scenario could run.");
                return;
            }
            progress.info(
                    "Crimson WebSocket completed "
                            + completed
                            + " channel(s). Coverage: "
                            + coverage.summary());
            exportIfRequested(allFindings, progress);
        } catch (IOException | RuntimeException e) {
            progress.error("Crimson WebSocket scenario failed: " + e.getMessage());
        }
    }

    private static final class ChannelTarget {
        final int channelId;
        final HandshakeContext captured;

        ChannelTarget(int channelId, HandshakeContext captured) {
            this.channelId = channelId;
            this.captured = captured;
        }
    }

    private List<ChannelTarget> resolveTargets(AutomationProgress progress) {
        int explicitChannel = parameters.getChannelId() == null ? -1 : parameters.getChannelId();
        if (explicitChannel >= 0) {
            HandshakeContext captured =
                    HandshakeCapture.forChannel(extension, explicitChannel).orElse(null);
            if (captured == null && (parameters.getUri() == null || parameters.getUri().isBlank())) {
                progress.error("Channel " + explicitChannel + " has no captured handshake.");
                return List.of();
            }
            return List.of(new ChannelTarget(explicitChannel, captured));
        }
        String regex = parameters.getUrlRegex();
        if (regex == null || regex.isBlank()) {
            return List.of(new ChannelTarget(-1, null));
        }
        java.util.regex.Pattern pattern;
        try {
            pattern = java.util.regex.Pattern.compile(regex);
        } catch (RuntimeException e) {
            progress.error("Invalid urlRegex: " + e.getMessage());
            return List.of();
        }
        List<ChannelTarget> out = new ArrayList<>();
        if (extension != null) {
            for (WebSocketChannelDTO channel : extension.allChannels()) {
                if (channel.getId() == null || channel.getUrl() == null) {
                    continue;
                }
                String url = channel.getUrl();
                boolean matches = pattern.matcher(url).find();
                if (!matches) {
                    try {
                        matches =
                                pattern.matcher(HandshakeCapture.toWsUri(url).toString()).find();
                    } catch (RuntimeException ignored) {
                        // Keep the direct URL match result.
                    }
                }
                if (!matches) {
                    continue;
                }
                HandshakeContext captured =
                        HandshakeCapture.forChannel(extension, channel.getId()).orElse(null);
                out.add(new ChannelTarget(channel.getId(), captured));
            }
        }
        if (out.isEmpty()) {
            progress.error("No captured channel matches urlRegex: " + regex);
        }
        return out;
    }

    private ScenarioOptions buildOptions(
            Profile profile,
            int channelId,
            HandshakeContext captured,
            HandshakeContext baseline,
            AutomationProgress progress) {
        ScenarioOptions.Builder options =
                ScenarioOptions.builder()
                        .runCswsh(parameters.getRunCswsh() == null || parameters.getRunCswsh())
                        .runTransport(
                                parameters.getRunTransport() == null
                                        || parameters.getRunTransport())
                        .runAuthReplay(
                                parameters.getRunAuthReplay() == null
                                        || parameters.getRunAuthReplay())
                        .sensitiveDataExpected(
                                Boolean.TRUE.equals(parameters.getSensitiveDataExpected()))
                        .consentGate(
                                new com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate(
                                        Boolean.TRUE.equals(parameters.getDestructiveConsent())))
                        .credentialHeader(
                                parameters.getCredentialHeader() == null
                                                || parameters.getCredentialHeader().isBlank()
                                        ? "Cookie"
                                        : parameters.getCredentialHeader())
                        .replyTimeout(
                                parameters.getReplyTimeoutMs() == null
                                        ? Duration.ofSeconds(5)
                                        : Duration.ofMillis(parameters.getReplyTimeoutMs()));
        if (parameters.getForeignCredentialValue() != null) {
            options.foreignCredentialValue(parameters.getForeignCredentialValue());
        }
        if (parameters.getRoleCredentials() != null
                && !parameters.getRoleCredentials().isBlank()) {
            options.roleCredentialsJson(parameters.getRoleCredentials());
        }
        if (extension != null && channelId >= 0) {
            // Captured frames can hold tokens. Send them only to the captured endpoint.
            if (mayUseCapturedFrames(captured, baseline)) {
                options.frames(
                        extension
                                .getStore()
                                .list(channelId, 0L, extension.getStore().getMaxFrames()));
            } else {
                progress.warn(
                        "Channel "
                                + channelId
                                + ": captured frames not used. The target is another endpoint.");
            }
        }
        options.changeIds(parameters.getChangeIds() != null && parameters.getChangeIds());
        options.allowWriteReplay(Boolean.TRUE.equals(parameters.getAllowWriteReplay()));
        if (parameters.getSetupFrames() != null && !parameters.getSetupFrames().isBlank()) {
            options.setupFrames(parameters.getSetupFrames());
        }
        if (parameters.getOastCallback() != null && !parameters.getOastCallback().isBlank()) {
            options.oastCallback(parameters.getOastCallback());
        }
        boolean mutation = Boolean.TRUE.equals(parameters.getMutationFuzzing());
        options.mutationFuzzing(mutation);
        if (parameters.getTemplate() != null && !parameters.getTemplate().isBlank()) {
            options.fuzzTemplate(parameters.getTemplate());
            String targetExpr = parameters.getTargetExpression();
            String mode = parameters.getTargetMode() == null ? "regex" : parameters.getTargetMode();
            if (targetExpr != null && !targetExpr.isBlank()) {
                options.fuzzTarget(
                        "jsonPath".equalsIgnoreCase(mode)
                                ? FuzzTarget.jsonPath(targetExpr)
                                : FuzzTarget.regex(targetExpr));
            }
            String set = parameters.getPayloadSet();
            if (set != null && !set.isBlank()) {
                if (targetExpr == null || targetExpr.isBlank()) {
                    progress.error("Payload fuzzing needs targetExpression when template is given.");
                    return null;
                }
                if (!profile.getPayloadSets().containsKey(set)) {
                    progress.error("Unknown payload set: " + set);
                    return null;
                }
                options.addPayloadSet(set);
            } else if (!mutation) {
                if (targetExpr == null || targetExpr.isBlank()) {
                    progress.error("Fuzzing needs targetExpression when template is given.");
                    return null;
                }
                set = "sqli";
                if (!profile.getPayloadSets().containsKey(set)) {
                    progress.error("Unknown payload set: " + set);
                    return null;
                }
                options.addPayloadSet(set);
            }
        }
        return options.build();
    }

    /** Returns true when the target is the endpoint that the frames came from. */
    static boolean mayUseCapturedFrames(HandshakeContext captured, HandshakeContext baseline) {
        return captured != null
                && baseline != null
                && HandshakeCapture.sameEndpoint(captured.getUri(), baseline.getUri());
    }

    private void exportIfRequested(List<Finding> findings, AutomationProgress progress) {
        String file = parameters.getExportFile();
        if (file == null || file.isBlank()) {
            return;
        }
        String format = parameters.getExportFormat();
        if (format == null || format.isBlank()) {
            format = inferExportFormat(file);
        }
        format = format.trim().toLowerCase(Locale.ROOT);
        if (!supportedExportFormat(format)) {
            progress.error("exportFormat must be csv, json, sarif or junit");
            return;
        }
        try {
            Path path = Path.of(file.trim());
            Path parent = path.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(
                    path, FindingExport.format(findings, format), StandardCharsets.UTF_8);
            progress.info(
                    "Crimson WebSocket exported "
                            + findings.size()
                            + " finding(s) as "
                            + format
                            + " to "
                            + path.toAbsolutePath());
        } catch (IOException | RuntimeException e) {
            progress.error("Crimson WebSocket export failed: " + e.getMessage());
        }
    }

    private static String inferExportFormat(String file) {
        String lower = file.trim().toLowerCase(Locale.ROOT);
        if (lower.endsWith(".sarif") || lower.endsWith(".sarif.json")) {
            return "sarif";
        }
        if (lower.endsWith(".xml")) {
            return "junit";
        }
        if (lower.endsWith(".csv")) {
            return "csv";
        }
        return "json";
    }

    /** Writes each finding to the progress. A medium or high finding is a warning. */
    private static void report(ScenarioResult result, AutomationProgress progress, int channelId) {
        progress.info(
                "Crimson WebSocket channel "
                        + channelId
                        + " found "
                        + result.getFindings().size()
                        + " finding(s).");
        for (String warning : result.getWarnings()) {
            progress.warn("Crimson WebSocket: " + warning);
        }
        progress.info(
                "Crimson WebSocket fuzz results: " + result.getFuzzResults().size() + ".");
        for (Finding finding : result.getFindings()) {
            String line =
                    "["
                            + finding.getSeverity()
                            + "] "
                            + finding.getCheckId()
                            + ": "
                            + finding.getTitle()
                            + " ("
                            + finding.getEvidence()
                            + ")";
            if (finding.getSeverity() == Severity.HIGH || finding.getSeverity() == Severity.MEDIUM) {
                progress.warn(line);
            } else {
                progress.info(line);
            }
        }
    }

    @Override
    public String getType() {
        return JOB_NAME;
    }

    @Override
    public Order getOrder() {
        return Order.ATTACK;
    }

    @Override
    public Object getParamMethodObject() {
        return null;
    }

    @Override
    public String getParamMethodName() {
        return null;
    }

    @Override
    public String getSummary() {
        return "Crimson WebSocket scenario";
    }

    @Override
    public Data getData() {
        return data;
    }

    @Override
    public Parameters getParameters() {
        return parameters;
    }

    /** Job data. It holds the parameters. */
    public static class Data extends JobData {
        private final Parameters parameters;

        /**
         * Creates the data.
         *
         * @param job the owner job
         * @param parameters the job parameters
         */
        public Data(AutomationJob job, Parameters parameters) {
            super(job);
            this.parameters = parameters;
        }

        /** Returns the job parameters. */
        public Parameters getParameters() {
            return parameters;
        }
    }

    /** Job parameters. A null value means the default. */
    public static class Parameters extends AutomationData {
        private Integer channelId;
        private String uri;
        private String origin;
        private String profile;
        private String urlRegex;
        private Boolean insecureTls;
        private Boolean changeIds;
        private Boolean allowWriteReplay;
        private String setupFrames;
        private String oastCallback;
        private String credentialHeader;
        private String credentialValue;
        private String foreignCredentialValue;
        private String roleCredentials;
        private Boolean runCswsh;
        private Boolean runTransport;
        private Boolean runAuthReplay;
        private Boolean sensitiveDataExpected;
        private Boolean destructiveConsent;
        private String template;
        private String targetMode;
        private String targetExpression;
        private String payloadSet;
        private Boolean mutationFuzzing;
        private Long replyTimeoutMs;
        private String exportFile;
        private String exportFormat;

        public Integer getChannelId() {
            return channelId;
        }

        public void setChannelId(Integer value) {
            this.channelId = value;
        }

        public String getUri() {
            return uri;
        }

        public void setUri(String value) {
            this.uri = value;
        }

        public String getOrigin() {
            return origin;
        }

        public void setOrigin(String value) {
            this.origin = value;
        }

        public String getProfile() {
            return profile;
        }

        public void setProfile(String value) {
            this.profile = value;
        }

        public String getUrlRegex() {
            return urlRegex;
        }

        public void setUrlRegex(String value) {
            this.urlRegex = value;
        }

        public Boolean getInsecureTls() {
            return insecureTls;
        }

        public void setInsecureTls(Boolean value) {
            this.insecureTls = value;
        }

        public Boolean getChangeIds() {
            return changeIds;
        }

        public void setChangeIds(Boolean value) {
            this.changeIds = value;
        }

        public Boolean getAllowWriteReplay() {
            return allowWriteReplay;
        }

        public void setAllowWriteReplay(Boolean value) {
            this.allowWriteReplay = value;
        }

        public String getSetupFrames() {
            return setupFrames;
        }

        public void setSetupFrames(String value) {
            this.setupFrames = value;
        }

        public String getOastCallback() {
            return oastCallback;
        }

        public void setOastCallback(String value) {
            this.oastCallback = value;
        }

        public String getCredentialHeader() {
            return credentialHeader;
        }

        public void setCredentialHeader(String value) {
            this.credentialHeader = value;
        }

        public String getCredentialValue() {
            return credentialValue;
        }

        public void setCredentialValue(String value) {
            this.credentialValue = value;
        }

        public String getForeignCredentialValue() {
            return foreignCredentialValue;
        }

        public void setForeignCredentialValue(String value) {
            this.foreignCredentialValue = value;
        }

        public String getRoleCredentials() {
            return roleCredentials;
        }

        public void setRoleCredentials(String value) {
            this.roleCredentials = value;
        }

        public Boolean getRunCswsh() {
            return runCswsh;
        }

        public void setRunCswsh(Boolean value) {
            this.runCswsh = value;
        }

        public Boolean getRunTransport() {
            return runTransport;
        }

        public void setRunTransport(Boolean value) {
            this.runTransport = value;
        }

        public Boolean getRunAuthReplay() {
            return runAuthReplay;
        }

        public void setRunAuthReplay(Boolean value) {
            this.runAuthReplay = value;
        }

        public Boolean getSensitiveDataExpected() {
            return sensitiveDataExpected;
        }

        public void setSensitiveDataExpected(Boolean value) {
            this.sensitiveDataExpected = value;
        }

        public Boolean getDestructiveConsent() {
            return destructiveConsent;
        }

        public void setDestructiveConsent(Boolean value) {
            this.destructiveConsent = value;
        }

        public String getTemplate() {
            return template;
        }

        public void setTemplate(String value) {
            this.template = value;
        }

        public String getTargetMode() {
            return targetMode;
        }

        public void setTargetMode(String value) {
            this.targetMode = value;
        }

        public String getTargetExpression() {
            return targetExpression;
        }

        public void setTargetExpression(String value) {
            this.targetExpression = value;
        }

        public String getPayloadSet() {
            return payloadSet;
        }

        public void setPayloadSet(String value) {
            this.payloadSet = value;
        }

        public Boolean getMutationFuzzing() {
            return mutationFuzzing;
        }

        public void setMutationFuzzing(Boolean value) {
            this.mutationFuzzing = value;
        }

        public Long getReplyTimeoutMs() {
            return replyTimeoutMs;
        }

        public void setReplyTimeoutMs(Long value) {
            this.replyTimeoutMs = value;
        }

        public String getExportFile() {
            return exportFile;
        }

        public void setExportFile(String value) {
            this.exportFile = value;
        }

        public String getExportFormat() {
            return exportFormat;
        }

        public void setExportFormat(String value) {
            this.exportFormat = value;
        }
    }
}
