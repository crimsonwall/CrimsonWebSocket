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

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.analyze.ProfilePaths;
import com.crimsonwall.crimsonwebsocket.core.ApiModule;
import com.crimsonwall.crimsonwebsocket.fuzz.ConsentGate;
import com.crimsonwall.crimsonwebsocket.fuzz.DestructiveTestResult;
import com.crimsonwall.crimsonwebsocket.fuzz.DestructiveTests;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzResult;
import com.crimsonwall.crimsonwebsocket.fuzz.FuzzTarget;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import com.crimsonwall.crimsonwebsocket.profile.ProfileLoader;
import com.crimsonwall.crimsonwebsocket.scenario.ScanControl;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioOptions;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioResult;
import com.crimsonwall.crimsonwebsocket.scenario.ScenarioRunner;
import java.io.IOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.sf.json.JSONObject;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * API module for the active test, fuzz and scenario endpoints.
 *
 * <p>This module owns {@code activeTest}, {@code fuzz} and {@code runScenario}. It registers
 * itself with {@link com.crimsonwall.crimsonwebsocket.api.CrimsonWebSocketAPI#addModule}; it does
 * not add a branch to the main API switch.
 */
public final class ActiveApiModule implements ApiModule {

    private static final String ACTION_ACTIVE_TEST = "activeTest";
    private static final String ACTION_FUZZ = "fuzz";
    private static final String ACTION_RUN_SCENARIO = "runScenario";
    private static final String ACTION_DESTRUCTIVE_TEST = "destructiveTest";
    private static final String ACTION_LOGOUT_TEST = "logoutTest";
    private static final String ACTION_START_SCAN = "startScan";
    private static final String ACTION_SCAN_STATUS = "scanStatus";
    private static final String ACTION_PAUSE_SCAN = "pauseScan";
    private static final String ACTION_RESUME_SCAN = "resumeScan";
    private static final String ACTION_STOP_SCAN = "stopScan";
    private static final String ACTION_SCAN_CHANNEL = "scanChannel";
    private static final String ACTION_CANCEL_ALL_SCANS = "cancelAllScans";
    private static final String VIEW_SCANS = "scans";
    private static final String VIEW_SCAN_RESULT = "scanResult";

    private static final String PARAM_URI = "uri";
    private static final String PARAM_CHANNEL_ID = "channelId";
    private static final String PARAM_ORIGIN = "origin";
    private static final String PARAM_CREDENTIAL_HEADER = "credentialHeader";
    private static final String PARAM_CREDENTIAL_VALUE = "credentialValue";
    private static final String PARAM_FOREIGN_CREDENTIAL_VALUE = "foreignCredentialValue";
    private static final String PARAM_ROLE_CREDENTIALS = "roleCredentials";
    private static final String PARAM_RUN_CSWSH = "runCswsh";
    private static final String PARAM_RUN_TRANSPORT = "runTransport";
    private static final String PARAM_SENSITIVE = "sensitiveDataExpected";
    private static final String PARAM_RUN_AUTH_REPLAY = "runAuthReplay";
    private static final String PARAM_TEMPLATE = "template";
    private static final String PARAM_TARGET_MODE = "targetMode";
    private static final String PARAM_TARGET_EXPRESSION = "targetExpression";
    private static final String PARAM_PAYLOAD_SET = "payloadSet";
    private static final String PARAM_PROFILE_PATH = "profilePath";
    private static final String PARAM_DESTRUCTIVE_CONSENT = "destructiveConsent";
    private static final String PARAM_INSECURE_TLS = "insecureTls";
    private static final String PARAM_REPLY_TIMEOUT_MS = "replyTimeoutMs";
    private static final String PARAM_MUTATION_FUZZING = "mutationFuzzing";
    private static final String PARAM_CHANGE_IDS = "changeIds";
    private static final String PARAM_ALLOW_WRITE_REPLAY = "allowWriteReplay";
    private static final String PARAM_SETUP_FRAMES = "setupFrames";
    private static final String PARAM_OAST_CALLBACK = "oastCallback";
    private static final String PARAM_LOGOUT_URL = "logoutUrl";
    private static final String PARAM_LOGOUT_METHOD = "logoutMethod";
    private static final String PARAM_PROBE_FRAME = "probeFrame";
    private static final String PARAM_SCAN_ID = "scanId";
    private static final String PARAM_TEST_TYPE = "type";
    private static final String PARAM_COUNT = "count";
    private static final String PARAM_SIZE_BYTES = "sizeBytes";

    private final ExtensionCrimsonWebSocket extension;

    /**
     * Creates the module.
     *
     * @param extension owner extension, used for the finding sink
     */
    public ActiveApiModule(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;
    }

    @Override
    public List<ApiView> views() {
        return List.of(
                new ApiView(VIEW_SCANS),
                new ApiView(VIEW_SCAN_RESULT, new String[] {PARAM_SCAN_ID}));
    }

    @Override
    public List<ApiAction> actions() {
        return List.of(
                new ApiAction(
                        ACTION_ACTIVE_TEST,
                        new String[] {},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_FOREIGN_CREDENTIAL_VALUE,
                            PARAM_ROLE_CREDENTIALS,
                            PARAM_RUN_CSWSH,
                            PARAM_RUN_TRANSPORT,
                            PARAM_SENSITIVE,
                            PARAM_RUN_AUTH_REPLAY,
                            PARAM_CHANGE_IDS,
                            PARAM_ALLOW_WRITE_REPLAY,
                            PARAM_SETUP_FRAMES,
                            PARAM_OAST_CALLBACK,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                new ApiAction(
                        ACTION_FUZZ,
                        new String[] {PARAM_TEMPLATE, PARAM_TARGET_MODE, PARAM_TARGET_EXPRESSION, PARAM_PAYLOAD_SET},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_PROFILE_PATH,
                            PARAM_DESTRUCTIVE_CONSENT,
                            PARAM_SETUP_FRAMES,
                            PARAM_OAST_CALLBACK,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                new ApiAction(
                        ACTION_RUN_SCENARIO,
                        new String[] {},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_FOREIGN_CREDENTIAL_VALUE,
                            PARAM_ROLE_CREDENTIALS,
                            PARAM_RUN_CSWSH,
                            PARAM_RUN_TRANSPORT,
                            PARAM_SENSITIVE,
                            PARAM_RUN_AUTH_REPLAY,
                            PARAM_CHANGE_IDS,
                            PARAM_ALLOW_WRITE_REPLAY,
                            PARAM_SETUP_FRAMES,
                            PARAM_OAST_CALLBACK,
                            PARAM_TEMPLATE,
                            PARAM_TARGET_MODE,
                            PARAM_TARGET_EXPRESSION,
                            PARAM_PAYLOAD_SET,
                            PARAM_PROFILE_PATH,
                            PARAM_DESTRUCTIVE_CONSENT,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                new ApiAction(
                        ACTION_DESTRUCTIVE_TEST,
                        new String[] {PARAM_TEST_TYPE},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_COUNT,
                            PARAM_SIZE_BYTES,
                            PARAM_DESTRUCTIVE_CONSENT,
                            PARAM_INSECURE_TLS
                        }),
                new ApiAction(
                        ACTION_LOGOUT_TEST,
                        new String[] {},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_LOGOUT_URL,
                            PARAM_LOGOUT_METHOD,
                            PARAM_PROBE_FRAME,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                        new ApiAction(
                        ACTION_START_SCAN,
                        new String[] {},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_FOREIGN_CREDENTIAL_VALUE,
                            PARAM_ROLE_CREDENTIALS,
                            PARAM_RUN_CSWSH,
                            PARAM_RUN_TRANSPORT,
                            PARAM_SENSITIVE,
                            PARAM_RUN_AUTH_REPLAY,
                            PARAM_CHANGE_IDS,
                            PARAM_ALLOW_WRITE_REPLAY,
                            PARAM_SETUP_FRAMES,
                            PARAM_OAST_CALLBACK,
                            PARAM_TEMPLATE,
                            PARAM_TARGET_MODE,
                            PARAM_TARGET_EXPRESSION,
                            PARAM_PAYLOAD_SET,
                            PARAM_PROFILE_PATH,
                            PARAM_DESTRUCTIVE_CONSENT,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                new ApiAction(ACTION_SCAN_STATUS, new String[] {PARAM_SCAN_ID}),
                new ApiAction(ACTION_PAUSE_SCAN, new String[] {PARAM_SCAN_ID}),
                new ApiAction(ACTION_RESUME_SCAN, new String[] {PARAM_SCAN_ID}),
                new ApiAction(ACTION_STOP_SCAN, new String[] {PARAM_SCAN_ID}),
                new ApiAction(
                        ACTION_SCAN_CHANNEL,
                        new String[] {},
                        new String[] {
                            PARAM_URI,
                            PARAM_CHANNEL_ID,
                            PARAM_ORIGIN,
                            PARAM_CREDENTIAL_HEADER,
                            PARAM_CREDENTIAL_VALUE,
                            PARAM_FOREIGN_CREDENTIAL_VALUE,
                            PARAM_ROLE_CREDENTIALS,
                            PARAM_RUN_CSWSH,
                            PARAM_RUN_TRANSPORT,
                            PARAM_SENSITIVE,
                            PARAM_RUN_AUTH_REPLAY,
                            PARAM_CHANGE_IDS,
                            PARAM_ALLOW_WRITE_REPLAY,
                            PARAM_SETUP_FRAMES,
                            PARAM_OAST_CALLBACK,
                            PARAM_PROFILE_PATH,
                            PARAM_DESTRUCTIVE_CONSENT,
                            PARAM_INSECURE_TLS,
                            PARAM_REPLY_TIMEOUT_MS,
                            PARAM_MUTATION_FUZZING
                        }),
                new ApiAction(ACTION_CANCEL_ALL_SCANS));
    }

    @Override
    public boolean owns(String name) {
        return ACTION_ACTIVE_TEST.equals(name)
                || ACTION_FUZZ.equals(name)
                || ACTION_RUN_SCENARIO.equals(name)
                || ACTION_DESTRUCTIVE_TEST.equals(name)
                || ACTION_LOGOUT_TEST.equals(name)
                || ACTION_START_SCAN.equals(name)
                || ACTION_SCAN_STATUS.equals(name)
                || ACTION_PAUSE_SCAN.equals(name)
                || ACTION_RESUME_SCAN.equals(name)
                || ACTION_STOP_SCAN.equals(name)
                || ACTION_SCAN_CHANNEL.equals(name)
                || ACTION_CANCEL_ALL_SCANS.equals(name)
                || VIEW_SCANS.equals(name)
                || VIEW_SCAN_RESULT.equals(name);
    }

    @Override
    public ApiResponse handleView(String name, JSONObject params) throws ApiException {
        if (VIEW_SCANS.equals(name)) {
            ApiResponseList list = new ApiResponseList(VIEW_SCANS);
            for (com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager.Scan scan :
                    extension.getScanManager().list()) {
                Map<String, String> fields = extension.getScanManager().toMap(scan);
                ScenarioResult result = scan.getResult();
                if (result != null) {
                    fields.put("findings", String.valueOf(result.getFindings().size()));
                    fields.put("coverage", result.getCoverage().summary());
                }
                list.addItem(new ApiResponseSet<>("scan", fields));
            }
            return list;
        }
        if (VIEW_SCAN_RESULT.equals(name)) {
            String scanId = params.getString(PARAM_SCAN_ID);
            com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager.Scan scan =
                    extension.getScanManager().get(scanId);
            if (scan == null) {
                throw new ApiException(
                        ApiException.Type.DOES_NOT_EXIST, "no scan with id " + scanId);
            }
            ScenarioResult result = scan.getResult();
            if (result == null) {
                throw new ApiException(
                        ApiException.Type.ILLEGAL_PARAMETER,
                        "scan " + scanId + " has no result (status " + scan.getStatus() + ")");
            }
            return toResponse(VIEW_SCAN_RESULT, result);
        }
        throw new ApiException(ApiException.Type.BAD_VIEW);
    }

    @Override
    public ApiResponse handleAction(String name, JSONObject params) throws ApiException {
        try {
            switch (name) {
                case ACTION_ACTIVE_TEST:
                    return handleActiveTest(params);
                case ACTION_FUZZ:
                    return handleFuzz(params);
                case ACTION_RUN_SCENARIO:
                    return handleRunScenario(params);
                case ACTION_DESTRUCTIVE_TEST:
                    return handleDestructiveTest(params);
                case ACTION_LOGOUT_TEST:
                    return handleLogoutTest(params);
                case ACTION_START_SCAN:
                    return handleStartScan(params);
                case ACTION_SCAN_STATUS:
                    return handleScanStatus(params);
                case ACTION_PAUSE_SCAN:
                    return handlePauseScan(params, true);
                case ACTION_RESUME_SCAN:
                    return handlePauseScan(params, false);
                case ACTION_STOP_SCAN:
                    return handleStopScan(params);
                case ACTION_SCAN_CHANNEL:
                    return handleScanChannel(params);
                case ACTION_CANCEL_ALL_SCANS:
                    return handleCancelAllScans();
                default:
                    throw new ApiException(ApiException.Type.BAD_ACTION);
            }
        } catch (IllegalStateException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage(), e);
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
        }
    }

    private ApiResponse handleActiveTest(JSONObject params) throws ApiException {
        HandshakeContext context = buildContext(params);
        int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
        ScenarioOptions options =
                baseOptionsBuilder(params)
                        .runCswsh(params.optBoolean(PARAM_RUN_CSWSH, true))
                        .runTransport(params.optBoolean(PARAM_RUN_TRANSPORT, true))
                        .runAuthReplay(params.optBoolean(PARAM_RUN_AUTH_REPLAY, true))
                        .frames(framesForChannel(channelId, context))
                        .build();
        ScenarioResult result =
                new ScenarioRunner(client(params), extension.getFindingSink())
                        .run(context, channelId, defaultProfile(), options);
        return toResponse(ACTION_ACTIVE_TEST, result);
    }

    private ApiResponse handleFuzz(JSONObject params) throws ApiException {
        HandshakeContext context = buildContext(params);
        int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
        FuzzTarget target = buildTarget(params);
        Profile profile = loadProfile(params);
        ScenarioOptions options =
                baseOptionsBuilder(params)
                        .fuzzTemplate(params.getString(PARAM_TEMPLATE))
                        .fuzzTarget(target)
                        .addPayloadSet(params.getString(PARAM_PAYLOAD_SET))
                        .build();
        if (!profile.getPayloadSets().containsKey(params.getString(PARAM_PAYLOAD_SET))) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    "unknown payload set: " + params.getString(PARAM_PAYLOAD_SET));
        }
        ScenarioResult result =
                new ScenarioRunner(client(params), extension.getFindingSink())
                        .run(context, channelId, profile, options);
        return toResponse(ACTION_FUZZ, result);
    }

    /** One parsed scenario request for synchronous or background runs. */
    private static final class ScenarioRequest {
        final HandshakeContext context;
        final int channelId;
        final Profile profile;
        final ScenarioOptions options;

        ScenarioRequest(
                HandshakeContext context, int channelId, Profile profile, ScenarioOptions options) {
            this.context = context;
            this.channelId = channelId;
            this.profile = profile;
            this.options = options;
        }
    }

    private ApiResponse handleRunScenario(JSONObject params) throws ApiException {
        ScenarioRequest request = buildScenarioRequest(params, null);
        ScenarioResult result =
                new ScenarioRunner(client(params), extension.getFindingSink())
                        .run(request.context, request.channelId, request.profile, request.options);
        return toResponse(ACTION_RUN_SCENARIO, result);
    }

    private ApiResponse handleScanChannel(JSONObject params) throws ApiException {
        HandshakeContext context = buildContext(params);
        int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
        Profile profile = loadProfile(params);
        ScenarioOptions options =
                baseOptionsBuilder(params)
                        .runCswsh(params.optBoolean(PARAM_RUN_CSWSH, true))
                        .runTransport(params.optBoolean(PARAM_RUN_TRANSPORT, true))
                        .runAuthReplay(params.optBoolean(PARAM_RUN_AUTH_REPLAY, true))
                        .frames(framesForChannel(channelId, context))
                        .build();
        ScenarioResult result =
                com.crimsonwall.crimsonwebsocket.scenario.AutoScanner.scan(
                        client(params),
                        context,
                        channelId,
                        profile,
                        framesForChannel(channelId, context),
                        options,
                        extension.getFindingSink());
        return toResponse(ACTION_SCAN_CHANNEL, result);
    }

    private ScenarioRequest buildScenarioRequest(JSONObject params, ScanControl control)
            throws ApiException {
        HandshakeContext context = buildContext(params);
        int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
        Profile profile = loadProfile(params);
        ScenarioOptions.Builder builder =
                baseOptionsBuilder(params)
                        .runCswsh(params.optBoolean(PARAM_RUN_CSWSH, true))
                        .runTransport(params.optBoolean(PARAM_RUN_TRANSPORT, true))
                        .runAuthReplay(params.optBoolean(PARAM_RUN_AUTH_REPLAY, true));
        if (control != null) {
            builder.scanControl(control);
        }
        boolean mutation = params.optBoolean(PARAM_MUTATION_FUZZING, false);
        if (mutation
                && params.has(PARAM_TEMPLATE)
                && !params.getString(PARAM_TEMPLATE).isBlank()) {
            builder.fuzzTemplate(params.getString(PARAM_TEMPLATE));
            if (params.has(PARAM_TARGET_EXPRESSION)
                    && !params.getString(PARAM_TARGET_EXPRESSION).isBlank()) {
                builder.fuzzTarget(buildTarget(params));
            }
            if (params.has(PARAM_PAYLOAD_SET)
                    && !params.getString(PARAM_PAYLOAD_SET).isBlank()) {
                if (!params.has(PARAM_TARGET_EXPRESSION)
                        || params.getString(PARAM_TARGET_EXPRESSION).isBlank()) {
                    throw new ApiException(
                            ApiException.Type.MISSING_PARAMETER,
                            "payload fuzzing alongside mutationFuzzing needs targetExpression");
                }
                String payloadSet = params.getString(PARAM_PAYLOAD_SET);
                if (!profile.getPayloadSets().containsKey(payloadSet)) {
                    throw new ApiException(
                            ApiException.Type.ILLEGAL_PARAMETER,
                            "unknown payload set: " + payloadSet);
                }
                builder.addPayloadSet(payloadSet);
            }
        } else {
            boolean wantsFuzz =
                    params.has(PARAM_TEMPLATE)
                            || params.has(PARAM_TARGET_EXPRESSION)
                            || params.has(PARAM_PAYLOAD_SET);
            if (wantsFuzz) {
                if (!params.has(PARAM_TEMPLATE)
                        || !params.has(PARAM_TARGET_EXPRESSION)
                        || !params.has(PARAM_PAYLOAD_SET)) {
                    throw new ApiException(
                            ApiException.Type.MISSING_PARAMETER,
                            "fuzzing needs template, targetExpression and payloadSet");
                }
                String payloadSet = params.getString(PARAM_PAYLOAD_SET);
                if (!profile.getPayloadSets().containsKey(payloadSet)) {
                    throw new ApiException(
                            ApiException.Type.ILLEGAL_PARAMETER,
                            "unknown payload set: " + payloadSet);
                }
                builder.fuzzTemplate(params.getString(PARAM_TEMPLATE));
                builder.fuzzTarget(buildTarget(params));
                builder.addPayloadSet(payloadSet);
            }
        }
        builder.frames(framesForChannel(channelId, context));
        return new ScenarioRequest(context, channelId, profile, builder.build());
    }

    private ApiResponse handleStartScan(JSONObject params) throws ApiException {
        ScanControl control = new ScanControl();
        ScenarioRequest request = buildScenarioRequest(params, control);
        ActiveWsClient active = client(params);
        String scanId =
                extension
                        .getScanManager()
                        .start(
                                "runScenario",
                                control,
                                () ->
                                        new ScenarioRunner(active, extension.getFindingSink())
                                                .run(
                                                        request.context,
                                                        request.channelId,
                                                        request.profile,
                                                        request.options));
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("scanId", scanId);
        fields.put("status", "RUNNING");
        return new ApiResponseSet<>("scan", fields);
    }

    private ApiResponse handleCancelAllScans() {
        int cancelled = extension.getScanManager().cancelAll();
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("cancelled", String.valueOf(cancelled));
        return new ApiResponseSet<>("scans", fields);
    }

    private ApiResponse handleScanStatus(JSONObject params) throws ApiException {
        String scanId = params.getString(PARAM_SCAN_ID);
        com.crimsonwall.crimsonwebsocket.scenario.BackgroundScanManager.Scan scan =
                extension.getScanManager().get(scanId);
        if (scan == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "no scan with id " + scanId);
        }
        Map<String, String> fields = extension.getScanManager().toMap(scan);
        ScenarioResult result = scan.getResult();
        if (result != null) {
            fields.put("findings", String.valueOf(result.getFindings().size()));
            fields.put("fuzzResults", String.valueOf(result.getFuzzResults().size()));
            fields.put("warnings", String.join(" | ", result.getWarnings()));
            fields.put("coverage", result.getCoverage().summary());
        }
        return new ApiResponseSet<>("scan", fields);
    }

    private ApiResponse handlePauseScan(JSONObject params, boolean paused) throws ApiException {
        String scanId = params.getString(PARAM_SCAN_ID);
        if (!extension.getScanManager().pause(scanId, paused)) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "no scan with id " + scanId);
        }
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("scanId", scanId);
        fields.put("status", paused ? "PAUSED" : "RUNNING");
        return new ApiResponseSet<>("scan", fields);
    }

    private ApiResponse handleStopScan(JSONObject params) throws ApiException {
        String scanId = params.getString(PARAM_SCAN_ID);
        if (!extension.getScanManager().stop(scanId)) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "no scan with id " + scanId);
        }
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("scanId", scanId);
        fields.put("status", "STOPPED");
        return new ApiResponseSet<>("scan", fields);
    }

    private ApiResponse handleDestructiveTest(JSONObject params) throws ApiException {
        if (!params.optBoolean(PARAM_DESTRUCTIVE_CONSENT, false)) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    "destructive tests need destructiveConsent=true");
        }
        HandshakeContext context = buildContext(params);
        new SafetyGate().check(context);
        String type = params.getString(PARAM_TEST_TYPE);
        ConsentGate gate = new ConsentGate(true);
        ActiveWsClient active = client(params);
        DestructiveTestResult result;
        try {
            if ("flood".equalsIgnoreCase(type)) {
                result =
                        DestructiveTests.frameFlood(
                                active,
                                context,
                                params.optInt(PARAM_COUNT, 50),
                                gate);
            } else if ("oversized".equalsIgnoreCase(type)) {
                result =
                        DestructiveTests.oversizedFrame(
                                active,
                                context,
                                params.optInt(PARAM_SIZE_BYTES, 65536),
                                gate);
            } else if ("exhaustion".equalsIgnoreCase(type)) {
                result =
                        DestructiveTests.socketExhaustion(
                                active,
                                context,
                                params.optInt(PARAM_COUNT, 10),
                                gate);
            } else {
                throw new ApiException(
                        ApiException.Type.ILLEGAL_PARAMETER,
                        "type must be flood, oversized or exhaustion");
            }
        } catch (IOException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage(), e);
        } catch (IllegalArgumentException | IllegalStateException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage(), e);
        }
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("testName", result.getTestName());
        fields.put("completedUnits", String.valueOf(result.getCompletedUnits()));
        fields.put("elapsedMs", String.valueOf(result.getElapsedMs()));
        fields.put("note", result.getNote());
        return new ApiResponseSet<>("destructiveTest", fields);
    }

    private ApiResponse handleLogoutTest(JSONObject params) throws ApiException {
        HandshakeContext context = buildContext(params);
        int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
        Duration timeout = replyTimeout(params);
        ActiveWsClient active = client(params);
        java.util.Optional<Finding> finding;
        try {
            new SafetyGate().check(context);
            finding =
                    new SessionLifeChecker(active, timeout)
                            .check(
                                    context,
                                    channelId,
                                    params.optString(PARAM_LOGOUT_URL, ""),
                                    params.optString(PARAM_LOGOUT_METHOD, "GET"),
                                    params.optString(PARAM_PROBE_FRAME, ""));
        } catch (IllegalStateException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage(), e);
        }
        finding.ifPresent(extension.getFindingSink()::add);
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("found", String.valueOf(finding.isPresent()));
        if (finding.isPresent()) {
            Finding masked = SecretMask.maskFinding(finding.get());
            fields.put("checkId", masked.getCheckId());
            fields.put("severity", masked.getSeverity().name());
            fields.put("title", masked.getTitle());
            fields.put("evidence", masked.getEvidence());
        }
        return new ApiResponseSet<>("logoutTest", fields);
    }

    private Duration replyTimeout(JSONObject params) throws ApiException {
        if (!params.has(PARAM_REPLY_TIMEOUT_MS)) {
            return Duration.ofSeconds(5);
        }
        long ms = params.optLong(PARAM_REPLY_TIMEOUT_MS, 5000L);
        if (ms < 1 || ms > 600_000) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    "replyTimeoutMs must be between 1 and 600000");
        }
        return Duration.ofMillis(ms);
    }

    private ScenarioOptions.Builder baseOptionsBuilder(JSONObject params) throws ApiException {
        ScenarioOptions.Builder builder = ScenarioOptions.builder();
        builder.sensitiveDataExpected(params.optBoolean(PARAM_SENSITIVE, false));
        if (params.has(PARAM_CREDENTIAL_HEADER)) {
            builder.credentialHeader(params.getString(PARAM_CREDENTIAL_HEADER));
        }
        if (params.has(PARAM_FOREIGN_CREDENTIAL_VALUE)) {
            builder.foreignCredentialValue(params.getString(PARAM_FOREIGN_CREDENTIAL_VALUE));
        }
        if (params.has(PARAM_ROLE_CREDENTIALS)
                && !params.getString(PARAM_ROLE_CREDENTIALS).isBlank()) {
            try {
                builder.roleCredentialsJson(params.getString(PARAM_ROLE_CREDENTIALS));
            } catch (IllegalArgumentException e) {
                throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
            }
        }
        builder.consentGate(new ConsentGate(params.optBoolean(PARAM_DESTRUCTIVE_CONSENT, false)));
        builder.changeIds(params.optBoolean(PARAM_CHANGE_IDS, false));
        builder.allowWriteReplay(params.optBoolean(PARAM_ALLOW_WRITE_REPLAY, false));
        builder.mutationFuzzing(params.optBoolean(PARAM_MUTATION_FUZZING, false));
        if (params.has(PARAM_SETUP_FRAMES)) {
            try {
                builder.setupFrames(params.getString(PARAM_SETUP_FRAMES));
            } catch (IllegalArgumentException e) {
                throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
            }
        }
        if (params.has(PARAM_OAST_CALLBACK)) {
            builder.oastCallback(params.getString(PARAM_OAST_CALLBACK));
        }
        if (params.has(PARAM_REPLY_TIMEOUT_MS)) {
            long ms = params.optLong(PARAM_REPLY_TIMEOUT_MS, 5000L);
            if (ms < 1 || ms > 600_000) {
                throw new ApiException(
                        ApiException.Type.ILLEGAL_PARAMETER,
                        "replyTimeoutMs must be between 1 and 600000");
            }
            builder.replyTimeout(Duration.ofMillis(ms));
        }
        return builder;
    }

    private ActiveWsClient client(JSONObject params) {
        return new ActiveWsClient(
                Duration.ofSeconds(10), params.optBoolean(PARAM_INSECURE_TLS, false));
    }

    private FuzzTarget buildTarget(JSONObject params) throws ApiException {
        String mode = params.optString(PARAM_TARGET_MODE, "regex");
        String expression = params.getString(PARAM_TARGET_EXPRESSION);
        try {
            if ("jsonPath".equalsIgnoreCase(mode)) {
                return FuzzTarget.jsonPath(expression);
            }
            if ("regex".equalsIgnoreCase(mode)) {
                return FuzzTarget.regex(expression);
            }
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
        }
        throw new ApiException(ApiException.Type.BAD_FORMAT, "targetMode must be jsonPath or regex");
    }

    /**
     * Builds the baseline handshake.
     *
     * <p>When a channel id is given, the captured handshake of that channel is the base. The
     * uri, origin and credential parameters then replace the captured values. Without a channel,
     * or when the handshake is not available, the parameters build the baseline alone.
     */
    private HandshakeContext buildContext(JSONObject params) throws ApiException {
        HandshakeContext captured = null;
        if (params.has(PARAM_CHANNEL_ID)) {
            int channelId = params.optInt(PARAM_CHANNEL_ID, -1);
            captured = HandshakeCapture.forChannel(extension, channelId).orElse(null);
            if (captured == null) {
                throw new ApiException(
                        ApiException.Type.DOES_NOT_EXIST,
                        "channel " + channelId + " has no captured handshake");
            }
        }
        HandshakeContext context;
        try {
            context =
                    HandshakeCapture.merge(
                            captured,
                            params.has(PARAM_URI) ? params.getString(PARAM_URI) : null,
                            params.has(PARAM_ORIGIN) ? params.getString(PARAM_ORIGIN) : null,
                            params.has(PARAM_CREDENTIAL_HEADER) ? params.getString(PARAM_CREDENTIAL_HEADER) : null,
                            params.has(PARAM_CREDENTIAL_VALUE) ? params.getString(PARAM_CREDENTIAL_VALUE) : null);
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, "uri is not a valid URI", e);
        }
        if (context == null) {
            throw new ApiException(
                    ApiException.Type.MISSING_PARAMETER,
                    PARAM_URI + " is required when the channel has no captured handshake");
        }
        return context;
    }

    private Profile loadProfile(JSONObject params) throws ApiException {
        if (!params.has(PARAM_PROFILE_PATH) || params.getString(PARAM_PROFILE_PATH).isBlank()) {
            return defaultProfile();
        }
        try {
            return ProfileLoader.fromFile(
                    ProfilePaths.resolve(
                            ProfilePaths.defaultRoot(), params.getString(PARAM_PROFILE_PATH)));
        } catch (IOException | IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, "profilePath: " + e.getMessage(), e);
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, "profilePath: " + e.getMessage(), e);
        }
    }

    private Profile defaultProfile() throws ApiException {
        Profile active = extension.getActiveProfile();
        if (active != null) {
            return active;
        }
        try {
            return ProfileLoader.fromResource("owasp-default");
        } catch (IOException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage(), e);
        }
    }

    /** Returns the channel frames only when the test target is the channel endpoint. */
    private List<com.crimsonwall.crimsonwebsocket.FrameRecord> framesForChannel(
            int channelId, HandshakeContext target) {
        if (channelId < 0
                || !HandshakeCapture.forChannel(extension, channelId)
                        .map(c -> HandshakeCapture.sameEndpoint(c.getUri(), target.getUri()))
                        .orElse(false)) {
            return List.of();
        }
        return extension
                .getStore()
                .list(channelId, 0L, extension.getStore().getMaxFrames());
    }

    private static ApiResponse toResponse(String name, ScenarioResult result) {
        ApiResponseList outer = new ApiResponseList(name);
        ApiResponseList findingsList = new ApiResponseList("findings");
        for (Finding finding : result.getFindings()) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("checkId", finding.getCheckId());
            fields.put("severity", finding.getSeverity().name());
            fields.put("confidence", finding.getConfidence().name());
            fields.put("title", finding.getTitle());
            fields.put("description", String.valueOf(finding.getDescription()));
            fields.put("channelId", String.valueOf(finding.getChannelId()));
            fields.put("frameId", String.valueOf(finding.getFrameId()));
            fields.put("evidence", finding.getEvidence());
            fields.put("cwe", String.valueOf(finding.getCwe()));
            fields.put("wascId", String.valueOf(finding.getWascId()));
            findingsList.addItem(new ApiResponseSet<>("finding", fields));
        }
        outer.addItem(findingsList);
        ApiResponseList fuzzList = new ApiResponseList("fuzzResults");
        for (FuzzResult fuzzResult : result.getFuzzResults()) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("payload", fuzzResult.getPayload());
            fields.put("verdict", fuzzResult.getVerdict().name());
            fields.put("elapsedMs", String.valueOf(fuzzResult.getElapsedMs()));
            fields.put("replyText", String.valueOf(fuzzResult.getReplyText()));
            fields.put("baselineText", String.valueOf(fuzzResult.getBaselineText()));
            fields.put("interesting", String.valueOf(fuzzResult.isInteresting()));
            fuzzList.addItem(new ApiResponseSet<>("fuzzResult", fields));
        }
        outer.addItem(fuzzList);
        ApiResponseList authList = new ApiResponseList("authReplayResults");
        for (AuthorizationReplayResult row : result.getAuthReplayResults()) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("frameId", String.valueOf(row.getFrameId()));
            fields.put("status", row.getStatus().name());
            fields.put("detail", row.getDetail());
            authList.addItem(new ApiResponseSet<>("row", fields));
        }
        outer.addItem(authList);
        ApiResponseList matrix = new ApiResponseList("matrix");
        for (com.crimsonwall.crimsonwebsocket.active.HandshakeMatrixRow row :
                result.getMatrixRows()) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("variant", row.getVariant());
            fields.put("verdict", row.getVerdict().name());
            fields.put("detail", row.getDetail());
            fields.put("statusCode", String.valueOf(row.getStatusCode()));
            matrix.addItem(new ApiResponseSet<>("row", fields));
        }
        outer.addItem(matrix);
        ApiResponseList warnings = new ApiResponseList("warnings");
        for (String warning : result.getWarnings()) {
            warnings.addItem(new ApiResponseElement("warning", warning));
        }
        outer.addItem(warnings);
        outer.addItem(new ApiResponseSet<>("coverage", result.getCoverage().toMap()));
        return outer;
    }
}
