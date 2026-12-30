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
package com.crimsonwall.crimsonwebsocket.api;

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.core.ApiModule;
import java.io.IOException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import net.sf.json.JSONObject;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/** ZAP API for frame capture, rules, injection and replay. */
public class CrimsonWebSocketAPI extends ApiImplementor {

    private static final String PREFIX = "crimsonwebsocket";

    private static final String VIEW_CHANNELS = "channels";
    private static final String VIEW_FRAMES = "frames";
    private static final String VIEW_FRAME = "frame";
    private static final String VIEW_STATE = "state";
    private static final String VIEW_RULES = "rules";

    private static final String ACTION_INJECT = "inject";
    private static final String ACTION_REPLAY = "replay";
    private static final String ACTION_SET_RULES = "setRules";
    private static final String ACTION_CLEAR_RULES = "clearRules";
    private static final String ACTION_CLEAR_FRAMES = "clearFrames";
    private static final String ACTION_START = "start";
    private static final String ACTION_STOP = "stop";

    private static final String PARAM_CHANNEL_ID = "channelId";
    private static final String PARAM_DIRECTION = "direction";
    private static final String PARAM_MESSAGE = "message";
    private static final String PARAM_OPCODE = "opcode";
    private static final String PARAM_PAYLOAD_BASE64 = "payloadBase64";
    private static final String PARAM_ID = "id";
    private static final String PARAM_RULES = "rules";
    private static final String PARAM_SINCE = "since";
    private static final String PARAM_COUNT = "count";

    private final ExtensionCrimsonWebSocket extension;

    // Feature modules added by each workstream. The API dispatches by owner.
    private final List<ApiModule> modules = new CopyOnWriteArrayList<>();

    /**
     * Creates the API.
     *
     * @param extension owner extension
     */
    @SuppressWarnings("this-escape")
    public CrimsonWebSocketAPI(ExtensionCrimsonWebSocket extension) {
        this.extension = extension;

        addApiView(new ApiView(VIEW_CHANNELS));
        addApiView(
                new ApiView(
                        VIEW_FRAMES,
                        new String[] {},
                        new String[] {PARAM_CHANNEL_ID, PARAM_SINCE, PARAM_COUNT}));
        addApiView(new ApiView(VIEW_FRAME, new String[] {PARAM_ID}));
        addApiView(new ApiView(VIEW_STATE));
        addApiView(new ApiView(VIEW_RULES));

        addApiAction(
                new ApiAction(
                        ACTION_INJECT,
                        new String[] {PARAM_CHANNEL_ID, PARAM_DIRECTION},
                        new String[] {PARAM_MESSAGE, PARAM_OPCODE, PARAM_PAYLOAD_BASE64}));
        addApiAction(
                new ApiAction(
                        ACTION_REPLAY, new String[] {PARAM_ID}, new String[] {PARAM_DIRECTION}));
        addApiAction(new ApiAction(ACTION_SET_RULES, new String[] {PARAM_RULES}));
        addApiAction(new ApiAction(ACTION_CLEAR_RULES));
        addApiAction(new ApiAction(ACTION_CLEAR_FRAMES));
        addApiAction(new ApiAction(ACTION_START));
        addApiAction(new ApiAction(ACTION_STOP));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    /**
     * Adds a feature module and registers its views and actions.
     *
     * @param module the module to add
     */
    public void addModule(ApiModule module) {
        for (ApiView view : module.views()) {
            addApiView(view);
        }
        for (ApiAction action : module.actions()) {
            addApiAction(action);
        }
        modules.add(module);
    }

    private ApiModule moduleFor(String name) {
        for (ApiModule module : modules) {
            if (module.owns(name)) {
                return module;
            }
        }
        return null;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_CHANNELS:
                return viewChannels();
            case VIEW_FRAMES:
                return viewFrames(params);
            case VIEW_FRAME:
                return viewFrame(params);
            case VIEW_STATE:
                return viewState();
            case VIEW_RULES:
                return new ApiResponseElement(VIEW_RULES, extension.rulesJson());
            default:
                ApiModule module = moduleFor(name);
                if (module != null) {
                    return module.handleView(name, params);
                }
                throw new ApiException(ApiException.Type.BAD_VIEW);
        }
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        switch (name) {
            case ACTION_INJECT:
                return actionInject(params);
            case ACTION_REPLAY:
                return actionReplay(params);
            case ACTION_SET_RULES:
                return actionSetRules(params);
            case ACTION_CLEAR_RULES:
                extension.clearRules();
                return ApiResponseElement.OK;
            case ACTION_CLEAR_FRAMES:
                extension.clearFrames();
                return ApiResponseElement.OK;
            case ACTION_START:
                extension.getStore().setCapturing(true);
                return ApiResponseElement.OK;
            case ACTION_STOP:
                extension.getStore().setCapturing(false);
                return ApiResponseElement.OK;
            default:
                ApiModule module = moduleFor(name);
                if (module != null) {
                    return module.handleAction(name, params);
                }
                throw new ApiException(ApiException.Type.BAD_ACTION);
        }
    }

    private ApiResponse viewChannels() {
        ApiResponseList list = new ApiResponseList(VIEW_CHANNELS);
        for (WebSocketChannelDTO channel : extension.channels()) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("id", String.valueOf(channel.getId()));
            String url = channel.getUrl();
            if (url != null) {
                try {
                    url = HandshakeCapture.toWsUri(url).toString();
                } catch (RuntimeException e) {
                    // Keep the captured URL when it cannot be parsed.
                }
            }
            fields.put("url", String.valueOf(url));
            fields.put("host", String.valueOf(channel.getHost()));
            fields.put("port", String.valueOf(channel.getPort()));
            fields.put("connected", String.valueOf(channel.isConnected()));
            fields.put(
                    "injectable",
                    String.valueOf(
                            channel.getId() != null
                                    && extension.getProxies().containsKey(channel.getId())));
            list.addItem(new ApiResponseSet<>("channel", fields));
        }
        return list;
    }

    private ApiResponse viewFrames(JSONObject params) {
        Integer channelId = params.has(PARAM_CHANNEL_ID) ? params.getInt(PARAM_CHANNEL_ID) : null;
        long since = params.has(PARAM_SINCE) ? params.getLong(PARAM_SINCE) : 0L;
        int count = params.has(PARAM_COUNT) ? params.getInt(PARAM_COUNT) : 100;
        count = Math.max(1, Math.min(1000, count));
        ApiResponseList list = new ApiResponseList(VIEW_FRAMES);
        List<FrameRecord> frames =
                params.has(PARAM_SINCE)
                        ? extension.getStore().list(channelId, since, count)
                        : extension.getStore().tail(channelId, count);
        for (FrameRecord record : frames) {
            list.addItem(toResponse(record));
        }
        return list;
    }

    private ApiResponse viewFrame(JSONObject params) throws ApiException {
        long id = params.getLong(PARAM_ID);
        FrameRecord record = extension.getStore().get(id);
        if (record == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "no frame with id " + id);
        }
        return toResponse(record);
    }

    private ApiResponse viewState() {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("capturing", String.valueOf(extension.getStore().isCapturing()));
        fields.put("frames", String.valueOf(extension.getStore().size()));
        fields.put("maxFrames", String.valueOf(extension.getStore().getMaxFrames()));
        fields.put("rules", String.valueOf(extension.getRules().size()));
        fields.put("proxies", String.valueOf(extension.getProxies().size()));
        fields.put("passiveScan", String.valueOf(extension.isPassiveScan()));
        com.crimsonwall.crimsonwebsocket.profile.Profile profile = extension.getActiveProfile();
        fields.put("profile", profile == null ? "" : profile.getName());
        com.crimsonwall.crimsonwebsocket.analyze.AnalysisFeature analysis =
                extension.getAnalysisFeature();
        if (analysis != null) {
            fields.put("passiveDropped", String.valueOf(analysis.getPassiveDropped()));
            fields.put("dbDropped", String.valueOf(analysis.getDbDropped()));
            fields.put("pendingPassiveBytes", String.valueOf(analysis.getPendingPassiveBytes()));
            fields.put("pendingDbBytes", String.valueOf(analysis.getPendingDbBytes()));
            fields.put("passiveTimeouts", String.valueOf(analysis.getPassiveTimeouts()));
        }
        return new ApiResponseSet<>("state", fields);
    }

    private ApiResponse actionInject(JSONObject params) throws ApiException {
        int channelId = params.getInt(PARAM_CHANNEL_ID);
        String direction = params.getString(PARAM_DIRECTION);
        if (!"c2s".equalsIgnoreCase(direction) && !"s2c".equalsIgnoreCase(direction)) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER, "direction must be c2s or s2c");
        }
        String base64 = params.optString(PARAM_PAYLOAD_BASE64, "");
        String message = params.optString(PARAM_MESSAGE, "");
        if (base64.isBlank() && !params.has(PARAM_MESSAGE)) {
            throw new ApiException(
                    ApiException.Type.MISSING_PARAMETER,
                    "give " + PARAM_MESSAGE + " or " + PARAM_PAYLOAD_BASE64);
        }
        int opcode = params.optInt(PARAM_OPCODE, 1);
        if (opcode != 1 && opcode != 2) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER, "opcode must be text (1) or binary (2)");
        }
        byte[] payload;
        try {
            payload =
                    base64.isBlank()
                            ? message.getBytes(java.nio.charset.StandardCharsets.UTF_8)
                            : Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, "payloadBase64 is not valid", e);
        }
        try {
            boolean sent = extension.injectBytes(channelId, direction, opcode, payload);
            if (!sent) {
                throw new ApiException(
                        ApiException.Type.DOES_NOT_EXIST,
                        "channel " + channelId + " is not injectable");
            }
            return ApiResponseElement.OK;
        } catch (IllegalStateException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage(), e);
        } catch (IOException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage(), e);
        }
    }

    private ApiResponse actionReplay(JSONObject params) throws ApiException {
        long id = params.getLong(PARAM_ID);
        String direction = params.optString(PARAM_DIRECTION, "");
        if (!direction.isEmpty()
                && !"c2s".equalsIgnoreCase(direction)
                && !"s2c".equalsIgnoreCase(direction)) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER, "direction must be c2s or s2c");
        }
        try {
            boolean sent = extension.replay(id, direction);
            if (!sent) {
                throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "no replayable frame " + id);
            }
            return ApiResponseElement.OK;
        } catch (IllegalStateException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage(), e);
        } catch (IOException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage(), e);
        }
    }

    private ApiResponse actionSetRules(JSONObject params) throws ApiException {
        String json = params.getString(PARAM_RULES);
        try {
            int count = extension.setRules(json);
            return new ApiResponseElement(VIEW_RULES, String.valueOf(count));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage());
        }
    }

    private static ApiResponse toResponse(FrameRecord record) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("id", String.valueOf(record.getId()));
        fields.put("channelId", String.valueOf(record.getChannelId()));
        fields.put("direction", record.getDirection());
        fields.put("opcode", String.valueOf(record.getOpcode()));
        fields.put("timestamp", String.valueOf(record.getTimestamp()));
        fields.put("length", String.valueOf(record.getLength()));
        fields.put("mutated", String.valueOf(record.isMutated()));
        fields.put("error", record.getError() == null ? "" : record.getError());
        fields.put("payload", record.getPayload() == null ? "" : record.getPayload());
        fields.put("forwarded", record.getForwarded() == null ? "" : record.getForwarded());
        byte[] raw = record.getRawPayload();
        fields.put(
                "rawPayloadBase64",
                raw == null ? "" : Base64.getEncoder().encodeToString(raw));
        return new ApiResponseSet<>("frame", fields);
    }
}
