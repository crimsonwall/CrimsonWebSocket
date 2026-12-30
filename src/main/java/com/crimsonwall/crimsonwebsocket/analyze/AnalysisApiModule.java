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
package com.crimsonwall.crimsonwebsocket.analyze;

import com.crimsonwall.crimsonwebsocket.core.ApiModule;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.ui.analyze.FindingExport;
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

/** API endpoints for the analysis feature: {@code checks}, {@code loadProfile}, {@code findings}. */
public final class AnalysisApiModule implements ApiModule {

    static final String VIEW_CHECKS = "checks";
    static final String VIEW_FINDINGS = "findings";
    static final String ACTION_LOAD_PROFILE = "loadProfile";
    static final String ACTION_RUN_CHECKS = "runChecks";
    static final String ACTION_CLEAR_FINDINGS = "clearFindings";
    static final String ACTION_EXPORT_FINDINGS = "exportFindings";
    static final String VIEW_PROFILES = "profiles";
    static final String VIEW_SCHEMAS = "schemas";

    static final String PARAM_RAISE = "raise";
    static final String PARAM_RESOURCE = "resource";
    static final String PARAM_PATH = "path";
    static final String PARAM_FORMAT = "format";
    static final String PARAM_CHANNEL_ID = "channelId";

    private final AnalysisFeature feature;

    /**
     * Creates the module.
     *
     * @param feature the analysis feature
     */
    public AnalysisApiModule(AnalysisFeature feature) {
        this.feature = feature;
    }

    @Override
    public List<ApiView> views() {
        return List.of(
                new ApiView(VIEW_CHECKS),
                new ApiView(VIEW_FINDINGS),
                new ApiView(VIEW_PROFILES),
                new ApiView(
                        VIEW_SCHEMAS,
                        new String[] {},
                        new String[] {PARAM_CHANNEL_ID}));
    }

    @Override
    public List<ApiAction> actions() {
        return List.of(
                new ApiAction(
                        ACTION_LOAD_PROFILE,
                        new String[] {},
                        new String[] {PARAM_RESOURCE, PARAM_PATH}),
                new ApiAction(
                        ACTION_RUN_CHECKS,
                        new String[] {},
                        new String[] {PARAM_RAISE}),
                new ApiAction(ACTION_CLEAR_FINDINGS),
                new ApiAction(
                        ACTION_EXPORT_FINDINGS,
                        new String[] {PARAM_FORMAT}));
    }

    @Override
    public boolean owns(String name) {
        return VIEW_CHECKS.equals(name)
                || VIEW_FINDINGS.equals(name)
                || ACTION_LOAD_PROFILE.equals(name)
                || ACTION_RUN_CHECKS.equals(name)
                || ACTION_CLEAR_FINDINGS.equals(name)
                || ACTION_EXPORT_FINDINGS.equals(name)
                || VIEW_PROFILES.equals(name)
                || VIEW_SCHEMAS.equals(name);
    }

    @Override
    public ApiResponse handleView(String name, JSONObject params) throws ApiException {
        if (VIEW_CHECKS.equals(name)) {
            return checksResponse(false);
        }
        if (VIEW_PROFILES.equals(name)) {
            ApiResponseList list = new ApiResponseList(VIEW_PROFILES);
            for (String profile :
                    com.crimsonwall.crimsonwebsocket.profile.ProfileLoader.listAvailable()) {
                list.addItem(new ApiResponseElement("profile", profile));
            }
            return list;
        }
        if (VIEW_SCHEMAS.equals(name)) {
            Integer channelId = null;
            if (params.has(PARAM_CHANNEL_ID) && !params.optString(PARAM_CHANNEL_ID, "").isBlank()) {
                try {
                    channelId = Integer.valueOf(params.getString(PARAM_CHANNEL_ID).trim());
                } catch (NumberFormatException e) {
                    throw new ApiException(
                            ApiException.Type.ILLEGAL_PARAMETER,
                            "channelId must be an integer",
                            e);
                }
            }
            ApiResponseList list = new ApiResponseList(VIEW_SCHEMAS);
            for (JsonSchemaInferrer.Schema schema : feature.schemas(channelId)) {
                Map<String, String> fields = new LinkedHashMap<>();
                fields.put("protocol", schema.getProtocol());
                fields.put("shape", schema.getShape());
                fields.put("samples", String.valueOf(schema.getSamples()));
                fields.put("directions", schema.getDirections().toString());
                fields.put("fieldCount", String.valueOf(schema.getFields().size()));
                fields.put("json", schema.toJson());
                list.addItem(new ApiResponseSet<>("schema", fields));
            }
            return list;
        }
        if (VIEW_FINDINGS.equals(name)) {
            ApiResponseList list = new ApiResponseList(VIEW_FINDINGS);
            for (Finding finding : feature.findings()) {
                Map<String, String> fields = new LinkedHashMap<>();
                fields.put("checkId", finding.getCheckId());
                fields.put("severity", finding.getSeverity().name());
                fields.put("confidence", finding.getConfidence().name());
                fields.put("title", String.valueOf(finding.getTitle()));
                fields.put("channelId", String.valueOf(finding.getChannelId()));
                fields.put("frameId", String.valueOf(finding.getFrameId()));
                fields.put("evidence", String.valueOf(finding.getEvidence()));
                fields.put("description", String.valueOf(finding.getDescription()));
                fields.put("cwe", String.valueOf(finding.getCwe()));
                fields.put("wascId", String.valueOf(finding.getWascId()));
                fields.put("count", String.valueOf(finding.getCount()));
                fields.put("attack", String.valueOf(finding.getAttack()));
                fields.put("uri", String.valueOf(finding.getUri()));
                fields.put("solution", String.valueOf(finding.getSolution()));
                fields.put("reference", String.valueOf(finding.getReference()));
                list.addItem(new ApiResponseSet<>("finding", fields));
            }
            return list;
        }
        throw new ApiException(ApiException.Type.BAD_VIEW);
    }

    private ApiResponse checksResponse(boolean raise) {
        ApiResponseList list = new ApiResponseList(VIEW_CHECKS);
        for (CheckResult result : feature.runChecks(raise)) {
            Map<String, String> fields = new LinkedHashMap<>();
            fields.put("id", result.getId());
            fields.put("kind", result.getKind());
            fields.put("status", result.getStatus());
            fields.put("count", String.valueOf(result.getCount()));
            fields.put("detail", String.valueOf(result.getDetail()));
            list.addItem(new ApiResponseSet<>("check", fields));
        }
        return list;
    }

    @Override
    public ApiResponse handleAction(String name, JSONObject params) throws ApiException {
        if (ACTION_RUN_CHECKS.equals(name)) {
            boolean raise = params.has(PARAM_RAISE) && params.getBoolean(PARAM_RAISE);
            return checksResponse(raise);
        }
        if (ACTION_CLEAR_FINDINGS.equals(name)) {
            feature.clearFindings();
            return ApiResponseElement.OK;
        }
        if (ACTION_EXPORT_FINDINGS.equals(name)) {
            String format = params.optString(PARAM_FORMAT, "json");
            try {
                List<Finding> findings = feature.findings();
                String content = FindingExport.format(findings, format);
                Map<String, String> fields = new LinkedHashMap<>();
                fields.put("format", format.trim().toLowerCase(java.util.Locale.ROOT));
                fields.put("count", String.valueOf(findings.size()));
                fields.put("content", content);
                return new ApiResponseSet<>("export", fields);
            } catch (IllegalArgumentException e) {
                throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
            }
        }
        if (!ACTION_LOAD_PROFILE.equals(name)) {
            throw new ApiException(ApiException.Type.BAD_ACTION);
        }
        String resource = params.optString(PARAM_RESOURCE, "");
        String path = params.optString(PARAM_PATH, "");
        if (resource.isBlank() == path.isBlank()) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER,
                    "give exactly one of " + PARAM_RESOURCE + " and " + PARAM_PATH);
        }
        try {
            String loaded =
                    resource.isBlank() ? feature.loadProfileFile(path) : feature.loadProfileResource(resource);
            return new ApiResponseElement("profile", loaded);
        } catch (java.io.IOException e) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage());
        } catch (RuntimeException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, e.getMessage(), e);
        }
    }
}
