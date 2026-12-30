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
package com.crimsonwall.crimsonwebsocket.core;

import java.util.List;
import net.sf.json.JSONObject;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * One group of API endpoints. Each workstream registers its own module.
 *
 * <p>The main API holds a list of modules. It dispatches a call to the module that owns the
 * name. No module edits a shared switch statement.
 */
public interface ApiModule {

    /**
     * Returns the views this module adds.
     *
     * @return the view list, which may be empty
     */
    List<ApiView> views();

    /**
     * Returns the actions this module adds.
     *
     * @return the action list, which may be empty
     */
    List<ApiAction> actions();

    /**
     * Returns true when this module handles the named view or action.
     *
     * @param name view or action name
     * @return true when the module owns the name
     */
    boolean owns(String name);

    /**
     * Handles a view call.
     *
     * @param name view name
     * @param params call parameters
     * @return the response
     * @throws ApiException when the call fails
     */
    ApiResponse handleView(String name, JSONObject params) throws ApiException;

    /**
     * Handles an action call.
     *
     * @param name action name
     * @param params call parameters
     * @return the response
     * @throws ApiException when the call fails
     */
    ApiResponse handleAction(String name, JSONObject params) throws ApiException;
}
