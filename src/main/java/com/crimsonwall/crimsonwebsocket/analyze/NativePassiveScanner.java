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

import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketPassiveScanner;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketScanHelper;

/** Native ZAP WebSocket passive scanner that runs the loaded profile's payload checks. */
public final class NativePassiveScanner implements WebSocketPassiveScanner {

    /** Scanner id used by ZAP's passive scanner manager; alerts use check-specific ids. */
    public static final int SCANNER_ID = 60901;

    private final AnalysisFeature feature;

    /**
     * Creates the native scanner.
     *
     * @param feature analysis feature that runs the checks and records findings
     */
    public NativePassiveScanner(AnalysisFeature feature) {
        this.feature = feature;
    }

    @Override
    public String getName() {
        return "Crimson WebSocket passive checks";
    }

    @Override
    public int getId() {
        return SCANNER_ID;
    }

    @Override
    public void scanMessage(WebSocketScanHelper helper, WebSocketMessageDTO message) {
        if (feature != null) {
            feature.scanNativePassive(helper, message);
        }
    }
}
