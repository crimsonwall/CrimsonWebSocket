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

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketPassiveScanner;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketPassiveScannerManager;

/**
 * Registers the CrimsonWebSocket native passive scanner with ZAP's WebSocket passive scanner
 * manager. WebSocket add-on 38 keeps the manager in a private field without a public getter; the
 * reflection access is version-gated and falls back to the in-add-on passive worker on failure.
 */
public final class ZapPassiveScannerBridge {

    private static final Logger LOGGER = LogManager.getLogger(ZapPassiveScannerBridge.class);
    private static final String MANAGER_FIELD = "webSocketPassiveScannerManager";

    private final WebSocketPassiveScannerManager manager;
    private final NativePassiveScanner scanner;
    private final AnalysisFeature feature;

    private ZapPassiveScannerBridge(
            WebSocketPassiveScannerManager manager,
            NativePassiveScanner scanner,
            AnalysisFeature feature) {
        this.manager = manager;
        this.scanner = scanner;
        this.feature = feature;
    }

    /**
     * Registers the native scanner if the WebSocket passive scanner manager is available.
     *
     * @param websocket the WebSocket extension
     * @param feature analysis feature that runs the checks
     * @return the bridge, or null when native registration is not available
     */
    public static ZapPassiveScannerBridge register(
            ExtensionWebSocket websocket, AnalysisFeature feature) {
        if (websocket == null || feature == null) {
            return null;
        }
        try {
            WebSocketPassiveScannerManager manager = findManager(websocket);
            if (manager == null) {
                LOGGER.debug("WebSocket passive scanner manager is not initialized yet");
                return null;
            }
            NativePassiveScanner scanner = new NativePassiveScanner(feature);
            boolean added = manager.add(scanner);
            if (!added && !manager.isContained(scanner)) {
                LOGGER.debug("Native passive scanner was not accepted by ZAP");
                return null;
            }
            try {
                enableScanner(manager, scanner);
                if (manager.getWebSocketPassiveScanThread() == null
                        || !manager.getWebSocketPassiveScanThread().isAlive()) {
                    manager.startThread();
                }
                feature.setNativePassive(true);
            } catch (RuntimeException | LinkageError e) {
                try {
                    manager.removeScanner(scanner);
                } catch (RuntimeException ignored) {
                    // Best effort rollback.
                }
                feature.setNativePassive(false);
                throw e;
            }
            LOGGER.info("Registered native ZAP WebSocket passive scanner");
            return new ZapPassiveScannerBridge(manager, scanner, feature);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            LOGGER.debug("Cannot register native WebSocket passive scanner", e);
            return null;
        }
    }

    /**
     * Enables the scanner. WebSocket add-on 38's manager {@code setEnable} compares the passed
     * scanner with a decorator instance and therefore fails for an external scanner; find the
     * decorator directly and call its enable setter, with a public fallback.
     */
    private static void enableScanner(
            WebSocketPassiveScannerManager manager, NativePassiveScanner scanner)
            throws ReflectiveOperationException {
        try {
            Field setField =
                    WebSocketPassiveScannerManager.class.getDeclaredField("passiveScannersSet");
            setField.setAccessible(true);
            Object value = setField.get(manager);
            if (value instanceof Iterable<?> scanners) {
                for (Object decorator : scanners) {
                    if (decorator instanceof WebSocketPassiveScanner candidate
                            && candidate.getId() == scanner.getId()) {
                        Method setEnabled =
                                decorator.getClass().getMethod("setEnabled", boolean.class);
                        setEnabled.setAccessible(true);
                        setEnabled.invoke(decorator, true);
                        return;
                    }
                }
            }
        } catch (NoSuchFieldException ignored) {
            // Fall through to the public method for newer add-on versions.
        }
        manager.setEnable(scanner, true);
    }

    private static WebSocketPassiveScannerManager findManager(ExtensionWebSocket websocket)
            throws ReflectiveOperationException {
        try {
            Field field = ExtensionWebSocket.class.getDeclaredField(MANAGER_FIELD);
            field.setAccessible(true);
            Object value = field.get(websocket);
            if (value instanceof WebSocketPassiveScannerManager manager) {
                return manager;
            }
        } catch (NoSuchFieldException ignored) {
            // Fall through to searching by type for newer add-on versions.
        }
        for (Field field : ExtensionWebSocket.class.getDeclaredFields()) {
            if (WebSocketPassiveScannerManager.class.isAssignableFrom(field.getType())) {
                field.setAccessible(true);
                Object value = field.get(websocket);
                if (value instanceof WebSocketPassiveScannerManager manager) {
                    return manager;
                }
            }
        }
        return null;
    }

    /** Removes the native scanner and returns passive checks to the in-add-on worker. */
    public void unregister() {
        try {
            manager.removeScanner(scanner);
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot remove native WebSocket passive scanner", e);
        }
        feature.setNativePassive(false);
    }
}
