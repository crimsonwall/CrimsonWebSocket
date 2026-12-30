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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class FeaturesTest {

    @Test
    void setupMacroParsesAndAppliesVariables() {
        SetupMacro macro =
                SetupMacro.fromJson(
                        "[{\"frame\":\"{\\\"op\\\":\\\"login\\\"}\","
                                + "\"extract\":{\"token\":\"token=([A-Za-z0-9-]+)\"}}]");
        assertEquals(1, macro.getSteps().size());
        assertEquals(
                "{\"token\":\"CW-123\",\"id\":5}",
                SetupMacro.applyVariables(
                        "{\"token\":\"${token}\",\"id\":5}", Map.of("token", "CW-123")));
        assertTrue(macro.toJson().contains("login"));
    }

    @Test
    void backgroundScanReportsStatusAndStop() throws Exception {
        try (BackgroundScanManager manager = new BackgroundScanManager()) {
            CountDownLatch release = new CountDownLatch(1);
            String id =
                    manager.start(
                            "test",
                            () -> {
                                release.await(5, TimeUnit.SECONDS);
                                return new ScenarioResult(
                                        java.util.List.of(), java.util.List.of());
                            });
            assertEquals(BackgroundScanManager.Status.RUNNING, manager.get(id).getStatus());
            assertTrue(manager.pause(id, true));
            assertEquals(BackgroundScanManager.Status.PAUSED, manager.get(id).getStatus());
            assertTrue(manager.pause(id, false));
            release.countDown();
            long deadline = System.currentTimeMillis() + 3000;
            while (manager.get(id).getStatus() == BackgroundScanManager.Status.RUNNING
                    && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(BackgroundScanManager.Status.COMPLETED, manager.get(id).getStatus());
            assertEquals("scan-1", id);
        }
    }

    @Test
    void jsonTextPrettyAndError() {
        assertEquals(
                "{\n  \"a\": [\n    1,\n    2\n  ]\n}",
                com.crimsonwall.crimsonwebsocket.JsonText.pretty("{\"a\":[1,2]}"));
        assertThrows(
                IllegalArgumentException.class,
                () -> com.crimsonwall.crimsonwebsocket.JsonText.parse("{bad"));
        assertNull(com.crimsonwall.crimsonwebsocket.JsonText.scalarString(null));
    }

    @Test
    void cancelAllStopsRunningScans() throws Exception {
        try (BackgroundScanManager manager = new BackgroundScanManager()) {
            CountDownLatch release = new CountDownLatch(1);
            String id =
                    manager.start(
                            "long",
                            () -> {
                                release.await(5, TimeUnit.SECONDS);
                                return new ScenarioResult(
                                        java.util.List.of(), java.util.List.of());
                            });
            Thread.sleep(50);
            assertEquals(1, manager.cancelAll());
            assertEquals(BackgroundScanManager.Status.STOPPED, manager.get(id).getStatus());
            release.countDown();
        }
    }
}
