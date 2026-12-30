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
package com.crimsonwall.crimsonwebsocket.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

class SecretMaskTest {

    @Test
    void masksCookieAndAuthorizationHeaders() {
        Map<String, String> masked =
                SecretMask.maskHeaders(
                        Map.of(
                                "Cookie", "session=CW-SECRET; theme=dark",
                                "Authorization", "Bearer CW-TOKEN",
                                "Accept", "application/json"));
        assertEquals("session=***; theme=***", masked.get("Cookie"));
        assertEquals("Bearer ***", masked.get("Authorization"));
        assertEquals("application/json", masked.get("Accept"));
    }

    @Test
    void masksCredentialValuesInTextAndEvidence() {
        assertTrue(SecretMask.maskText("?access_token=CW-1&x=2").contains("access_token=***"));
        assertFalse(SecretMask.maskText("Authorization: Bearer CW-SECRET").contains("CW-SECRET"));
        assertEquals("token=***", SecretMask.maskEvidence("check", "token=CW-SECRET"));
        assertEquals("***", SecretMask.maskEvidence("echoSecret", "CW-token-12345"));
        assertEquals(
                "Credential headers and URL credentials: absent",
                SecretMask.maskEvidence(
                        "authz-replay-no-credentials",
                        "Credential headers and URL credentials: absent"));
    }

    @Test
    void findingBuilderMasksHeaders() {
        Finding finding =
                Finding.builder("c", Severity.HIGH)
                        .requestHeaders(Map.of("Authorization", "Bearer CW-TOKEN"))
                        .build();
        assertEquals("Bearer ***", finding.getRequestHeaders().get("Authorization"));
    }

    @Test
    void masksUriUserInfoAndQueryCredentialsInFindings() {
        Finding finding =
                Finding.builder("c", Severity.LOW)
                        .uri("wss://user:CW-PASS@host/ws?token=CW-TOKEN&x=1")
                        .build();
        Finding masked = SecretMask.maskFinding(finding);
        assertFalse(masked.getUri().contains("CW-PASS"), masked.getUri());
        assertFalse(masked.getUri().contains("CW-TOKEN"), masked.getUri());
        assertTrue(masked.getUri().contains("***"), masked.getUri());
    }
}
