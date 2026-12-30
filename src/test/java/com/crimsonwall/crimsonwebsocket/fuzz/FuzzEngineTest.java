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
package com.crimsonwall.crimsonwebsocket.fuzz;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Tests that the fuzz engine refuses the destructive payload set when consent is off. */
class FuzzEngineTest {

    @Test
    void oversizedSetNeedsConsentBeforeItTouchesTheSession() {
        Profile profile =
                new Profile(
                        "crimson-test-profile",
                        java.util.Map.of("oversized", List.of("CW-OVERSIZED")),
                        List.of(),
                        new Profile.OracleSettings(List.of(), 0));
        FuzzEngine engine = new FuzzEngine(profile, Duration.ofSeconds(1));

        // The gate check must run before the engine ever touches the session, so a null
        // session here still proves the gate, not a connection failure.
        assertThrows(
                IllegalStateException.class,
                () ->
                        engine.run(
                                null,
                                "{\"q\":\"CW-OLD\"}",
                                FuzzTarget.jsonPath("q"),
                                "oversized",
                                ConsentGate.closed()));
    }

    @Test
    void unknownPayloadSetIsRejected() {
        Profile profile =
                new Profile(
                        "crimson-test-profile",
                        java.util.Map.of("sqli", List.of("CW-1")),
                        List.of(),
                        new Profile.OracleSettings(List.of(), 0));
        FuzzEngine engine = new FuzzEngine(profile, Duration.ofSeconds(1));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        engine.run(
                                null,
                                "{\"q\":\"CW-OLD\"}",
                                FuzzTarget.jsonPath("q"),
                                "missing",
                                ConsentGate.closed()));
    }

    @Test
    void expandsOversizedGeneratorAndOastPlaceholder() {
        Profile profile =
                new Profile(
                        "crimson-test-profile",
                        java.util.Map.of("s", List.of("CW-1")),
                        List.of(),
                        new Profile.OracleSettings(List.of(), 0));
        FuzzEngine engine =
                new FuzzEngine(
                        profile,
                        Duration.ofSeconds(1),
                        com.crimsonwall.crimsonwebsocket.scenario.SetupMacro.empty(),
                        "https://oast.crimsonwall.com/cb",
                        null);
        String generated = engine.expandPayload("CW-OVERSIZED-1000");
        org.junit.jupiter.api.Assertions.assertEquals(1000, generated.length());
        org.junit.jupiter.api.Assertions.assertTrue(generated.startsWith("CW-OVERSIZED-"));
        org.junit.jupiter.api.Assertions.assertEquals(
                "https://oast.crimsonwall.com/cb/x",
                engine.expandPayload("${OAST}/x"));
    }

    @Test
    void timingConfirmationChangesTheLastNumber() {
        org.junit.jupiter.api.Assertions.assertEquals(
                "1' WAITFOR DELAY '0:0:7'--",
                FuzzEngine.timingConfirmationPayload("1' WAITFOR DELAY '0:0:5'--"));
    }
}
