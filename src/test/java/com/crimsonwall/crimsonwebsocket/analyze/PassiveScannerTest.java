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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PassiveScannerTest {

    private static FrameRecord frame(long id, int channel, String direction, String payload) {
        return new FrameRecord(
                id, channel, direction, 1, 0L, payload.length(), payload, payload, false, null);
    }

    private static Profile profile() {
        return new Profile(
                "crimson-passive",
                Map.of(),
                List.of(
                        new Profile.CheckDef("cw-transport", "transport", Map.of()),
                        new Profile.CheckDef(
                                "cw-secret", "regexFrame", Map.of("pattern", "CW-SECRET-[0-9]+")),
                        new Profile.CheckDef("cw-echo", "echoSecret", Map.of())),
                new Profile.OracleSettings(List.of(), 0L));
    }

    private static PassiveScanner scanner(Profile profile, CollectingSink sink) {
        return new PassiveScanner(CheckEngine.withDefaults(), () -> profile, () -> sink);
    }

    @Test
    void matchingFrameRaisesOneFindingWhenOn() {
        CollectingSink sink = new CollectingSink();
        PassiveScanner scanner = scanner(profile(), sink);

        scanner.onFrame(frame(1, 1, "s2c", "{\"v\":\"CW-SECRET-42\"}"));
        scanner.onFrame(frame(2, 1, "s2c", "{\"v\":\"harmless\"}"));

        assertEquals(1, sink.findings.size());
        assertEquals("cw-secret", sink.findings.get(0).getCheckId());
        assertEquals(1L, sink.findings.get(0).getFrameId());
    }

    @Test
    void noFindingWhenOff() {
        CollectingSink sink = new CollectingSink();
        PassiveScanner scanner = scanner(profile(), sink);
        scanner.setEnabled(false);

        scanner.onFrame(frame(1, 1, "s2c", "CW-SECRET-42"));

        assertEquals(0, sink.findings.size());
    }

    @Test
    void transportCheckDoesNotRun() {
        CollectingSink sink = new CollectingSink();
        Profile onlyTransport =
                new Profile(
                        "crimson-transport",
                        Map.of(),
                        List.of(new Profile.CheckDef("cw-transport", "transport", Map.of())),
                        new Profile.OracleSettings(List.of(), 0L));
        scanner(onlyTransport, sink).onFrame(frame(1, 1, "c2s", "anything"));
        assertEquals(0, sink.countFor("cw-transport"));
    }

    @Test
    void echoSecretUsesEarlierClientFrame() {
        CollectingSink sink = new CollectingSink();
        PassiveScanner scanner = scanner(profile(), sink);

        scanner.onFrame(frame(1, 1, "c2s", "{\"password\":\"CW-PASS-9999\"}"));
        scanner.onFrame(frame(2, 1, "s2c", "{\"echo\":\"CW-PASS-9999\"}"));

        assertEquals(1, sink.countFor("cw-echo"));
    }

    @Test
    void toggleTurnsScanOnAgain() {
        CollectingSink sink = new CollectingSink();
        PassiveScanner scanner = scanner(profile(), sink);
        scanner.setEnabled(false);
        scanner.onFrame(frame(1, 1, "s2c", "CW-SECRET-1"));
        scanner.setEnabled(true);
        scanner.onFrame(frame(2, 1, "s2c", "CW-SECRET-2"));
        assertEquals(1, sink.findings.size());
    }

    @Test
    void evaluateReturnsFindingsWithoutDeliveringToSink() {
        CollectingSink sink = new CollectingSink();
        PassiveScanner scanner = scanner(profile(), sink);
        List<com.crimsonwall.crimsonwebsocket.model.Finding> found =
                scanner.evaluate(frame(1, 1, "s2c", "{\"v\":\"CW-SECRET-42\"}"));
        assertEquals(1, found.size());
        assertEquals("cw-secret", found.get(0).getCheckId());
        assertEquals(0, sink.findings.size());
    }

    @Test
    void nativeScannerExposesStableIdAndName() {
        NativePassiveScanner scanner = new NativePassiveScanner(null);
        assertEquals(NativePassiveScanner.SCANNER_ID, scanner.getId());
        assertEquals("Crimson WebSocket passive checks", scanner.getName());
    }
}
