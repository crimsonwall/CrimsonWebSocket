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
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class GenericChecksTest {

    private final CheckEngine engine = CheckEngine.withDefaults();

    private static FrameRecord frame(long id, int channel, String direction, String payload) {
        return new FrameRecord(
                id, channel, direction, 1, 0L, payload.length(), payload, payload, false, null);
    }

    private CollectingSink run(
            String kind, Map<String, String> params, List<FrameRecord> frames, Map<Integer, String> urls) {
        Profile profile =
                new Profile(
                        "crimson-test",
                        Map.of(),
                        List.of(new Profile.CheckDef("crimson-check", kind, params)),
                        new Profile.OracleSettings(List.of(), 0L));
        CollectingSink sink = new CollectingSink();
        engine.run(profile, frames, urls, sink);
        return sink;
    }

    @Test
    void transportFlagsCleartextChannelOnly() {
        List<FrameRecord> frames = List.of(frame(1, 1, "c2s", "a"), frame(2, 2, "c2s", "b"));
        Map<Integer, String> urls =
                Map.of(1, "ws://app.crimsonwall.com/s", 2, "wss://app.crimsonwall.com/s");

        CollectingSink sink = run("transport", Map.of(), frames, urls);

        assertEquals(1, sink.findings.size());
        Finding finding = sink.findings.get(0);
        assertEquals(1, finding.getChannelId());
        assertEquals(1L, finding.getFrameId());
        assertEquals(319, finding.getCwe());
    }

    @Test
    void transportCanBeSwitchedOff() {
        CollectingSink sink =
                run("transport", Map.of("requireTls", "false"), List.of(), Map.of(1, "ws://x"));

        assertTrue(sink.findings.isEmpty());
    }

    @Test
    void regexFrameFlagsMatchingFrame() {
        List<FrameRecord> frames =
                List.of(frame(1, 1, "c2s", "{\"password\":\"CW-pass\"}"), frame(2, 1, "s2c", "ok"));

        CollectingSink sink = run("regexFrame", Map.of("pattern", "(?i)password"), frames, Map.of());

        assertEquals(1, sink.findings.size());
        assertEquals(1L, sink.findings.get(0).getFrameId());
        assertEquals("password", sink.findings.get(0).getEvidence());
    }

    @Test
    void regexFrameHonoursDirection() {
        List<FrameRecord> frames = List.of(frame(1, 1, "c2s", "secret"), frame(2, 1, "s2c", "secret"));

        CollectingSink sink =
                run("regexFrame", Map.of("pattern", "secret", "direction", "s2c"), frames, Map.of());

        assertEquals(1, sink.findings.size());
        assertEquals(2L, sink.findings.get(0).getFrameId());
    }

    @Test
    void echoSecretFlagsServerEcho() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, 1, "c2s", "{\"token\":\"CW-token-12345\"}"),
                        frame(2, 1, "s2c", "{\"ok\":true,\"you_sent\":\"CW-token-12345\"}"));

        CollectingSink sink = run("echoSecret", Map.of(), frames, Map.of());

        assertEquals(1, sink.findings.size());
        assertEquals(2L, sink.findings.get(0).getFrameId());
        assertEquals("CW-token-12345", sink.findings.get(0).getEvidence());
    }

    @Test
    void echoSecretIgnoresReplyWithoutSecret() {
        List<FrameRecord> frames =
                List.of(frame(1, 1, "c2s", "{\"token\":\"CW-token-12345\"}"), frame(2, 1, "s2c", "{}"));

        assertTrue(run("echoSecret", Map.of(), frames, Map.of()).findings.isEmpty());
    }

    @Test
    void largeFrameFlagsLongFrame() {
        List<FrameRecord> frames = List.of(frame(1, 1, "c2s", "x".repeat(50)), frame(2, 1, "c2s", "y"));

        CollectingSink sink = run("largeFrame", Map.of("maxLength", "10"), frames, Map.of());

        assertEquals(1, sink.findings.size());
        assertEquals(1L, sink.findings.get(0).getFrameId());
    }

    @Test
    void largeFrameFlagsMalformedJson() {
        List<FrameRecord> frames = List.of(frame(1, 1, "s2c", "{\"a\":"), frame(2, 1, "s2c", "{\"a\":1}"));

        CollectingSink sink = run("largeFrame", Map.of(), frames, Map.of());

        assertEquals(1, sink.findings.size());
        assertEquals(1L, sink.findings.get(0).getFrameId());
    }

    @Test
    void largeFrameFlagsUnreadableFrame() {
        FrameRecord broken =
                new FrameRecord(1, 1, "s2c", 1, 0L, 0, null, null, false, "CharacterCodingException");

        CollectingSink sink = run("largeFrame", Map.of(), List.of(broken), Map.of());

        assertEquals(1, sink.findings.size());
    }

    @Test
    void transportAlsoFlagsHttpUrlFromCapturedChannel() {
        CollectingSink sink =
                run(
                        "transport",
                        Map.of(),
                        List.of(frame(1, 1, "c2s", "a")),
                        Map.of(1, "http://app.crimsonwall.com/s"));
        assertEquals(1, sink.findings.size());
        assertEquals(1, sink.findings.get(0).getChannelId());
    }
}
