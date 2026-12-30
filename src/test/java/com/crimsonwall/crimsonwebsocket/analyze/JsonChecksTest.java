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

/** Tests the JSON check kinds with paired request and reply frames. */
class JsonChecksTest {

    private final CheckEngine engine = CheckEngine.withDefaults();

    private static FrameRecord frame(long id, int channel, String direction, String payload) {
        return new FrameRecord(
                id, channel, direction, 1, 0L, payload.length(), payload, payload, false, null);
    }

    private static CollectingSink run(
            String kind, Map<String, String> params, List<FrameRecord> frames) {
        Profile profile =
                new Profile(
                        "crimson-json",
                        Map.of(),
                        List.of(new Profile.CheckDef("cw-json", kind, params)),
                        new Profile.OracleSettings(List.of(), 0L));
        CollectingSink sink = new CollectingSink();
        CheckEngine.withDefaults().run(profile, frames, Map.of(), sink);
        return sink;
    }

    @Test
    void replyMismatchIgnoresAToClientFrame() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, 1, "c2s", "{\"type\":\"open\",\"program\":\"CW-1\"}"),
                        frame(2, 1, "c2s", "{\"type\":\"opened\",\"program\":\"CW-2\"}"));
        CollectingSink sink =
                run(
                        "jsonReplyMismatch",
                        Map.of(
                                "requestWhere", "type=open",
                                "replyWhere", "type=opened",
                                "fields", "program"),
                        frames);
        assertEquals(0, sink.findings.size());
    }

    @Test
    void replyMismatchCanBeCaseSensitive() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, 1, "c2s", "{\"type\":\"open\",\"id\":\"ABC\"}"),
                        frame(2, 1, "s2c", "{\"type\":\"opened\",\"id\":\"abc\"}"));
        CollectingSink sink =
                run(
                        "jsonReplyMismatch",
                        Map.of(
                                "requestWhere", "type=open",
                                "replyWhere", "type=opened",
                                "fields", "id",
                                "caseSensitive", "true"),
                        frames);
        assertEquals(1, sink.findings.size());
    }

    @Test
    void shapeAcceptedSkipsRequestWithoutAReply() {
        List<FrameRecord> frames =
                List.of(frame(1, 1, "c2s", "{\"type\":\"open\",\"program\":\"bad\"}"));
        CollectingSink sink =
                run(
                        "jsonShapeAccepted",
                        Map.of(
                                "requestWhere", "type=open",
                                "path", "program",
                                "pattern", "^[A-Z0-9]{6}$",
                                "refuseWhere", "type=error"),
                        frames);
        assertEquals(0, sink.findings.size());
    }

    @Test
    void valuePathSupportsArrayIndexes() {
        List<FrameRecord> frames =
                List.of(
                        frame(1, 1, "c2s", "{\"type\":\"open\",\"items\":[{\"id\":\"CW-1\"}]}"),
                        frame(2, 1, "s2c", "{\"type\":\"opened\",\"items\":[{\"id\":\"CW-2\"}]}"));
        CollectingSink sink =
                run(
                        "jsonReplyMismatch",
                        Map.of(
                                "requestWhere", "type=open",
                                "replyWhere", "type=opened",
                                "fields", "items[0].id",
                                "caseSensitive", "true"),
                        frames);
        assertEquals(1, sink.findings.size());
    }
}
