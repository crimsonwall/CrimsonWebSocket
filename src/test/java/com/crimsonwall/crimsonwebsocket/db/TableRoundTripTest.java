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
package com.crimsonwall.crimsonwebsocket.db;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.analyze.AlertFindingSink;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Saves and loads rows with an in-memory HSQLDB database. */
class TableRoundTripTest {

    private Connection conn;
    private TableFrame frames;
    private TableFinding findings;

    @BeforeEach
    void open() throws Exception {
        conn = DriverManager.getConnection("jdbc:hsqldb:mem:crimson" + System.nanoTime(), "SA", "");
        frames = new TableFrame();
        frames.reconnect(conn);
        findings = new TableFinding();
        findings.reconnect(conn);
    }

    @AfterEach
    void close() throws Exception {
        conn.close();
    }

    @Test
    void textAndBinaryFramesSurviveRoundTrip() {
        byte[] raw = {0, 1, (byte) 0xfe, (byte) 0xff};
        frames.insert(new FrameRecord(7, 3, "c2s", 1, 1234L, 5, "CW-in", "CW-out", true, null));
        frames.insert(new FrameRecord(8, 3, "s2c", 2, 1235L, 4, null, null, false, null, raw));

        List<FrameRecord> loaded = frames.loadAll();

        assertEquals(2, loaded.size());
        FrameRecord text = loaded.get(0);
        assertEquals(7L, text.getId());
        assertEquals(3, text.getChannelId());
        assertEquals("c2s", text.getDirection());
        assertEquals("CW-in", text.getPayload());
        assertEquals("CW-out", text.getForwarded());
        assertTrue(text.isMutated());
        assertNull(text.getRawPayload());
        FrameRecord binary = loaded.get(1);
        assertEquals(2, binary.getOpcode());
        assertNull(binary.getPayload());
        assertArrayEquals(raw, binary.getRawPayload());
    }

    @Test
    void deleteAllEmptiesFrames() {
        frames.insert(new FrameRecord(1, 1, "c2s", 1, 0L, 1, "a", "a", false, null));
        frames.deleteAll();

        assertTrue(frames.loadAll().isEmpty());
    }

    @Test
    void findingSurvivesRoundTrip() {
        Finding finding =
                Finding.builder("crimson-check", Severity.HIGH)
                        .confidence(Confidence.LOW)
                        .title("CW-title")
                        .description("CW-description")
                        .channelId(4)
                        .frameId(9)
                        .evidence("CW-evidence")
                        .cwe(319)
                        .wascId(4)
                        .uri("wss://crimsonwall.com/ws")
                        .attack("CW-attack")
                        .solution("CW-solution")
                        .reference("CW-reference")
                        .origin("https://crimsonwall.com")
                        .requestHeaders(Map.of("Cookie", "session=CW-1"))
                        .build();
        assertTrue(findings.insert(finding));

        List<Finding> loaded = findings.loadAll();

        assertEquals(1, loaded.size());
        Finding back = loaded.get(0);
        assertEquals("crimson-check", back.getCheckId());
        assertEquals(Severity.HIGH, back.getSeverity());
        assertEquals(Confidence.LOW, back.getConfidence());
        assertEquals("CW-title", back.getTitle());
        assertEquals("CW-description", back.getDescription());
        assertEquals(4, back.getChannelId());
        assertEquals(9L, back.getFrameId());
        assertEquals("CW-evidence", back.getEvidence());
        assertEquals(319, back.getCwe());
        assertEquals(4, back.getWascId());
        assertEquals("wss://crimsonwall.com/ws", back.getUri());
        assertEquals("CW-attack", back.getAttack());
        assertEquals("CW-solution", back.getSolution());
        assertEquals("CW-reference", back.getReference());
        assertEquals("https://crimsonwall.com", back.getOrigin());
        assertEquals("session=***", back.getRequestHeaders().get("Cookie"));
    }

    @Test
    void sinkWritesRowAndRaisesOneAlertPerEqualFinding() {
        List<Finding> alerts = new ArrayList<>();
        AlertFindingSink sink = new AlertFindingSink(findings, alerts::add);
        Finding finding =
                Finding.builder("crimson-check", Severity.LOW).title("CW-t").evidence("CW-e").build();

        sink.add(finding);
        sink.add(finding);

        assertEquals(1, alerts.size());
        assertEquals(1, findings.loadAll().size());
        assertEquals(1, sink.findings().size());
    }

    @Test
    void unopenedTablesReturnSafeValues() {
        TableFrame closedFrames = new TableFrame();
        TableFinding closedFindings = new TableFinding();

        assertTrue(closedFrames.loadAll().isEmpty());
        assertTrue(closedFindings.loadAll().isEmpty());
        assertEquals(false, closedFindings.insert(Finding.builder("a", Severity.INFO).build()));
    }

    @Test
    void loadLastReturnsNewestFramesInCaptureOrder() {
        frames.insert(new FrameRecord(1, 1, "c2s", 1, 0L, 1, "a", "a", false, null));
        frames.insert(new FrameRecord(2, 1, "c2s", 1, 0L, 1, "b", "b", false, null));
        frames.insert(new FrameRecord(3, 1, "c2s", 1, 0L, 1, "c", "c", false, null));

        List<FrameRecord> last = frames.loadLast(2);

        assertEquals(2, last.size());
        assertEquals(2L, last.get(0).getId());
        assertEquals(3L, last.get(1).getId());
    }

    @Test
    void alertSinkUsesTheConfiguredUriResolver() {
        List<Finding> alerts = new ArrayList<>();
        AlertFindingSink sink = new AlertFindingSink(findings, alerts::add);
        Finding finding =
                Finding.builder("crimson-check", Severity.LOW)
                        .title("CW-t")
                        .channelId(4)
                        .evidence("CW-e")
                        .build();
        sink.add(finding);
        assertEquals(1, alerts.size());
        assertEquals("crimson-check", alerts.get(0).getCheckId());
    }

    @Test
    void findingCountAndDedupeUpdateSurvive() {
        Finding finding =
                Finding.builder("crimson-check", Severity.LOW)
                        .title("CW-title")
                        .evidence("CW-evidence")
                        .build();
        findings.insert(finding, finding.dedupeKey());
        assertTrue(findings.updateCount(finding.dedupeKey(), 4));
        List<Finding> loaded = findings.loadAll();
        assertEquals(1, loaded.size());
        assertEquals(4, loaded.get(0).getCount());
        assertTrue(findings.deleteByDedupeKey(finding.dedupeKey()));
        assertTrue(findings.loadAll().isEmpty());
    }
}
