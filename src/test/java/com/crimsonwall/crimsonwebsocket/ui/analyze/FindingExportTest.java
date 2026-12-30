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
package com.crimsonwall.crimsonwebsocket.ui.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;

class FindingExportTest {

    private static Finding sample() {
        return Finding.builder("CW-check", Severity.HIGH)
                .title("Title, with comma")
                .description("Line one\nLine \"two\"")
                .channelId(3)
                .frameId(9)
                .evidence("CW-evidence")
                .cwe(200)
                .wascId(13)
                .build();
    }

    @Test
    void csvHasHeaderAndQuotesSpecialCells() {
        String csv = FindingExport.toCsv(List.of(sample()));
        String[] lines = csv.split("\r\n", -1);
        assertTrue(lines[0].startsWith("checkId,severity,confidence,title"));
        assertTrue(lines[1].startsWith("CW-check,HIGH,"));
        assertTrue(csv.contains("\"Title, with comma\""));
        assertTrue(csv.contains("\"Line one\nLine \"\"two\"\"\""));
    }

    @Test
    void emptyListGivesHeaderOnly() {
        assertEquals(FindingExport.COLUMNS.length, FindingExport.toCsv(List.of()).trim().split(",").length);
    }

    @Test
    void jsonHoldsOneObjectForEachFinding() {
        JSONArray array = JSONArray.fromObject(FindingExport.toJson(List.of(sample(), sample())));
        assertEquals(2, array.size());
        assertEquals("CW-check", array.getJSONObject(0).getString("checkId"));
        assertEquals(9, array.getJSONObject(0).getLong("frameId"));
        assertEquals("HIGH", array.getJSONObject(0).getString("severity"));
    }

    @Test
    void jsonEvidenceAlwaysStaysAString() {
        Finding finding =
                Finding.builder("c", Severity.LOW).evidence("{\"a\":1}").build();
        String json = FindingExport.toJson(List.of(finding));
        assertTrue(json.contains("\"evidence\": \"{\\\"a\\\":1}\""), json);
    }

    @Test
    void csvCellStartingWithFormulaSymbolIsPrefixed() {
        assertEquals("'=HYPERLINK(1)", FindingExport.csvCell("=HYPERLINK(1)"));
        assertEquals("'+1", FindingExport.csvCell("+1"));
        assertEquals("'-1", FindingExport.csvCell("-1"));
        assertEquals("'@x", FindingExport.csvCell("@x"));
    }

    @Test
    void sarifContainsRulesResultsAndMaskedEvidence() {
        Finding sample =
                Finding.builder("CW-secret", Severity.HIGH)
                        .title("Secret title")
                        .description("Description")
                        .channelId(3)
                        .frameId(9)
                        .evidence("Cookie: session=CW-SECRET")
                        .cwe(200)
                        .wascId(13)
                        .solution("Fix it")
                        .build();
        JSONObject sarif = JSONObject.fromObject(FindingExport.toSarif(List.of(sample)));
        assertEquals("2.1.0", sarif.getString("version"));
        JSONObject run = sarif.getJSONArray("runs").getJSONObject(0);
        JSONObject rule =
                run.getJSONObject("tool").getJSONObject("driver").getJSONArray("rules").getJSONObject(0);
        assertEquals("CW-secret", rule.getString("id"));
        JSONObject result = run.getJSONArray("results").getJSONObject(0);
        assertEquals("CW-secret", result.getString("ruleId"));
        assertEquals("error", result.getString("level"));
        assertTrue(result.getString("message").contains("Secret title"));
        assertTrue(!result.toString().contains("CW-SECRET"), result.toString());
    }

    @Test
    void junitEscapesTextAndCountsFailures() {
        Finding high =
                Finding.builder("CW-high", Severity.HIGH)
                        .title("A & B <tag>")
                        .evidence("ev < 1 && x > 0")
                        .build();
        Finding info = Finding.builder("CW-info", Severity.INFO).title("Info only").build();
        String xml = FindingExport.toJUnit(List.of(high, info));
        assertTrue(xml.contains("tests=\"2\""));
        assertTrue(xml.contains("failures=\"1\""));
        assertTrue(xml.contains("A &amp; B &lt;tag&gt;"));
        assertTrue(xml.contains("ev &lt; 1 &amp;&amp; x &gt; 0"));
        assertTrue(xml.contains("<system-out>"));
        assertTrue(xml.contains("name=\"CW-info - Info only\""));
    }

    @Test
    void formatRejectsUnknownFormat() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> FindingExport.format(List.of(sample()), "pdf"));
    }
}
