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

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Formats findings as CSV, JSON, SARIF or JUnit XML text. This class has no Swing code. */
public final class FindingExport {

    /** CSV column names, in output order. */
    static final String[] COLUMNS = {
        "checkId", "severity", "confidence", "title", "channelId", "frameId", "evidence", "cwe",
        "wascId", "description", "count", "attack", "uri", "solution", "reference"
    };

    private FindingExport() {}

    /**
     * Formats findings as CSV. The first line holds the column names.
     *
     * @param findings the findings to write
     * @return the CSV text
     */
    public static String toCsv(List<Finding> findings) {
        StringBuilder out = new StringBuilder(String.join(",", COLUMNS)).append("\r\n");
        for (Finding raw : findings) {
            Finding f = SecretMask.maskFinding(raw);
            String[] cells = {
                f.getCheckId(),
                f.getSeverity().name(),
                f.getConfidence().name(),
                f.getTitle(),
                String.valueOf(f.getChannelId()),
                String.valueOf(f.getFrameId()),
                f.getEvidence(),
                String.valueOf(f.getCwe()),
                String.valueOf(f.getWascId()),
                f.getDescription(),
                String.valueOf(f.getCount()),
                nullToEmpty(f.getAttack()),
                nullToEmpty(f.getUri()),
                nullToEmpty(f.getSolution()),
                nullToEmpty(f.getReference())
            };
            for (int i = 0; i < cells.length; i++) {
                if (i > 0) {
                    out.append(',');
                }
                out.append(csvCell(cells[i]));
            }
            out.append("\r\n");
        }
        return out.toString();
    }

    /**
     * Formats findings as a JSON array. Every text field is written as a JSON string, even when
     * the evidence itself looks like JSON.
     *
     * @param findings the findings to write
     * @return the JSON text
     */
    public static String toJson(List<Finding> findings) {
        StringBuilder out = new StringBuilder("[");
        for (int i = 0; i < findings.size(); i++) {
            Finding f = SecretMask.maskFinding(findings.get(i));
            if (i > 0) {
                out.append(',');
            }
            out.append("\n  {");
            out.append("\n    \"checkId\": ").append(JsonText.quote(f.getCheckId())).append(',');
            out.append("\n    \"severity\": ")
                    .append(JsonText.quote(f.getSeverity().name()))
                    .append(',');
            out.append("\n    \"confidence\": ")
                    .append(JsonText.quote(f.getConfidence().name()))
                    .append(',');
            out.append("\n    \"title\": ").append(JsonText.quote(nullToEmpty(f.getTitle()))).append(',');
            out.append("\n    \"channelId\": ").append(f.getChannelId()).append(',');
            out.append("\n    \"frameId\": ").append(f.getFrameId()).append(',');
            out.append("\n    \"evidence\": ")
                    .append(JsonText.quote(nullToEmpty(f.getEvidence())))
                    .append(',');
            out.append("\n    \"cwe\": ").append(f.getCwe()).append(',');
            out.append("\n    \"wascId\": ").append(f.getWascId()).append(',');
            out.append("\n    \"description\": ")
                    .append(JsonText.quote(nullToEmpty(f.getDescription())))
                    .append(',');
            out.append("\n    \"count\": ").append(f.getCount()).append(',');
            out.append("\n    \"attack\": ")
                    .append(JsonText.quote(nullToEmpty(f.getAttack())))
                    .append(',');
            out.append("\n    \"uri\": ")
                    .append(JsonText.quote(nullToEmpty(f.getUri())))
                    .append(',');
            out.append("\n    \"solution\": ")
                    .append(JsonText.quote(nullToEmpty(f.getSolution())))
                    .append(',');
            out.append("\n    \"reference\": ")
                    .append(JsonText.quote(nullToEmpty(f.getReference())));
            out.append("\n  }");
        }
        out.append("\n]");
        return out.toString();
    }


    /**
     * Formats findings in one of the supported formats.
     *
     * @param findings findings to export
     * @param format csv, json, sarif or junit (case-insensitive)
     * @return formatted text
     * @throws IllegalArgumentException when the format is not supported
     */
    public static String format(List<Finding> findings, String format) {
        String normalized = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        switch (normalized) {
            case "csv":
                return toCsv(findings);
            case "json":
                return toJson(findings);
            case "sarif":
                return toSarif(findings);
            case "junit":
            case "junit-xml":
            case "xml":
                return toJUnit(findings);
            default:
                throw new IllegalArgumentException(
                        "unsupported export format: " + format + " (use csv, json, sarif or junit)");
        }
    }

    /**
     * Formats findings as a SARIF 2.1.0 JSON report with one rule per check id and one result per
     * finding. Secret masking is applied before writing.
     *
     * @param findings findings to export
     * @return SARIF JSON text
     */
    public static String toSarif(List<Finding> findings) {
        List<Finding> masked = new ArrayList<>();
        for (Finding finding : findings) {
            if (finding != null) {
                masked.add(SecretMask.maskFinding(finding));
            }
        }
        Map<String, Finding> rules = new LinkedHashMap<>();
        for (Finding finding : masked) {
            rules.putIfAbsent(finding.getCheckId(), finding);
        }
        List<String> ruleIds = new ArrayList<>(rules.keySet());
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        for (int i = 0; i < ruleIds.size(); i++) {
            ruleIndex.put(ruleIds.get(i), i);
        }
        StringBuilder out = new StringBuilder();
        out.append("{\n");
        out.append("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
        out.append("  \"version\": \"2.1.0\",\n");
        out.append("  \"runs\": [\n");
        out.append("    {\n");
        out.append("      \"tool\": {\n");
        out.append("        \"driver\": {\n");
        // Tools filter on this identifier. Do not change it.
        out.append("          \"name\": \"CrimsonWebSocket\",\n");
        out.append("          \"informationUri\": \"https://github.com/crimsonwall/crimsonwebsocket\",\n");
        out.append("          \"rules\": [\n");
        for (int i = 0; i < ruleIds.size(); i++) {
            Finding rule = rules.get(ruleIds.get(i));
            out.append("            {\n");
            out.append("              \"id\": ").append(JsonText.quote(rule.getCheckId())).append(",\n");
            out.append("              \"name\": ").append(JsonText.quote(rule.getCheckId())).append(",\n");
            out.append("              \"shortDescription\": {\"text\": ")
                    .append(JsonText.quote(rule.getTitle()))
                    .append("},\n");
            out.append("              \"fullDescription\": {\"text\": ")
                    .append(JsonText.quote(rule.getDescription()))
                    .append("},\n");
            out.append("              \"help\": {\"text\": ")
                    .append(JsonText.quote(rule.getSolution()))
                    .append("},\n");
            out.append("              \"properties\": {");
            out.append("\"tags\": [\"security\", \"web\", \"websocket\"");
            if (rule.getCwe() > 0) {
                out.append(", ").append(JsonText.quote("CWE-" + rule.getCwe()));
            }
            out.append("], \"severity\": ").append(JsonText.quote(rule.getSeverity().name()));
            out.append(", \"confidence\": ").append(JsonText.quote(rule.getConfidence().name()));
            out.append(", \"cwe\": ").append(rule.getCwe());
            out.append(", \"wascId\": ").append(rule.getWascId());
            out.append("}\n");
            out.append("            }").append(i < ruleIds.size() - 1 ? "," : "").append("\n");
        }
        out.append("          ]\n");
        out.append("        }\n");
        out.append("      },\n");
        out.append("      \"results\": [\n");
        for (int i = 0; i < masked.size(); i++) {
            Finding finding = masked.get(i);
            String uri = finding.getUri();
            if (uri == null || uri.isBlank()) {
                uri = "ws://channel-" + finding.getChannelId();
            }
            out.append("        {\n");
            out.append("          \"ruleId\": ").append(JsonText.quote(finding.getCheckId())).append(",\n");
            out.append("          \"ruleIndex\": ").append(ruleIndex.get(finding.getCheckId())).append(",\n");
            out.append("          \"level\": \"").append(sarifLevel(finding)).append("\",\n");
            out.append("          \"message\": {\"text\": ")
                    .append(
                            JsonText.quote(
                                    nullToEmpty(finding.getTitle())
                                            + ": "
                                            + nullToEmpty(finding.getEvidence())))
                    .append("},\n");
            out.append("          \"locations\": [{\"physicalLocation\": {")
                    .append("\"artifactLocation\": {\"uri\": ")
                    .append(JsonText.quote(uri))
                    .append("}}}],\n");
            out.append("          \"partialFingerprints\": {\"crimsonwebsocket/v1\": ")
                    .append(JsonText.quote(hash(finding.dedupeKey())))
                    .append("},\n");
            out.append("          \"properties\": {");
            out.append("\"severity\": ").append(JsonText.quote(finding.getSeverity().name()));
            out.append(", \"confidence\": ").append(JsonText.quote(finding.getConfidence().name()));
            out.append(", \"count\": ").append(finding.getCount());
            out.append(", \"channelId\": ").append(finding.getChannelId());
            out.append(", \"frameId\": ").append(finding.getFrameId());
            out.append(", \"cwe\": ").append(finding.getCwe());
            out.append(", \"wascId\": ").append(finding.getWascId());
            out.append(", \"evidence\": ").append(JsonText.quote(nullToEmpty(finding.getEvidence())));
            if (finding.getAttack() != null) {
                out.append(", \"attack\": ").append(JsonText.quote(finding.getAttack()));
            }
            out.append(", \"description\": ").append(JsonText.quote(nullToEmpty(finding.getDescription())));
            out.append(", \"solution\": ").append(JsonText.quote(nullToEmpty(finding.getSolution())));
            out.append("}\n");
            out.append("        }").append(i < masked.size() - 1 ? "," : "").append("\n");
        }
        out.append("      ]\n");
        out.append("    }\n");
        out.append("  ]\n");
        out.append("}\n");
        return out.toString();
    }

    private static String sarifLevel(Finding finding) {
        switch (finding.getSeverity()) {
            case HIGH:
                return "error";
            case MEDIUM:
            case LOW:
                return "warning";
            case INFO:
            default:
                return "note";
        }
    }

    private static String hash(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(nullToEmpty(text).getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) {
                out.append(String.format("%02x", b & 0xff));
            }
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(nullToEmpty(text).hashCode());
        }
    }

    /**
     * Formats findings as JUnit XML. Each finding is a test case; findings above INFO are
     * failures, so CI pipelines can fail on them. Secret masking is applied before writing.
     *
     * @param findings findings to export
     * @return JUnit XML text
     */
    public static String toJUnit(List<Finding> findings) {
        int total = 0;
        int failures = 0;
        StringBuilder cases = new StringBuilder();
        for (Finding raw : findings) {
            if (raw == null) {
                continue;
            }
            Finding finding = SecretMask.maskFinding(raw);
            total++;
            boolean failed = finding.getSeverity() != com.crimsonwall.crimsonwebsocket.model.Severity.INFO;
            if (failed) {
                failures++;
            }
            String name =
                    finding.getCheckId()
                            + " - "
                            + (finding.getTitle() == null ? "" : finding.getTitle());
            cases.append("  <testcase classname=\"com.crimsonwall.crimsonwebsocket\" name=\"")
                    .append(xmlEscape(name))
                    .append("\">\n");
            String evidence =
                    (finding.getEvidence() == null ? "" : finding.getEvidence())
                            + (finding.getDescription() == null || finding.getDescription().isBlank()
                                    ? ""
                                    : "\n\n" + finding.getDescription());
            if (failed) {
                cases.append("    <failure message=\"")
                        .append(
                                xmlEscape(
                                        finding.getSeverity().name()
                                                + ": "
                                                + (finding.getTitle() == null
                                                        ? ""
                                                        : finding.getTitle())))
                        .append("\" type=\"")
                        .append(xmlEscape(finding.getCheckId()))
                        .append("\">")
                        .append(xmlEscape(evidence))
                        .append("</failure>\n");
            } else {
                cases.append("    <system-out>")
                        .append(xmlEscape(evidence))
                        .append("</system-out>\n");
            }
            cases.append("  </testcase>\n");
        }
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<testsuite name=\"CrimsonWebSocket\" tests=\""
                + total
                + "\" failures=\""
                + failures
                + "\" errors=\"0\" skipped=\"0\">\n"
                + cases
                + "</testsuite>\n";
    }

    static String xmlEscape(String value) {
        String text = nullToEmpty(value);
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&':
                    out.append("&amp;");
                    break;
                case '<':
                    out.append("&lt;");
                    break;
                case '>':
                    out.append("&gt;");
                    break;
                case '"':
                    out.append("&quot;");
                    break;
                case '\'':
                    out.append("&apos;");
                    break;
                default:
                    if (c == '\t' || c == '\n' || c == '\r' || c >= 0x20) {
                        out.append(c);
                    }
                    break;
            }
        }
        return out.toString();
    }

    /**
     * Quotes one CSV cell when it holds a comma, a quote or a line break. A value that a
     * spreadsheet would run as a formula is prefixed with a single quote.
     */
    static String csvCell(String value) {
        String text = nullToEmpty(value);
        if (!text.isEmpty()) {
            char first = text.charAt(0);
            if (first == '='
                    || first == '+'
                    || first == '-'
                    || first == '@'
                    || first == '\t'
                    || first == '\r') {
                text = "'" + text;
            }
        }
        if (text.indexOf(',') >= 0
                || text.indexOf('"') >= 0
                || text.indexOf('\n') >= 0
                || text.indexOf('\r') >= 0) {
            return '"' + text.replace("\"", "\"\"") + '"';
        }
        return text;
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
