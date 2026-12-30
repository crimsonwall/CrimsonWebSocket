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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Masks credential values by default in findings, alerts, exports and stored rows. */
public final class SecretMask {

    private static final Pattern HEADER =
            Pattern.compile(
                    "(?i)((?:proxy-)?(?:authorization|cookie|set-cookie)\\s*[:=]\\s*)([^\\r\\n]+)");
    private static final String KEYS =
            "access_token|refresh_token|id_token|token|password|passwd|secret|api[_-]?key|"
                    + "sessionid|session_id|session|jsessionid|phpsessid|csrf|xsrf|sig|signature|jwt";
    private static final Pattern KEY_VALUE =
            Pattern.compile(
                    "(?i)((?:\"|')?(?:" + KEYS + ")(?:\"|')?\\s*[:=]\\s*)"
                            + "([\"']?)((?:(?:bearer|basic)\\s+)?[^\"'\\s,;&}\\]\\[]+)");
    // A quoted secret value. It can contain spaces. Mask up to the closing quote.
    private static final Pattern QUOTED_VALUE =
            Pattern.compile(
                    "(?i)((?:\"|')?(?:authorization|" + KEYS + ")(?:\"|')?\\s*[:=]\\s*)"
                            + "(?:(\")[^\"\\\\\r\\n]*+(?:\\\\.[^\"\\\\\r\\n]*+)*+"
                            + "|(')[^'\\\\\r\\n]*+(?:\\\\.[^'\\\\\r\\n]*+)*+)");
    private static final Pattern LONG_SECRET =
            Pattern.compile("\\b[A-Za-z0-9._~+/=-]{24,}\\b");
    private static final Pattern URI_USER_INFO =
            Pattern.compile("(?i)(^[a-z][a-z0-9+.-]*://)([^/@\\s]+)@");

    private SecretMask() {}

    /** Returns a copy of the headers with credential values masked. */
    public static Map<String, String> maskHeaders(Map<String, String> headers) {
        Map<String, String> out = new LinkedHashMap<>();
        if (headers == null) {
            return out;
        }
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (name == null || value == null) {
                continue;
            }
            if (isSensitiveHeader(name)) {
                out.put(name, maskHeaderValue(name, value));
            } else {
                out.put(name, value);
            }
        }
        return out;
    }

    /** Returns true when a header name carries credentials. */
    public static boolean isSensitiveHeader(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.trim().toLowerCase(Locale.ROOT);
        return lower.equals("cookie")
                || lower.equals("set-cookie")
                || lower.equals("authorization")
                || lower.equals("proxy-authorization")
                || lower.contains("token")
                || lower.contains("auth")
                || lower.contains("api-key")
                || lower.contains("apikey")
                || lower.contains("api_key")
                || lower.contains("session")
                || lower.contains("secret")
                || lower.contains("csrf")
                || lower.contains("xsrf");
    }

    /** Masks one credential header value while keeping enough shape to be useful. */
    public static String maskHeaderValue(String header, String value) {
        if (value == null) {
            return "***";
        }
        String lowerHeader = header == null ? "" : header.toLowerCase(Locale.ROOT);
        if (lowerHeader.contains("cookie")) {
            List<String> parts = new ArrayList<>();
            for (String part : value.split(";")) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                parts.add(eq > 0 ? trimmed.substring(0, eq) + "=***" : "***");
            }
            return parts.isEmpty() ? "***" : String.join("; ", parts);
        }
        String trimmed = value.trim();
        int space = trimmed.indexOf(' ');
        if (space > 0) {
            String scheme = trimmed.substring(0, space);
            if (scheme.equalsIgnoreCase("bearer")
                    || scheme.equalsIgnoreCase("basic")
                    || scheme.equalsIgnoreCase("token")
                    || scheme.equalsIgnoreCase("digest")) {
                return scheme + " ***";
            }
        }
        return "***";
    }

    /** Masks credential values in free text. */
    public static String maskText(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String masked = HEADER.matcher(text).replaceAll("$1***");
        masked = QUOTED_VALUE.matcher(masked).replaceAll("$1$2$3***");
        Matcher matcher = KEY_VALUE.matcher(masked);
        StringBuffer out = new StringBuffer();
        while (matcher.find()) {
            String replacement =
                    Matcher.quoteReplacement(matcher.group(1) + matcher.group(2) + "***");
            matcher.appendReplacement(out, replacement);
        }
        matcher.appendTail(out);
        return out.toString();
    }

    /** Masks a finding for storage/export/alerting while keeping its identity and severity. */
    public static Finding maskFinding(Finding finding) {
        if (finding == null) {
            return null;
        }
        Map<String, String> maskedHeaders = maskHeaders(finding.getRequestHeaders());
        Map<String, String> existingHeaders = finding.getRequestHeaders();
        boolean headersAlreadyMasked = maskedHeaders.equals(existingHeaders);
        String evidence = maskEvidence(finding.getCheckId(), finding.getEvidence());
        String description = maskText(finding.getDescription());
        String attack = finding.getAttack() == null ? null : maskText(finding.getAttack());
        String uri = maskUri(finding.getUri());
        if (headersAlreadyMasked
                && java.util.Objects.equals(evidence, finding.getEvidence())
                && java.util.Objects.equals(description, finding.getDescription())
                && java.util.Objects.equals(attack, finding.getAttack())
                && java.util.Objects.equals(uri, finding.getUri())) {
            return finding;
        }
        Finding.Builder builder =
                finding.toBuilder()
                        .requestHeaders(maskedHeaders)
                        .evidence(evidence)
                        .description(description)
                        .attack(attack);
        if (uri != null) {
            builder.uri(uri);
        }
        return builder.build();
    }

    /** Masks user-info and credential query parameters in a URI. */
    public static String maskUri(String uri) {
        if (uri == null || uri.isEmpty()) {
            return uri;
        }
        String masked = URI_USER_INFO.matcher(uri).replaceAll("$1***@");
        return maskText(masked);
    }

    /** Masks evidence. A secret-like standalone value is masked when the check is secret related. */
    public static String maskEvidence(String checkId, String evidence) {
        String masked = maskText(evidence);
        if (masked == null) {
            return null;
        }
        String check = checkId == null ? "" : checkId.toLowerCase(Locale.ROOT);
        boolean sensitiveCheck =
                check.contains("secret")
                        || check.contains("token")
                        || check.contains("sensitive")
                        || check.contains("credential")
                        || check.contains("password")
                        || check.contains("authz")
                        || check.contains("auth");
        if (sensitiveCheck && !masked.contains("***")) {
            Matcher matcher = LONG_SECRET.matcher(masked);
            if (matcher.find()) {
                masked = matcher.replaceAll("***");
            } else if (masked.matches("[A-Za-z0-9._~+/=-]{6,}")) {
                masked = "***";
            }
        }
        return masked;
    }
}
