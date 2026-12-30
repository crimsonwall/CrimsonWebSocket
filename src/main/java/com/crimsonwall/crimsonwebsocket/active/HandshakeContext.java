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
package com.crimsonwall.crimsonwebsocket.active;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Settings for one handshake attempt. Immutable.
 *
 * <p>A context holds the target URI, the extra headers to send, and the origin header. Use the
 * {@code with} methods to build a changed copy for a check variant. Each copy keeps the original
 * unchanged.
 */
public final class HandshakeContext {

    private final URI uri;
    private final Map<String, String> headers;
    private final String origin;
    private final String sameSite;

    /**
     * Creates a handshake context.
     *
     * @param uri target URI, scheme {@code ws} or {@code wss}
     * @param headers extra headers to send, such as a cookie or a token
     * @param origin the Origin header value, or null to send none
     */
    public HandshakeContext(URI uri, Map<String, String> headers, String origin) {
        this(uri, headers, origin, "");
    }

    /**
     * Creates a handshake context with captured SameSite information.
     *
     * @param uri target URI, scheme {@code ws} or {@code wss}
     * @param headers extra headers to send, such as a cookie or a token
     * @param origin the Origin header value, or null to send none
     * @param sameSite SameSite attributes seen on the captured cookie, or null
     */
    public HandshakeContext(
            URI uri, Map<String, String> headers, String origin, String sameSite) {
        this.uri = uri == null ? null : HandshakeCapture.toWsUri(uri);
        this.headers =
                new LinkedHashMap<>(headers == null ? Map.of() : headers);
        this.origin = origin;
        this.sameSite = sameSite == null ? "" : sameSite;
    }

    /** Returns the target URI. */
    public URI getUri() {
        return uri;
    }

    /** Returns the extra headers, excluding Origin. */
    public Map<String, String> getHeaders() {
        return new LinkedHashMap<>(headers);
    }

    /** Returns the Origin header value, or null when none is sent. */
    public String getOrigin() {
        return origin;
    }

    /** Returns the captured SameSite attributes, or an empty string when not known. */
    public String getSameSite() {
        return sameSite;
    }

    /**
     * Returns a copy with a changed Origin header.
     *
     * @param newOrigin the new origin, or null to send no Origin header
     * @return the changed copy
     */
    public HandshakeContext withOrigin(String newOrigin) {
        return new HandshakeContext(uri, headers, newOrigin, sameSite);
    }

    /**
     * Returns a copy with one extra header set.
     *
     * <p>The method replaces an existing header with the same name without regard to case.
     *
     * @param name header name
     * @param value header value
     * @return the changed copy
     */
    public HandshakeContext withHeader(String name, String value) {
        Map<String, String> copy = new LinkedHashMap<>(headers);
        removeHeader(copy, name);
        copy.put(name, value);
        return new HandshakeContext(uri, copy, origin, sameSite);
    }

    /**
     * Returns a copy with one header removed.
     *
     * @param name header name, matched without regard to case
     * @return the changed copy
     */
    public HandshakeContext withoutHeader(String name) {
        Map<String, String> copy = new LinkedHashMap<>(headers);
        removeHeader(copy, name);
        return new HandshakeContext(uri, copy, origin, sameSite);
    }

    /**
     * Returns a copy with all credential headers removed. Non-credential headers such as
     * {@code Sec-WebSocket-Protocol} stay.
     *
     * @return the changed copy
     */
    public HandshakeContext withoutCredentialHeaders() {
        Map<String, String> copy = new LinkedHashMap<>(headers);
        copy.keySet().removeIf(HandshakeContext::isCredentialHeader);
        return new HandshakeContext(uri, copy, origin, sameSite);
    }

    /**
     * Returns a copy with credential headers and credentials in the URI query and path removed.
     *
     * @return the changed copy
     */
    public HandshakeContext withoutCredentials() {
        Map<String, String> copy = new LinkedHashMap<>(headers);
        copy.keySet().removeIf(HandshakeContext::isCredentialHeader);
        URI cleaned = stripUriCredentials(uri);
        return new HandshakeContext(cleaned, copy, origin, sameSite);
    }

    /**
     * Returns true when any header carries a session or token value.
     *
     * @param name header name
     * @return true when the header is a credential header
     */
    public static boolean isCredentialHeader(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.trim().toLowerCase(Locale.ROOT);
        if (lower.equals("cookie") || lower.equals("authorization")) {
            return true;
        }
        return lower.contains("token")
                || lower.contains("auth")
                || lower.contains("api-key")
                || lower.contains("apikey")
                || lower.contains("api_key")
                || lower.contains("session")
                || lower.contains("csrf")
                || lower.contains("xsrf")
                || lower.contains("secret");
    }

    /** Returns true when a query parameter or path segment name carries a credential. */
    public static boolean isCredentialName(String name) {
        if (name == null) {
            return false;
        }
        String lower = name.trim().toLowerCase(Locale.ROOT);
        return lower.equals("token")
                || lower.equals("access_token")
                || lower.equals("id_token")
                || lower.equals("refreshtoken")
                || lower.equals("refresh_token")
                || lower.equals("auth")
                || lower.equals("authorization")
                || lower.equals("session")
                || lower.equals("sessionid")
                || lower.equals("session_id")
                || lower.equals("jsessionid")
                || lower.equals("phpsessid")
                || lower.equals("api_key")
                || lower.equals("apikey")
                || lower.equals("api-key")
                || lower.equals("key")
                || lower.equals("password")
                || lower.equals("passwd")
                || lower.equals("pwd")
                || lower.equals("secret")
                || lower.equals("sig")
                || lower.equals("signature")
                || lower.equals("jwt")
                || lower.equals("csrf")
                || lower.equals("xsrf")
                || lower.equals("code");
    }

    /** Returns true when the context carries credentials in a header or in the URI. */
    public boolean hasCredentials() {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (isCredentialHeader(entry.getKey())
                    && entry.getValue() != null
                    && !entry.getValue().isBlank()) {
                return true;
            }
        }
        return hasUriCredentials(uri);
    }

    private static void removeHeader(Map<String, String> map, String name) {
        if (name == null) {
            return;
        }
        map.keySet().removeIf(key -> key != null && key.equalsIgnoreCase(name));
    }

    /**
     * Returns a copy with credential headers and URL credentials removed. Non-credential
     * headers such as {@code Sec-WebSocket-Protocol} stay.
     *
     * @return the changed copy
     */
    public HandshakeContext withoutHeaders() {
        return withoutCredentials();
    }

    /**
     * Returns a copy with a changed URI scheme. The effective port of the original URI stays.
     *
     * <p>Use this to test a downgrade from {@code wss} to {@code ws}.
     *
     * @param scheme new scheme, such as {@code ws}
     * @return the changed copy
     */
    public HandshakeContext withScheme(String scheme) {
        return new HandshakeContext(
                replaceSchemeAndPort(uri, scheme, schemePort(scheme)), headers, origin, sameSite);
    }

    /**
     * Returns a copy with a changed URI scheme and an explicit port.
     *
     * @param scheme new scheme
     * @param port new port
     * @return the changed copy
     */
    public HandshakeContext withSchemeAndPort(String scheme, int port) {
        return new HandshakeContext(
                replaceSchemeAndPort(uri, scheme, port), headers, origin, sameSite);
    }

    /**
     * Returns a copy with a changed URI port.
     *
     * @param port new port
     * @return the changed copy
     */
    public HandshakeContext withPort(int port) {
        return new HandshakeContext(
                replaceSchemeAndPort(uri, uri.getScheme(), port), headers, origin, sameSite);
    }

    private int schemePort(String scheme) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        // Keep the effective port of the original URI so a downgrade test hits the same port.
        String original = uri.getScheme();
        if ("wss".equalsIgnoreCase(original)) {
            return 443;
        }
        if ("ws".equalsIgnoreCase(original)) {
            return 80;
        }
        return "wss".equalsIgnoreCase(scheme) ? 443 : 80;
    }

    private static URI replaceSchemeAndPort(URI uri, String scheme, int port) {
        if (uri == null) {
            return null;
        }
        String text = uri.toString();
        int sep = text.indexOf("://");
        if (sep < 0) {
            try {
                return new URI(scheme + ":" + text);
            } catch (URISyntaxException e) {
                throw new IllegalArgumentException("cannot build a " + scheme + " URI", e);
            }
        }
        int authorityStart = sep + 3;
        int authorityEnd = text.length();
        for (int i = authorityStart; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        String authority = text.substring(authorityStart, authorityEnd);
        int at = authority.lastIndexOf('@');
        String user = at >= 0 ? authority.substring(0, at + 1) : "";
        String hostPort = at >= 0 ? authority.substring(at + 1) : authority;
        String host = stripPort(hostPort);
        String newAuthority = user + host + (port > 0 ? ":" + port : "");
        String rebuilt =
                scheme
                        + "://"
                        + newAuthority
                        + text.substring(authorityEnd);
        try {
            return new URI(rebuilt);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("cannot build a " + scheme + " URI", e);
        }
    }

    private static String stripPort(String hostPort) {
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            return close >= 0 ? hostPort.substring(0, close + 1) : hostPort;
        }
        int colon = hostPort.lastIndexOf(':');
        return colon > 0 ? hostPort.substring(0, colon) : hostPort;
    }

    private static URI stripUriCredentials(URI uri) {
        if (uri == null) {
            return null;
        }
        String rawPath = uri.getRawPath();
        String rawQuery = uri.getRawQuery();
        if ((rawPath == null || rawPath.isEmpty()) && (rawQuery == null || rawQuery.isEmpty())) {
            return uri;
        }
        String newPath = stripPathCredentials(rawPath);
        String newQuery = stripQueryCredentials(rawQuery);
        if (java.util.Objects.equals(rawPath, newPath)
                && java.util.Objects.equals(rawQuery, newQuery)) {
            return uri;
        }
        String text = uri.toString();
        int schemeSep = text.indexOf("://");
        int authorityStart = schemeSep < 0 ? 0 : schemeSep + 3;
        int authorityEnd = text.length();
        for (int i = authorityStart; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        String authority = text.substring(authorityStart, authorityEnd);
        String fragment = uri.getRawFragment() == null ? "" : "#" + uri.getRawFragment();
        String scheme = uri.getScheme();
        String prefix = scheme == null ? "" : scheme + "://";
        StringBuilder rebuilt = new StringBuilder(prefix).append(authority);
        if (newPath != null && !newPath.isEmpty()) {
            rebuilt.append(newPath);
        } else if (newQuery != null && !newQuery.isEmpty()) {
            rebuilt.append('/');
        }
        if (newQuery != null && !newQuery.isEmpty()) {
            rebuilt.append('?').append(newQuery);
        }
        rebuilt.append(fragment);
        try {
            return new URI(rebuilt.toString());
        } catch (URISyntaxException e) {
            return uri;
        }
    }

    private static String stripPathCredentials(String rawPath) {
        if (rawPath == null || rawPath.isEmpty() || rawPath.indexOf(';') < 0) {
            return rawPath;
        }
        // Only remove explicit matrix parameters such as ;jsessionid=... . Never remove
        // endpoint words or path identifiers: changing the path tests a different endpoint.
        String[] parts = rawPath.split("/", -1);
        List<String> out = new ArrayList<>();
        for (String part : parts) {
            if (part.indexOf(';') < 0) {
                out.add(part);
                continue;
            }
            String[] matrix = part.split(";", -1);
            StringBuilder kept = new StringBuilder(matrix[0]);
            for (int i = 1; i < matrix.length; i++) {
                String item = matrix[i];
                int eq = item.indexOf('=');
                String name = eq >= 0 ? decode(item.substring(0, eq)) : item;
                if (!isCredentialName(name)) {
                    kept.append(';').append(item);
                }
            }
            out.add(kept.toString());
        }
        return String.join("/", out);
    }

    private static String stripQueryCredentials(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return rawQuery;
        }
        String[] pairs = rawQuery.split("&", -1);
        List<String> kept = new ArrayList<>();
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String rawName = eq >= 0 ? pair.substring(0, eq) : pair;
            if (isCredentialName(decode(rawName))) {
                continue;
            }
            kept.add(pair);
        }
        return String.join("&", kept);
    }

    private static boolean hasUriCredentials(URI uri) {
        if (uri == null) {
            return false;
        }
        URI cleaned = stripUriCredentials(uri);
        return !java.util.Objects.equals(uri, cleaned);
    }

    private static String decode(String text) {
        try {
            return URLDecoder.decode(text, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return text;
        }
    }
}
