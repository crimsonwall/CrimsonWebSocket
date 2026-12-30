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

import com.crimsonwall.crimsonwebsocket.ExtensionCrimsonWebSocket;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;

/**
 * Builds a baseline {@link HandshakeContext} from the handshake that ZAP captured for a channel.
 *
 * <p>The captured upgrade request holds the real Origin, Cookie and token headers. The active
 * tests use them, so the user does not type each header.
 */
public final class HandshakeCapture {

    private static final Logger LOGGER = LogManager.getLogger(HandshakeCapture.class);

    /** Header names that always carry over to the baseline. */
    private static final String[] FIXED_HEADERS = {
        "cookie", "authorization", "sec-websocket-protocol"
    };

    /** Parts of a header name that mark a token or a session header. */
    private static final String[] TOKEN_MARKERS = {
        "token", "auth", "api-key", "apikey", "session", "csrf", "xsrf"
    };

    private static final Pattern SAME_SITE =
            Pattern.compile("(?i);\\s*SameSite\\s*=\\s*([^;\\s]+)");

    private HandshakeCapture() {}

    /**
     * Maps an HTTP or WebSocket URI to a WebSocket URI: {@code http} to {@code ws} and
     * {@code https} to {@code wss}. The raw path and query stay byte for byte the same.
     *
     * @param uri the URI to convert, or null
     * @return the converted URI, or null for null
     */
    public static URI toWsUri(URI uri) {
        if (uri == null) {
            return null;
        }
        String scheme = uri.getScheme();
        if (scheme == null) {
            return uri;
        }
        String lower = scheme.toLowerCase(Locale.ROOT);
        String mapped;
        if ("http".equals(lower)) {
            mapped = "ws";
        } else if ("https".equals(lower)) {
            mapped = "wss";
        } else {
            return uri;
        }
        String text = uri.toString();
        String converted = mapped + text.substring(scheme.length());
        try {
            return new URI(converted);
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("cannot build a WebSocket URI: " + uri, e);
        }
    }

    /**
     * Maps a URI text to a WebSocket URI, keeping the raw path and query.
     *
     * @param url the URI text, or null or blank
     * @return the converted URI, or null
     */
    public static URI toWsUri(String url) {
        if (url == null || url.isBlank()) {
            return null;
        }
        try {
            return toWsUri(URI.create(url.trim()));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("not a valid URI: " + url, e);
        }
    }

    /**
     * Maps a WebSocket URI to its HTTP form for the ZAP site tree: {@code ws} to {@code http}
     * and {@code wss} to {@code https}.
     *
     * @param uri the URI
     * @return the HTTP URI
     */
    public static URI toHttpUri(URI uri) {
        if (uri == null || uri.getScheme() == null) {
            return uri;
        }
        String scheme = uri.getScheme();
        String lower = scheme.toLowerCase(Locale.ROOT);
        String mapped;
        if ("ws".equals(lower)) {
            mapped = "http";
        } else if ("wss".equals(lower)) {
            mapped = "https";
        } else {
            return uri;
        }
        String text = uri.toString();
        try {
            return new URI(mapped + text.substring(scheme.length()));
        } catch (java.net.URISyntaxException e) {
            return uri;
        }
    }

    /** Maps a URI text to an HTTP URI for the ZAP site tree. */
    public static String toHttpUri(String uri) {
        if (uri == null || uri.isBlank()) {
            return uri;
        }
        try {
            return toHttpUri(URI.create(uri.trim())).toString();
        } catch (RuntimeException e) {
            return uri;
        }
    }

    /**
     * Finds a channel and builds the baseline from its handshake. Closed channels are included.
     *
     * @param extension the extension that lists the channels
     * @param channelId the channel id
     * @return the baseline, or empty when the channel or its handshake is not available
     */
    public static Optional<HandshakeContext> forChannel(
            ExtensionCrimsonWebSocket extension, int channelId) {
        if (extension == null) {
            return Optional.empty();
        }
        WebSocketChannelDTO channel = extension.findChannel(channelId);
        if (channel != null) {
            return fromChannel(channel);
        }
        for (WebSocketChannelDTO candidate : extension.allChannels()) {
            if (candidate.getId() != null && candidate.getId() == channelId) {
                return fromChannel(candidate);
            }
        }
        return Optional.empty();
    }

    /**
     * Builds the baseline from one channel.
     *
     * @param channel the channel
     * @return the baseline, or empty when the handshake is not available
     */
    public static Optional<HandshakeContext> fromChannel(WebSocketChannelDTO channel) {
        try {
            if (channel.getHandshakeReference() == null) {
                return Optional.empty();
            }
            HttpMessage message = channel.getHandshakeReference().getHttpMessage();
            return Optional.ofNullable(fromMessage(channel.getUrl(), message));
        } catch (Exception e) {
            LOGGER.debug("Cannot read the handshake of channel {}", channel.getId(), e);
            return Optional.empty();
        }
    }

    /**
     * Builds the baseline from an upgrade request.
     *
     * @param channelUrl the channel URL, or null to use the request URI
     * @param message the captured upgrade message
     * @return the baseline, or null when no usable URI exists
     */
    public static HandshakeContext fromMessage(String channelUrl, HttpMessage message) {
        if (message == null) {
            return null;
        }
        URI uri = websocketUri(channelUrl, message);
        if (uri == null) {
            return null;
        }
        Map<String, String> headers = new LinkedHashMap<>();
        String origin = null;
        for (HttpHeaderField field : message.getRequestHeader().getHeaders()) {
            String name = field.getName();
            String value = field.getValue();
            if (name == null || value == null) {
                continue;
            }
            if ("origin".equalsIgnoreCase(name)) {
                origin = value;
            } else if (isCarried(name)) {
                // Join repeated headers. A cookie header uses a semicolon.
                String separator = "cookie".equalsIgnoreCase(name) ? "; " : ", ";
                String existingKey = findKey(headers, name);
                if (existingKey == null) {
                    headers.put(name, value);
                } else {
                    headers.merge(existingKey, value, (old, added) -> old + separator + added);
                }
            }
        }
        String sameSite = captureSameSite(message);
        return new HandshakeContext(uri, headers, origin, sameSite);
    }

    private static String captureSameSite(HttpMessage message) {
        try {
            List<HttpHeaderField> responseHeaders = message.getResponseHeader().getHeaders();
            StringBuilder values = new StringBuilder();
            for (HttpHeaderField field : responseHeaders) {
                if (field.getName() == null || field.getValue() == null) {
                    continue;
                }
                if (!"set-cookie".equalsIgnoreCase(field.getName())) {
                    continue;
                }
                Matcher matcher = SAME_SITE.matcher(field.getValue());
                if (matcher.find()) {
                    if (values.length() > 0) {
                        values.append(", ");
                    }
                    values.append(matcher.group(1));
                }
            }
            return values.toString();
        } catch (RuntimeException e) {
            return "";
        }
    }

    /**
     * Combines a captured handshake with manual values. A manual value replaces the captured one.
     *
     * @param captured the captured baseline, or null
     * @param uri manual URI text, or null or blank to keep the captured URI
     * @param origin manual origin, or null to keep the captured origin
     * @param headerName manual credential header name, or null
     * @param headerValue manual credential header value, or null
     * @return the baseline, or null when no URI is known
     * @throws IllegalArgumentException when the manual URI is not valid
     */
    public static HandshakeContext merge(
            HandshakeContext captured,
            String uri,
            String origin,
            String headerName,
            String headerValue) {
        URI target = captured == null ? null : captured.getUri();
        if (uri != null && !uri.isBlank()) {
            target = toWsUri(uri);
        }
        if (target == null) {
            return null;
        }
        boolean sameEndpoint = captured != null && sameEndpoint(captured.getUri(), target);
        Map<String, String> headers = new LinkedHashMap<>();
        if (sameEndpoint) {
            headers.putAll(captured.getHeaders());
        }
        if (headerName != null
                && !headerName.isBlank()
                && headerValue != null
                && !headerValue.isEmpty()) {
            removeHeader(headers, headerName.trim());
            headers.put(headerName.trim(), headerValue);
        }
        String capturedOrigin = sameEndpoint && captured != null ? captured.getOrigin() : null;
        String effectiveOrigin = origin != null ? origin : capturedOrigin;
        String sameSite = sameEndpoint && captured != null ? captured.getSameSite() : "";
        return new HandshakeContext(target, headers, effectiveOrigin, sameSite);
    }

    /** Returns true when a header name carries over to the baseline. */
    static boolean isCarried(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        for (String fixed : FIXED_HEADERS) {
            if (fixed.equals(lower)) {
                return true;
            }
        }
        for (String marker : TOKEN_MARKERS) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /** Returns true when two URIs use the same scheme, host and effective port. */
    public static boolean sameEndpoint(URI first, URI second) {
        if (first == null || second == null) {
            return false;
        }
        URI firstWs = toWsUri(first);
        URI secondWs = toWsUri(second);
        if (firstWs.getScheme() == null || secondWs.getScheme() == null) {
            return false;
        }
        if (!firstWs.getScheme().equalsIgnoreCase(secondWs.getScheme())) {
            return false;
        }
        if (firstWs.getHost() == null || secondWs.getHost() == null) {
            return false;
        }
        if (!firstWs.getHost().equalsIgnoreCase(secondWs.getHost())) {
            return false;
        }
        return effectivePort(firstWs) == effectivePort(secondWs);
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "wss".equalsIgnoreCase(uri.getScheme())
                        || "https".equalsIgnoreCase(uri.getScheme())
                ? 443
                : 80;
    }

    private static String findKey(Map<String, String> map, String name) {
        for (String key : map.keySet()) {
            if (key.equalsIgnoreCase(name)) {
                return key;
            }
        }
        return null;
    }

    private static void removeHeader(Map<String, String> map, String name) {
        map.keySet().removeIf(key -> key.equalsIgnoreCase(name));
    }

    private static URI websocketUri(String channelUrl, HttpMessage message) {
        try {
            if (channelUrl != null && !channelUrl.isBlank()) {
                return toWsUri(channelUrl);
            }
            String requestUri = message.getRequestHeader().getURI().toString();
            return toWsUri(URI.create(requestUri));
        } catch (Exception e) {
            LOGGER.debug("Cannot build a WebSocket URI", e);
            return null;
        }
    }
}
