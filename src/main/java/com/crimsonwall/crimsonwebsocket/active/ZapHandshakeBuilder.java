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

import java.io.IOException;
import java.net.URI;
import java.util.Locale;
import java.util.Map;
import org.apache.commons.httpclient.URIException;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.extension.websocket.client.HttpHandshakeBuilder;

/** Builds ZAP HttpMessage objects for native WebSocket handshakes and HTTP session requests. */
final class ZapHandshakeBuilder {

    private ZapHandshakeBuilder() {}

    /**
     * Builds a WebSocket upgrade request from a handshake context for ZAP's native WebSocket
     * client stack.
     *
     * @param context handshake context
     * @return ZAP HTTP message ready for HandshakeConfig
     * @throws IOException when the URI or header is malformed
     */
    static HttpMessage buildMessage(HandshakeContext context) throws IOException {
        if (context == null || context.getUri() == null) {
            throw new IOException("handshake context has no target URI");
        }
        URI target = HandshakeCapture.toWsUri(context.getUri());
        String scheme = target.getScheme();
        if (!"ws".equalsIgnoreCase(scheme) && !"wss".equalsIgnoreCase(scheme)) {
            throw new IOException("target URI scheme must be ws or wss: " + target);
        }
        if (target.getHost() == null || target.getHost().isBlank()) {
            throw new IOException("target URI has no host: " + target);
        }
        URI httpUri = HandshakeCapture.toHttpUri(target);
        try {
            org.apache.commons.httpclient.URI zapUri =
                    new org.apache.commons.httpclient.URI(httpUri.toString(), true);
            HttpRequestHeader header = HttpHandshakeBuilder.getHttpHandshakeRequestHeader(zapUri);
            for (Map.Entry<String, String> entry : context.getHeaders().entrySet()) {
                String name = entry.getKey();
                String value = entry.getValue();
                if (name == null || value == null || skipWebSocketHeader(name)) {
                    continue;
                }
                header.setHeader(name, value);
            }
            if (context.getOrigin() != null && !context.getOrigin().isBlank()) {
                header.setHeader(HttpRequestHeader.ORIGIN, context.getOrigin());
            }
            return new HttpMessage(header);
        } catch (URIException | HttpMalformedHeaderException e) {
            throw new IOException("cannot build WebSocket handshake request: " + e.getMessage(), e);
        }
    }

    /**
     * Builds a plain HTTP request for ZAP's HttpSender, used for logout and auth flows.
     *
     * @param method HTTP method
     * @param uri target URI, ws/wss or http/https
     * @param headers request headers, including credentials; hop-by-hop headers are skipped
     * @param origin optional Origin header
     * @return ZAP HTTP message
     * @throws IOException when the URI or header is malformed
     */
    static HttpMessage buildHttpMessage(
            String method, URI uri, Map<String, String> headers, String origin)
            throws IOException {
        if (uri == null) {
            throw new IOException("HTTP request has no URI");
        }
        URI target = HandshakeCapture.toHttpUri(uri);
        String verb = method == null || method.isBlank() ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        try {
            org.apache.commons.httpclient.URI zapUri =
                    new org.apache.commons.httpclient.URI(target.toString(), true);
            HttpRequestHeader header = new HttpRequestHeader(verb, zapUri, "HTTP/1.1");
            if (headers != null) {
                for (Map.Entry<String, String> entry : headers.entrySet()) {
                    String name = entry.getKey();
                    String value = entry.getValue();
                    if (name == null || value == null || skipHttpHeader(name)) {
                        continue;
                    }
                    header.setHeader(name, value);
                }
            }
            if (origin != null && !origin.isBlank()) {
                header.setHeader(HttpRequestHeader.ORIGIN, origin);
            }
            return new HttpMessage(header);
        } catch (URIException | HttpMalformedHeaderException e) {
            throw new IOException("cannot build HTTP request: " + e.getMessage(), e);
        }
    }

    private static boolean skipWebSocketHeader(String name) {
        String lower = name.trim().toLowerCase(Locale.ROOT);
        return lower.equals("host")
                || lower.equals("connection")
                || lower.equals("upgrade")
                || lower.equals("content-length")
                || lower.equals("expect")
                || lower.equals("origin")
                || lower.equals("sec-websocket-key")
                || lower.equals("sec-websocket-version")
                || lower.equals("sec-websocket-extensions");
    }

    private static boolean skipHttpHeader(String name) {
        String lower = name.trim().toLowerCase(Locale.ROOT);
        return lower.equals("host")
                || lower.equals("connection")
                || lower.equals("upgrade")
                || lower.equals("content-length")
                || lower.equals("expect")
                || lower.equals("origin")
                || lower.equals("sec-websocket-key")
                || lower.equals("sec-websocket-version")
                || lower.equals("sec-websocket-extensions")
                || lower.equals("sec-websocket-protocol");
    }
}
