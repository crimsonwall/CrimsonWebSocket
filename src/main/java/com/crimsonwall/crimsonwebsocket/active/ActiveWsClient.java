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
import java.net.Authenticator;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpResponse;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Opens its own WebSocket connections for active testing.
 *
 * <p>This client does not use the proxied channel. It opens a fresh connection so it can test
 * the handshake itself: a forged origin, a missing cookie, or a downgraded scheme. Build a
 * {@link HandshakeContext} from captured headers and ZAP session data, or from a manual token
 * for a cross-user test, then call {@link #connect(HandshakeContext)}.
 */
public final class ActiveWsClient {

    private static final Logger LOGGER = LogManager.getLogger(ActiveWsClient.class);

    private final HttpClient httpClient;
    private final Duration connectTimeout;
    private final boolean insecureTls;
    private final boolean useNativeTransport;

    /** Creates a client with a ten second connect timeout and normal TLS checks. */
    public ActiveWsClient() {
        this(Duration.ofSeconds(10), false);
    }

    /**
     * Creates a client with a chosen connect timeout and normal TLS checks.
     *
     * @param connectTimeout time to wait for the handshake to finish
     */
    public ActiveWsClient(Duration connectTimeout) {
        this(connectTimeout, false);
    }

    /**
     * Creates a client with a chosen connect timeout and a TLS trust option.
     *
     * @param connectTimeout time to wait for the handshake to finish
     * @param insecureTls true to accept any server certificate for lab targets
     */
    public ActiveWsClient(Duration connectTimeout, boolean insecureTls) {
        this(connectTimeout, insecureTls, zapRuntimeAvailable());
    }

    /**
     * Creates a client with an explicit transport choice. Insecure TLS always uses the raw
     * client so the explicit lab override is honored, while normal traffic uses ZAP's native
     * stack when it is available.
     *
     * @param connectTimeout time to wait for the handshake
     * @param insecureTls true to accept any server certificate for lab targets
     * @param useNativeZap true to prefer ZAP's native WebSocket client when running in ZAP
     */
    ActiveWsClient(Duration connectTimeout, boolean insecureTls, boolean useNativeZap) {
        this.connectTimeout = connectTimeout;
        this.insecureTls = insecureTls;
        this.useNativeTransport = useNativeZap && !insecureTls;
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(connectTimeout);
        if (insecureTls) {
            builder.sslContext(trustAllContext());
            SSLParameters parameters = new SSLParameters();
            parameters.setEndpointIdentificationAlgorithm(null);
            builder.sslParameters(parameters);
        }
        applyZapProxy(builder);
        this.httpClient = builder.build();
    }

    /** Applies the ZAP upstream HTTP proxy chain when one is configured. */
    @SuppressWarnings("deprecation")
    private static void applyZapProxy(HttpClient.Builder builder) {
        try {
            org.parosproxy.paros.model.Model model =
                    org.parosproxy.paros.model.Model.getSingleton();
            if (model == null || model.getOptionsParam() == null) {
                return;
            }
            org.parosproxy.paros.network.ConnectionParam connection =
                    model.getOptionsParam().getConnectionParam();
            if (connection == null || !connection.isUseProxyChain()) {
                return;
            }
            String host = connection.getProxyChainName();
            int port = connection.getProxyChainPort();
            if (host == null || host.isBlank() || port < 1 || port > 65535) {
                return;
            }
            builder.proxy(ProxySelector.of(new InetSocketAddress(host.trim(), port)));
            if (connection.isUseProxyChainAuth()
                    && connection.getProxyChainUserName() != null
                    && !connection.getProxyChainUserName().isBlank()) {
                String user = connection.getProxyChainUserName();
                String password =
                        connection.getProxyChainPassword() == null
                                ? ""
                                : connection.getProxyChainPassword();
                builder.authenticator(
                        new Authenticator() {
                            @Override
                            protected PasswordAuthentication getPasswordAuthentication() {
                                if (getRequestorType() == RequestorType.PROXY) {
                                    return new PasswordAuthentication(
                                            user, password.toCharArray());
                                }
                                return null;
                            }
                        });
            }
        } catch (Throwable ignored) {
            // Headless tests and an uninitialized ZAP model have no proxy options.
        }
    }

    /** Returns true when this client is using ZAP's native WebSocket transport. */
    public boolean isUsingNativeTransport() {
        return useNativeTransport;
    }

    static boolean zapRuntimeAvailable() {
        try {
            org.parosproxy.paros.control.Control control =
                    org.parosproxy.paros.control.Control.getSingleton();
            if (control == null || control.getExtensionLoader() == null) {
                return false;
            }
            return control.getExtensionLoader()
                            .getExtension(
                                    org.zaproxy.zap.extension.websocket.ExtensionWebSocket.class)
                    != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** Returns true when this client accepts any server certificate. */
    public boolean isInsecureTls() {
        return insecureTls;
    }

    /** Returns the connect timeout. */
    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    /** Returns the socket factory that matches this client's TLS policy. */
    public SSLSocketFactory socketFactory() {
        if (insecureTls) {
            return trustAllContext().getSocketFactory();
        }
        return (SSLSocketFactory) SSLSocketFactory.getDefault();
    }

    /** Returns true when the transport socket must verify the server host name. */
    public boolean verifiesHostName() {
        return !insecureTls;
    }

    static SSLContext trustAllContext() {
        try {
            TrustManager[] trustAll = {
                new X509ExtendedTrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {
                        // Test clients do not authenticate a client certificate.
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {
                        // Test clients accept any server certificate in insecure mode.
                    }

                    @Override
                    public void checkClientTrusted(
                            X509Certificate[] chain, String authType, Socket socket) {
                        // Test clients do not authenticate a client certificate.
                    }

                    @Override
                    public void checkServerTrusted(
                            X509Certificate[] chain, String authType, Socket socket) {
                        // Accept any certificate and any host name in insecure mode.
                    }

                    @Override
                    public void checkClientTrusted(
                            X509Certificate[] chain, String authType, SSLEngine engine) {
                        // Test clients do not authenticate a client certificate.
                    }

                    @Override
                    public void checkServerTrusted(
                            X509Certificate[] chain, String authType, SSLEngine engine) {
                        // Accept any certificate and any host name in insecure mode.
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0];
                    }
                }
            };
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustAll, new SecureRandom());
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("cannot build an insecure TLS context", e);
        }
    }

    /**
     * Opens one connection using the given handshake settings.
     *
     * @param context target URI, headers and origin for this attempt
     * @return the open session
     * @throws IOException when the handshake fails, times out, or is rejected
     */
    public ActiveSession connect(HandshakeContext context) throws IOException {
        URI uri = validateContext(context);
        if (useNativeTransport) {
            LOGGER.debug("active handshake via ZAP native transport for {}", uri);
            return ZapSessionTransport.open(context, connectTimeout);
        }
        return connectRaw(context, uri);
    }

    private static URI validateContext(HandshakeContext context) throws IOException {
        if (context == null || context.getUri() == null) {
            throw new IOException("handshake context has no target URI");
        }
        URI uri = HandshakeCapture.toWsUri(context.getUri());
        String scheme = uri.getScheme();
        if (!"ws".equalsIgnoreCase(scheme) && !"wss".equalsIgnoreCase(scheme)) {
            throw new IOException("target URI scheme must be ws or wss: " + uri);
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IOException("target URI has no host: " + uri);
        }
        return uri;
    }

    private ActiveSession connectRaw(HandshakeContext context, URI uri) throws IOException {
        WebSocket.Builder builder = httpClient.newWebSocketBuilder();
        builder.connectTimeout(connectTimeout);
        CollectingListener listener = new CollectingListener();
        try {
            List<String> subprotocols = new ArrayList<>();
            for (Map.Entry<String, String> header : context.getHeaders().entrySet()) {
                String name = header.getKey();
                String value = header.getValue();
                if (name == null || value == null) {
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.equals("origin")) {
                    continue;
                }
                if (lower.equals("sec-websocket-protocol")) {
                    for (String item : value.split(",")) {
                        String trimmed = item.trim();
                        if (!trimmed.isEmpty()) {
                            subprotocols.add(trimmed);
                        }
                    }
                    continue;
                }
                if (lower.equals("host")
                        || lower.equals("connection")
                        || lower.equals("upgrade")
                        || lower.equals("content-length")
                        || lower.equals("expect")
                        || lower.equals("sec-websocket-key")
                        || lower.equals("sec-websocket-version")
                        || lower.equals("sec-websocket-extensions")) {
                    continue;
                }
                builder.header(name, value);
            }
            if (!subprotocols.isEmpty()) {
                builder.subprotocols(
                        subprotocols.get(0),
                        subprotocols.subList(1, subprotocols.size()).toArray(new String[0]));
            }
            if (context.getOrigin() != null) {
                builder.header("Origin", context.getOrigin());
            }
            WebSocket socket =
                    builder.buildAsync(uri, listener)
                            .get(connectTimeout.toMillis(), TimeUnit.MILLISECONDS);
            LOGGER.debug("active handshake accepted for {}", uri);
            return new ActiveSession(new JdkSessionTransport(socket, listener));
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof WebSocketHandshakeException handshake) {
                HttpResponse<?> response = handshake.getResponse();
                int status = response == null ? -1 : response.statusCode();
                throw new HandshakeRefusedException(
                        status, "handshake rejected: " + describeStatus(status, handshake), cause);
            }
            throw new IOException("handshake rejected: " + cause, cause);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("handshake interrupted", e);
        } catch (TimeoutException e) {
            throw new IOException("handshake timed out", e);
        } catch (RuntimeException e) {
            throw new IOException("invalid handshake settings: " + e.getMessage(), e);
        }
    }

    private static String describeStatus(int status, Throwable cause) {
        if (status > 0) {
            return "HTTP " + status;
        }
        return cause.getMessage() == null ? "handshake failed" : cause.getMessage();
    }

    /** An IOException that keeps the HTTP status of a refused WebSocket handshake. */
    static final class HandshakeRefusedException extends IOException {
        private static final long serialVersionUID = 1L;
        private final int statusCode;

        HandshakeRefusedException(int statusCode, String message, Throwable cause) {
            super(message, cause);
            this.statusCode = statusCode;
        }

        int getStatusCode() {
            return statusCode;
        }
    }

    /**
     * Tries a connection and returns a detailed outcome. This never throws.
     *
     * @param context target URI, headers and origin for this attempt
     * @return accepted with an open session, refused with a status, or an error with a reason
     */
    public ConnectionOutcome attempt(HandshakeContext context) {
        try {
            return ConnectionOutcome.accepted(connect(context));
        } catch (IOException e) {
            String description = e.getMessage() == null ? e.toString() : e.getMessage();
            int status = statusOf(e);
            String uri = context == null ? "null" : String.valueOf(context.getUri());
            LOGGER.debug("active handshake failed for {}: {}", uri, description);
            if (status > 0) {
                return ConnectionOutcome.refused(status, description);
            }
            return ConnectionOutcome.error(description);
        } catch (RuntimeException e) {
            String description = e.getMessage() == null ? e.toString() : e.getMessage();
            return ConnectionOutcome.error(description);
        }
    }

    private static int statusOf(Throwable error) {
        Throwable current = error;
        while (current != null) {
            if (current instanceof HandshakeRefusedException refused
                    && refused.getStatusCode() > 0) {
                return refused.getStatusCode();
            }
            if (current instanceof WebSocketHandshakeException handshake) {
                HttpResponse<?> response = handshake.getResponse();
                if (response != null && response.statusCode() > 0) {
                    return response.statusCode();
                }
            }
            current = current.getCause();
        }
        return -1;
    }

    /**
     * Tries a connection and reports whether the handshake was accepted.
     *
     * <p>This never throws. A rejected or failed handshake returns null. Use
     * {@link #attempt(HandshakeContext)} when the HTTP status or error reason is needed.
     *
     * @param context target URI, headers and origin for this attempt
     * @return the open session, or null when the handshake was rejected or failed
     */
    public ActiveSession tryConnect(HandshakeContext context) {
        ConnectionOutcome outcome = attempt(context);
        return outcome.isAccepted() ? outcome.getSession() : null;
    }
}
