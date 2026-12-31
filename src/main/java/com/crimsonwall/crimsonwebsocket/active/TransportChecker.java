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

import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.io.IOException;
import org.parosproxy.paros.network.ConnectionParam;
import org.parosproxy.paros.model.Model;
import java.util.function.Function;
import java.util.List;
import java.util.Base64;
import java.util.ArrayList;
import java.nio.charset.StandardCharsets;
import java.net.Socket;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Optional;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Checks the transport of a fresh connection.
 *
 * <p>This check opens its own connection. It is not the same check as Workstream A's observed
 * transport check on the proxied channel. This check records the scheme, and for {@code wss} it
 * records the server certificate. It emits a finding only for cleartext transport of sensitive
 * data or a certificate validation failure.
 */
public final class TransportChecker {

    private static final Logger LOGGER = LogManager.getLogger(TransportChecker.class);

    private final ActiveWsClient client;
    private final Function<String, ProxyRoute> routes;
    private final List<String> warnings = new ArrayList<>();

    /** How the TLS check connects to a host. */
    static final class ProxyRoute {
        static final ProxyRoute DIRECT = new ProxyRoute(null, 0, null, null);

        final String host;
        final int port;
        // The value of the Proxy-Authorization header, or null.
        final String authorization;
        // The reason why no route is available, or null.
        final String unsupported;

        private ProxyRoute(String host, int port, String authorization, String unsupported) {
            this.host = host;
            this.port = port;
            this.authorization = authorization;
            this.unsupported = unsupported;
        }

        static ProxyRoute http(String host, int port, String user, String password) {
            String authorization =
                    user == null
                            ? null
                            : "Basic "
                                    + Base64.getEncoder()
                                            .encodeToString(
                                                    (user + ":" + password)
                                                            .getBytes(StandardCharsets.UTF_8));
            return new ProxyRoute(host, port, authorization, null);
        }

        static ProxyRoute unsupported(String reason) {
            return new ProxyRoute(null, 0, null, reason);
        }
    }

    /**
     * Creates a checker.
     *
     * @param client the active client used to open the test connection
     */
    public TransportChecker(ActiveWsClient client) {
        // Insecure TLS uses no native transport, but the ZAP proxy settings still apply.
        this(
                client,
                ActiveWsClient.zapRuntimeAvailable()
                        ? TransportChecker::zapRoute
                        : host -> ProxyRoute.DIRECT);
    }

    /** Creates a checker with a chosen proxy route, for tests. */
    TransportChecker(ActiveWsClient client, Function<String, ProxyRoute> routes) {
        this.client = client;
        this.routes = routes;
    }

    /** Returns the reasons why a part of the last check did not run. */
    public List<String> getWarnings() {
        return List.copyOf(warnings);
    }

    /** Reads the outgoing proxy from the ZAP network settings. */
    @SuppressWarnings("deprecation")
    private static ProxyRoute zapRoute(String host) {
        try {
            // The network add-on gives its settings through this object.
            ConnectionParam settings =
                    Model.getSingleton().getOptionsParam().getConnectionParam();
            if (settings.isUseSocksProxy()) {
                return ProxyRoute.unsupported("ZAP uses a SOCKS proxy");
            }
            if (!settings.isUseProxy(host)) {
                return ProxyRoute.DIRECT;
            }
            boolean auth = settings.isUseProxyChainAuth();
            return ProxyRoute.http(
                    settings.getProxyChainName(),
                    settings.getProxyChainPort(),
                    auth ? settings.getProxyChainUserName() : null,
                    auth ? settings.getProxyChainPassword() : null);
        } catch (RuntimeException | LinkageError e) {
            LOGGER.debug("cannot read the ZAP proxy settings: {}", e.getMessage());
            return ProxyRoute.unsupported("the ZAP proxy settings cannot be read");
        }
    }

    /**
     * Checks the transport of one fresh connection.
     *
     * @param context target URI and headers for the connection
     * @param channelId channel id the context was built from, or -1 when unknown
     * @param sensitiveDataExpected true when this channel is known to carry sensitive data
     * @return a finding when the transport is cleartext and carries sensitive data; empty
     *     otherwise
     */
    public Optional<Finding> check(
            HandshakeContext context, int channelId, boolean sensitiveDataExpected) {
        if (context == null || context.getUri() == null) {
            return Optional.empty();
        }
        String scheme = context.getUri().getScheme();
        if (!"ws".equalsIgnoreCase(scheme)) {
            return checkTls(context, channelId);
        }
        if (!sensitiveDataExpected) {
            return Optional.empty();
        }
        String note = "Scheme: ws";
        try {
            ActiveSession session = client.connect(context);
            LOGGER.debug("fresh connection to {} opened over cleartext ws", context.getUri());
            note = note + ", connection opened";
            session.close();
        } catch (IOException e) {
            // No connection means that no data travels in clear text.
            LOGGER.debug("fresh connection to {} failed: {}", context.getUri(), e.getMessage());
            return Optional.empty();
        }
        return Optional.of(
                Finding.builder("transport-cleartext", Severity.HIGH)
                        .confidence(Confidence.HIGH)
                        .title("Sensitive data sent over a cleartext WebSocket connection")
                        .description(
                                "A fresh connection to "
                                        + context.getUri()
                                        + " used the ws:// scheme. Frames on this channel are"
                                        + " expected to carry sensitive data, so they travel in"
                                        + " clear text on the network.")
                        .channelId(channelId)
                        .evidence(clip(note))
                        .cwe(319)
                        .wascId(4)
                        .uri(context.getUri().toString())
                        .requestHeaders(context.getHeaders())
                        .origin(context.getOrigin())
                        .build());
    }

    /** Checks the TLS certificate of a wss target and reports a trust failure. */
    private Optional<Finding> checkTls(HandshakeContext context, int channelId) {
        URI uri = context.getUri();
        if (uri == null || uri.getHost() == null) {
            return Optional.empty();
        }
        // Do the safety check before the direct connection.
        new SafetyGate().check(context);
        int port = uri.getPort() == -1 ? 443 : uri.getPort();
        int timeoutMs = timeoutMillis();
        ProxyRoute route = routes.apply(uri.getHost());
        if (route.unsupported != null) {
            warnings.add("TLS certificate check skipped: " + route.unsupported + ".");
            return Optional.empty();
        }
        try (SSLSocket socket = open(route, uri.getHost(), port, timeoutMs)) {
            socket.startHandshake();
            logCertificate(uri, socket);
            return Optional.empty();
        } catch (SSLException e) {
            if (!isCertificateError(e)) {
                warnIfProxied(route, e);
                LOGGER.debug(
                        "TLS handshake with {} failed for a non-certificate reason: {}",
                        uri.getHost(),
                        e.getMessage());
                return Optional.empty();
            }
            LOGGER.debug("TLS validation failed for {}: {}", uri.getHost(), e.getMessage());
            return Optional.of(tlsInvalidFinding(uri, channelId, String.valueOf(e.getMessage())));
        } catch (Exception e) {
            warnIfProxied(route, e);
            LOGGER.debug("could not read the certificate for {}: {}", uri.getHost(), e.getMessage());
            return Optional.empty();
        }
    }

    private void warnIfProxied(ProxyRoute route, Exception error) {
        if (route.host != null) {
            warnings.add(
                    "TLS certificate check did not finish through the ZAP proxy: "
                            + error.getMessage());
        }
    }

    private static Finding tlsInvalidFinding(URI uri, int channelId, String evidence) {
        return Finding.builder("transport-tls-invalid", Severity.MEDIUM)
                .confidence(Confidence.MEDIUM)
                .title("WebSocket TLS certificate validation failed")
                .description(
                        "A fresh TLS connection to "
                                + uri
                                + " failed certificate validation. The server certificate may"
                                + " be expired, self-signed or issued for another host.")
                .channelId(channelId)
                .evidence(clip(evidence))
                .cwe(295)
                .wascId(4)
                .uri(uri.toString())
                .build();
    }

    /** Connects directly or through the proxy, and turns on the host name check. */
    private static SSLSocket open(ProxyRoute route, String host, int port, int timeoutMs)
            throws IOException {
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        Socket plain = new Socket();
        try {
            plain.setSoTimeout(timeoutMs);
            if (route.host == null) {
                plain.connect(new InetSocketAddress(host, port), timeoutMs);
            } else {
                plain.connect(new InetSocketAddress(route.host, route.port), timeoutMs);
                tunnel(plain, route, host + ":" + port);
            }
            // The host name here is used for SNI and for the certificate check.
            SSLSocket socket = (SSLSocket) factory.createSocket(plain, host, port, true);
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
            return socket;
        } catch (IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
    }

    /** Asks the HTTP proxy for a tunnel with CONNECT. */
    private static void tunnel(Socket socket, ProxyRoute route, String target)
            throws IOException {
        StringBuilder request = new StringBuilder();
        request.append("CONNECT ").append(target).append(" HTTP/1.1\r\n");
        request.append("Host: ").append(target).append("\r\n");
        if (route.authorization != null) {
            request.append("Proxy-Authorization: ").append(route.authorization).append("\r\n");
        }
        request.append("\r\n");
        socket.getOutputStream()
                .write(request.toString().getBytes(StandardCharsets.ISO_8859_1));
        socket.getOutputStream().flush();
        // Read one byte at a time. The TLS data after the headers must stay in the socket.
        StringBuilder response = new StringBuilder();
        InputStream in = socket.getInputStream();
        while (response.indexOf("\r\n\r\n") < 0) {
            int next = in.read();
            if (next < 0 || response.length() > 8192) {
                throw new IOException("the proxy gave no complete CONNECT reply");
            }
            response.append((char) next);
        }
        String status = response.substring(0, response.indexOf("\r\n"));
        if (!status.matches("HTTP/1\\.[01] 2\\d\\d.*")) {
            throw new IOException("the proxy refused CONNECT: " + status);
        }
    }

    private static void logCertificate(URI uri, SSLSocket socket) throws SSLException {
        Certificate[] chain = socket.getSession().getPeerCertificates();
        if (chain.length > 0 && chain[0] instanceof X509Certificate x509) {
            LOGGER.info(
                    "wss certificate for {}: subject={}, issuer={}, notAfter={}",
                    uri.getHost(),
                    x509.getSubjectX500Principal(),
                    x509.getIssuerX500Principal(),
                    x509.getNotAfter());
        }
    }

    private int timeoutMillis() {
        long configured =
                client == null ? 10_000L : Math.max(1L, client.getConnectTimeout().toMillis());
        return (int) Math.min(Integer.MAX_VALUE, configured);
    }

    /** Reports only failures caused by certificate trust, expiry or host name validation. */
    static boolean isCertificateError(Throwable error) {
        Throwable current = error;
        while (current != null) {
            if (current instanceof CertificateException
                    || current instanceof CertPathValidatorException
                    || current instanceof CertPathBuilderException) {
                return true;
            }
            if (isCertificateErrorText(current.getMessage())) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    static boolean isCertificateErrorText(String message) {
        if (message == null) {
            return false;
        }
        String lower = message.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("certificate")
                || lower.contains("pkix")
                || lower.contains("subject alternative")
                || lower.contains("no name matching")
                || lower.contains("self-signed")
                || lower.contains("unable to find valid certification path")
                || lower.contains("failed to verify")
                || lower.contains("trust anchor");
    }

    private static String clip(String text) {
        if (text == null) {
            return "";
        }
        return text.length() > 200 ? text.substring(0, 200) : text;
    }

    /**
     * Logs the server certificate subject, issuer and expiry for a {@code wss} target.
     *
     * <p>This is evidence only. It does not emit a finding by itself.
     *
     * @param uri target URI; only a {@code wss} URI produces output
     */
    public void describeCertificate(URI uri) {
        if (!"wss".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
            return;
        }
        int port = uri.getPort() == -1 ? 443 : uri.getPort();
        ProxyRoute route = routes.apply(uri.getHost());
        if (route.unsupported != null) {
            return;
        }
        try (SSLSocket socket = open(route, uri.getHost(), port, timeoutMillis())) {
            socket.startHandshake();
            logCertificate(uri, socket);
        } catch (Exception e) {
            LOGGER.debug("could not read the certificate for {}: {}", uri.getHost(), e.getMessage());
        }
    }
}
