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

    /**
     * Creates a checker.
     *
     * @param client the active client used to open the test connection
     */
    public TransportChecker(ActiveWsClient client) {
        this.client = client;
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
            LOGGER.debug("fresh connection to {} failed: {}", context.getUri(), e.getMessage());
            note = note + ", connection failed: " + e.getMessage();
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
        if (client != null && client.isUsingNativeTransport()) {
            return checkNativeTls(context, channelId);
        }
        int port = uri.getPort() == -1 ? 443 : uri.getPort();
        int timeoutMs = timeoutMillis();
        try (SSLSocket socket = (SSLSocket) socketFactory().createSocket()) {
            configure(socket, uri, port, timeoutMs);
            socket.startHandshake();
            Certificate[] chain = socket.getSession().getPeerCertificates();
            if (chain.length > 0 && chain[0] instanceof X509Certificate x509) {
                LOGGER.info(
                        "wss certificate for {}: subject={}, issuer={}, notAfter={}",
                        uri.getHost(),
                        x509.getSubjectX500Principal(),
                        x509.getIssuerX500Principal(),
                        x509.getNotAfter());
            }
            return Optional.empty();
        } catch (SSLException e) {
            if (!isCertificateError(e)) {
                LOGGER.debug(
                        "TLS handshake with {} failed for a non-certificate reason: {}",
                        uri.getHost(),
                        e.getMessage());
                return Optional.empty();
            }
            LOGGER.debug("TLS validation failed for {}: {}", uri.getHost(), e.getMessage());
            return Optional.of(tlsInvalidFinding(uri, channelId, String.valueOf(e.getMessage())));
        } catch (Exception e) {
            LOGGER.debug("could not read the certificate for {}: {}", uri.getHost(), e.getMessage());
            return Optional.empty();
        }
    }

    private Optional<Finding> checkNativeTls(HandshakeContext context, int channelId) {
        ConnectionOutcome outcome = client.attempt(context);
        outcome.close();
        if (outcome.isAccepted()) {
            return Optional.empty();
        }
        String reason = outcome.getReason();
        if (!isCertificateErrorText(reason)) {
            return Optional.empty();
        }
        LOGGER.debug("native TLS validation failed for {}: {}", context.getUri(), reason);
        return Optional.of(tlsInvalidFinding(context.getUri(), channelId, reason));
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

    private SSLSocketFactory socketFactory() {
        return client == null
                ? (SSLSocketFactory) SSLSocketFactory.getDefault()
                : client.socketFactory();
    }

    private void configure(SSLSocket socket, URI uri, int port, int timeoutMs)
            throws IOException {
        socket.connect(new InetSocketAddress(uri.getHost(), port), timeoutMs);
        socket.setSoTimeout(timeoutMs);
        if (client == null || client.verifiesHostName()) {
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(parameters);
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
        int timeoutMs = timeoutMillis();
        try (SSLSocket socket = (SSLSocket) socketFactory().createSocket()) {
            configure(socket, uri, port, timeoutMs);
            socket.startHandshake();
            Certificate[] chain = socket.getSession().getPeerCertificates();
            if (chain.length > 0 && chain[0] instanceof X509Certificate x509) {
                LOGGER.info(
                        "wss certificate for {}: subject={}, issuer={}, notAfter={}",
                        uri.getHost(),
                        x509.getSubjectX500Principal(),
                        x509.getIssuerX500Principal(),
                        x509.getNotAfter());
            }
        } catch (Exception e) {
            LOGGER.debug("could not read the certificate for {}: {}", uri.getHost(), e.getMessage());
        }
    }
}
