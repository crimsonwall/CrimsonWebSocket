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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.nio.file.Files;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Regression tests for the active test findings. */
class ReviewActiveTest {

    @Test
    void commonWriteVerbsAreDetected() {
        String[] writes = {
            "{\"method\":\"users.delete\"}",
            "{\"method\":\"user_delete\"}",
            "42[\"deleteUser\",{\"id\":1}]",
            "{\"type\":1,\"target\":\"DeleteUser\",\"arguments\":[]}\u001e",
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"query\":\"mutation{deleteUser}\"}}"
        };
        for (String frame : writes) {
            assertTrue(AuthReplayChecker.isWriteFrame(frame), frame);
            assertFalse(AuthReplayChecker.isReadFrame(frame), frame);
        }
    }

    @Test
    void onlyKnownReadsAreReplayed() {
        assertTrue(AuthReplayChecker.isReadFrame("{\"method\":\"users.get\",\"id\":1}"));
        assertTrue(AuthReplayChecker.isReadFrame("42[\"getOrder\",{\"orderId\":1}]"));
        assertFalse(AuthReplayChecker.isReadFrame("{\"orderId\":1}"));
        assertFalse(AuthReplayChecker.isReadFrame("{\"method\":\"checkout\"}"));
    }

    @Test
    void correlationIdIsNeverChanged() {
        String changed =
                AuthReplayChecker.mutateIds(
                        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"get\","
                                + "\"params\":{\"orderId\":100}}");
        assertTrue(changed.contains("\"id\":5"), changed);
        assertTrue(changed.contains("\"orderId\":101"), changed);
    }

    @Test
    void selfSignedCertificateIsReportedWithAnInsecureClient(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("crimson.p12");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process process =
                new ProcessBuilder(
                                keytool,
                                "-genkeypair",
                                "-keyalg",
                                "RSA",
                                "-alias",
                                "crimson",
                                "-dname",
                                "CN=crimsonwall.com",
                                "-storetype",
                                "PKCS12",
                                "-keystore",
                                store.toString(),
                                "-storepass",
                                "CW-changeit",
                                "-validity",
                                "2")
                        .inheritIO()
                        .start();
        assertEquals(0, process.waitFor());
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(store)) {
            keys.load(in, "CW-changeit".toCharArray());
        }
        KeyManagerFactory factory =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(keys, "CW-changeit".toCharArray());
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        try (SSLServerSocket server =
                (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0)) {
            Thread thread =
                    new Thread(
                            () -> {
                                try (SSLSocket socket = (SSLSocket) server.accept()) {
                                    socket.startHandshake();
                                } catch (IOException e) {
                                    // The client refuses the certificate.
                                }
                            });
            thread.setDaemon(true);
            thread.start();
            HandshakeContext target =
                    new HandshakeContext(
                            URI.create("wss://localhost:" + server.getLocalPort() + "/ws"),
                            Map.of(),
                            null);
            Optional<Finding> finding =
                    new TransportChecker(new ActiveWsClient(Duration.ofSeconds(3), true))
                            .check(target, 1, false);
            assertTrue(finding.isPresent());
            assertEquals("transport-tls-invalid", finding.get().getCheckId());
        }
    }

    @Test
    void cleartextFindingNeedsAConnection() {
        HandshakeContext target =
                new HandshakeContext(URI.create("ws://localhost:1/ws"), Map.of(), null);
        assertTrue(
                new TransportChecker(new ActiveWsClient(Duration.ofSeconds(1)))
                        .check(target, 1, true)
                        .isEmpty());
    }

    @Test
    void logoutOnAnotherHostGetsNoCredentials() {
        HandshakeContext baseline =
                new HandshakeContext(
                        URI.create("wss://app.crimsonwall.com/ws"),
                        Map.of("Cookie", "session=CW-1"),
                        null);
        assertFalse(
                SessionLifeChecker.logoutContext(baseline, "https://other.crimsonwall.com/out")
                        .hasCredentials());
        assertTrue(
                SessionLifeChecker.logoutContext(baseline, "https://app.crimsonwall.com/out")
                        .hasCredentials());
    }
}
