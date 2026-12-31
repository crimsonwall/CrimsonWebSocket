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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
import org.parosproxy.paros.control.Control;

/** Regression tests for the second review of the replay, logout and TLS checks. */
class ReviewReplayPolicyTest {

    @Test
    void framesInDoubtAreNotReads() {
        String[] frames = {
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"operationName\":\"PlaceOrder\",\"extensions\":{}}}",
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"operationName\":\"WipeAccount\",\"extensions\":{}}}",
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"operationName\":\"GetOrder\",\"extensions\":{}}}",
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"documentId\":\"CW-1\"}}",
            "{\"type\":\"query\",\"name\":\"deactivateUser\"}",
            "{\"type\":\"subscribe\",\"channel\":\"orders\",\"procedure\":\"users.wipe\"}",
            "{\"type\":\"get\",\"payload\":{\"fn\":\"wipe\"}}",
            "{\"method\":\"checkIn\"}",
            "{\"method\":\"loadFunds\"}",
            "{\"method\":\"getAndIncrement\"}",
            "{\"method\":\"status.deactivate\"}",
            "{\"query\":\"mutation,B{wipe}\",\"type\":\"get\"}",
            "{\"query\":\"query A{a},mutation,B{wipe}\",\"type\":\"get\"}",
            "{\"method\":\"query\",\"query\":\"drop table crimson\"}",
            "{\"type\":\"get\",\"request\":{\"method\":\"wipe\"}}",
            "{\"method\":\"tools/call\",\"params\":{\"name\":\"crimson_wipe\"}}",
            "{\"method\":\"checkout\"}",
            "{\"method\":\"signOut\"}",
            "42[\"checkout\",{}]",
            "42[\"rpc\",\"wipeUsers\",{\"type\":\"get\"}]",
            "[\"wipe\",{\"type\":\"get\"}]",
            "{\"method\":\"get\"",
            "get{\"action\":\"wipe\"}",
            "get all\ndelete all"
        };
        for (String frame : frames) {
            assertFalse(AuthReplayChecker.isReadFrame(frame), frame);
        }
    }

    @Test
    void clearReadsStayReads() {
        String[] frames = {
            "{\"method\":\"getOpenOrders\"}",
            "{\"method\":\"listNewMessages\"}",
            "{\"method\":\"getUser\",\"params\":{\"name\":\"crimson-a\"}}",
            "{\"type\":\"subscribe\",\"channel\":\"orders\"}",
            "{\"id\":\"1\",\"type\":\"subscribe\",\"payload\":{\"query\":\"query Orders{orders}\",\"operationName\":\"Orders\"}}",
            "{\"type\":\"connection_init\",\"payload\":{}}",
            "{\"type\":\"search\",\"query\":\"CW shoes\"}",
            "SUBSCRIBE\nid:CW-1\ndestination:/topic/orders\n\n\u0000",
            "42[\"getOrder\",{\"orderId\":1}]"
        };
        for (String frame : frames) {
            assertTrue(AuthReplayChecker.isReadFrame(frame), frame);
        }
    }

    @Test
    void logoutComparisonNeedsTheSameResult() {
        Reply before = Reply.text("{\"type\":\"reply\",\"status\":200,\"data\":[1]}", 1);
        assertFalse(
                SessionLifeChecker.sameAnswer(
                        before, Reply.text("{\"type\":\"reply\",\"status\":401,\"data\":null}", 1)));
        assertFalse(
                SessionLifeChecker.sameAnswer(
                        before, Reply.text("{\"type\":\"reply\",\"status\":401,\"data\":[1]}", 1)));
        assertFalse(
                SessionLifeChecker.sameAnswer(
                        before, Reply.text("{\"type\":\"reply\",\"status\":200,\"data\":[]}", 1)));
        assertFalse(
                SessionLifeChecker.sameAnswer(
                        Reply.timeout(1), Reply.text("{\"msg\":\"login required\"}", 1)));
        assertFalse(
                SessionLifeChecker.sameAnswer(
                        Reply.timeout(1), Reply.binary(null, 1)));
        assertTrue(
                SessionLifeChecker.sameAnswer(
                        before, Reply.text("{\"type\":\"reply\",\"status\":200,\"data\":[2]}", 1)));
    }

    @Test
    void logoutUrlMustPassTheSafetyGate() {
        SafetyGate gate = new SafetyGate(() -> Control.Mode.protect, url -> false);
        SessionLifeChecker checker =
                new SessionLifeChecker(
                        new ActiveWsClient(Duration.ofSeconds(1)), Duration.ofSeconds(1), gate);
        HandshakeContext baseline =
                new HandshakeContext(URI.create("ws://localhost:1/ws"), Map.of(), null);
        assertThrows(
                IllegalStateException.class,
                () -> checker.check(baseline, 1, "https://crimsonwall.com/out", "GET", null));
    }

    @Test
    void tlsCheckIsSkippedWithAWarningWhenNoRouteExists() {
        TransportChecker checker =
                new TransportChecker(
                        new ActiveWsClient(Duration.ofSeconds(1)),
                        host -> TransportChecker.ProxyRoute.unsupported("CW-REASON"));
        HandshakeContext target =
                new HandshakeContext(URI.create("wss://localhost:1/ws"), Map.of(), null);
        assertTrue(checker.check(target, 1, false).isEmpty());
        assertTrue(checker.getWarnings().get(0).contains("CW-REASON"));
    }

    @Test
    void tlsCheckGoesThroughTheProxy(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("crimson.p12");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process process =
                new ProcessBuilder(
                                keytool, "-genkeypair", "-keyalg", "RSA", "-alias", "crimson",
                                "-dname", "CN=crimsonwall.com", "-storetype", "PKCS12",
                                "-keystore", store.toString(), "-storepass", "CW-changeit",
                                "-validity", "2")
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
        StringBuilder connect = new StringBuilder();
        try (SSLServerSocket server =
                        (SSLServerSocket) context.getServerSocketFactory().createServerSocket(0);
                ServerSocket proxy = new ServerSocket(0)) {
            daemon(
                    () -> {
                        try (SSLSocket socket = (SSLSocket) server.accept()) {
                            socket.startHandshake();
                        } catch (IOException e) {
                            // The client refuses the certificate.
                        }
                    });
            daemon(
                    () -> {
                        try (Socket client = proxy.accept();
                                Socket upstream = new Socket("localhost", server.getLocalPort())) {
                            InputStream in = client.getInputStream();
                            while (connect.indexOf("\r\n\r\n") < 0) {
                                connect.append((char) in.read());
                            }
                            client.getOutputStream()
                                    .write(
                                            "HTTP/1.1 200 OK\r\n\r\n"
                                                    .getBytes(StandardCharsets.US_ASCII));
                            daemon(() -> copy(upstream, client));
                            copy(client, upstream);
                        } catch (IOException e) {
                            // The test is complete.
                        }
                    });
            // This name does not resolve. Only the proxy can reach the server.
            HandshakeContext target =
                    new HandshakeContext(
                            URI.create("wss://crimson-target.invalid:443/ws"), Map.of(), null);
            Optional<Finding> finding =
                    new TransportChecker(
                                    new ActiveWsClient(Duration.ofSeconds(3)),
                                    host ->
                                            TransportChecker.ProxyRoute.http(
                                                    "localhost",
                                                    proxy.getLocalPort(),
                                                    "crimson-user",
                                                    "CW-pass"))
                            .check(target, 1, false);
            assertTrue(finding.isPresent());
            assertTrue(connect.toString().startsWith("CONNECT crimson-target.invalid:443 "));
            assertTrue(connect.toString().contains("Proxy-Authorization: Basic "));
        }
    }

    private static void daemon(Runnable task) {
        Thread thread = new Thread(task);
        thread.setDaemon(true);
        thread.start();
    }

    private static void copy(Socket from, Socket to) {
        try {
            OutputStream out = to.getOutputStream();
            from.getInputStream().transferTo(out);
        } catch (IOException e) {
            // One side closed the connection.
        }
    }
}
