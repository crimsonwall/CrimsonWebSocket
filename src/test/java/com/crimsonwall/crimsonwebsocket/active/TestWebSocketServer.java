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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A minimal RFC 6455 handshake server for tests only.
 *
 * <p>This server reads one handshake request, checks it against a {@link Policy}, and answers
 * with 101 Switching Protocols when the policy accepts, or 403 Forbidden when it refuses. It
 * does not read or echo frames after the handshake; the CSWSH matrix only needs the handshake
 * outcome.
 */
final class TestWebSocketServer implements AutoCloseable {

    private static final String HANDSHAKE_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    /** Decides whether a handshake request is accepted. */
    @FunctionalInterface
    interface Policy {

        /**
         * Decides one handshake request.
         *
         * @param origin the Origin header value, or null when absent
         * @param cookie the Cookie header value, or null when absent
         * @return true to accept the handshake
         */
        boolean accept(String origin, String cookie);
    }

    private final ServerSocket serverSocket;
    private final Policy policy;
    private final Thread acceptThread;
    private volatile boolean stopped;

    /**
     * Starts a server on an ephemeral local port.
     *
     * @param policy the accept policy to apply to every handshake
     * @throws IOException when the socket cannot be opened
     */
    TestWebSocketServer(Policy policy) throws IOException {
        this.policy = policy;
        this.serverSocket = new ServerSocket(0);
        this.acceptThread = new Thread(this::acceptLoop, "crimson-test-ws-server");
        this.acceptThread.setDaemon(true);
        this.acceptThread.start();
    }

    /** Returns the port this server listens on. */
    int getPort() {
        return serverSocket.getLocalPort();
    }

    private void acceptLoop() {
        while (!stopped) {
            try {
                Socket socket = serverSocket.accept();
                handle(socket);
            } catch (IOException e) {
                if (!stopped) {
                    // The accept loop stops when the server socket closes; that is expected.
                    break;
                }
            }
        }
    }

    private void handle(Socket socket) {
        try (socket;
                BufferedReader reader =
                        new BufferedReader(
                                new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
                OutputStream out = socket.getOutputStream()) {
            Map<String, String> headers = readHeaders(reader);
            String key = headers.get("sec-websocket-key");
            String origin = headers.get("origin");
            String cookie = headers.get("cookie");
            if (key != null && policy.accept(origin, cookie)) {
                writeAccept(out, key);
            } else {
                writeRefuse(out);
            }
        } catch (IOException | NoSuchAlgorithmException e) {
            // A handshake read or write error ends this connection only; the server keeps
            // running for the next one.
        }
    }

    private static Map<String, String> readHeaders(BufferedReader reader) throws IOException {
        Map<String, String> headers = new LinkedHashMap<>();
        String line = reader.readLine();
        while (line != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0) {
                String name = line.substring(0, colon).trim().toLowerCase(java.util.Locale.ROOT);
                String value = line.substring(colon + 1).trim();
                headers.put(name, value);
            }
            line = reader.readLine();
        }
        return headers;
    }

    private static void writeAccept(OutputStream out, String key) throws IOException, NoSuchAlgorithmException {
        String accept = acceptValue(key);
        String response =
                "HTTP/1.1 101 Switching Protocols\r\n"
                        + "Upgrade: websocket\r\n"
                        + "Connection: Upgrade\r\n"
                        + "Sec-WebSocket-Accept: "
                        + accept
                        + "\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    private static void writeRefuse(OutputStream out) throws IOException {
        String response = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
        out.write(response.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    private static String acceptValue(String key) throws NoSuchAlgorithmException {
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] digest = sha1.digest((key + HANDSHAKE_GUID).getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    @Override
    public void close() throws IOException {
        stopped = true;
        serverSocket.close();
    }
}
