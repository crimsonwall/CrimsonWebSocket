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
package com.crimsonwall.crimsonwebsocket.scenario;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;

/** Minimal accept-all WebSocket echo server for end-to-end tests. */
final class WeakEchoServer implements AutoCloseable {

    /** Returns the frames to send back for one client text frame. */
    @FunctionalInterface
    interface FrameResponder {
        List<String> respond(String frame);
    }

    private final ServerSocket serverSocket;
    private final List<Map<String, String>> handshakes = new CopyOnWriteArrayList<>();
    private final FrameResponder responder;

    WeakEchoServer() throws IOException {
        this(null);
    }

    WeakEchoServer(FrameResponder responder) throws IOException {
        this.responder = responder;
        this.serverSocket = new ServerSocket(0);
        Thread thread =
                new Thread(
                        () -> {
                            while (!serverSocket.isClosed()) {
                                try {
                                    Socket socket = serverSocket.accept();
                                    Thread worker = new Thread(() -> handle(socket));
                                    worker.setDaemon(true);
                                    worker.start();
                                } catch (IOException e) {
                                    break;
                                }
                            }
                        });
        thread.setDaemon(true);
        thread.start();
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    List<Map<String, String>> handshakes() {
        return handshakes;
    }

    private void handle(Socket socket) {
        try (socket) {
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            Map<String, String> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            String requestLine = readLine(in);
            if (requestLine == null) {
                return;
            }
            String line;
            while ((line = readLine(in)) != null && !line.isEmpty()) {
                int colon = line.indexOf(':');
                if (colon > 0) {
                    headers.put(line.substring(0, colon), line.substring(colon + 1).trim());
                }
            }
            handshakes.add(headers);
            String key = headers.get("Sec-WebSocket-Key");
            if (key == null) {
                writeHttp(out, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                return;
            }
            String accept = acceptValue(key);
            writeHttp(
                    out,
                    "HTTP/1.1 101 Switching Protocols\r\n"
                            + "Upgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: "
                            + accept
                            + "\r\n\r\n");
            while (true) {
                int first = in.read();
                if (first < 0) {
                    return;
                }
                int second = in.read();
                if (second < 0) {
                    return;
                }
                int opcode = first & 0x0f;
                int length = second & 0x7f;
                if (length == 126) {
                    length = (in.read() << 8) | in.read();
                } else if (length == 127) {
                    long longLength = 0;
                    for (int i = 0; i < 8; i++) {
                        longLength = (longLength << 8) | in.read();
                    }
                    length = (int) longLength;
                }
                byte[] mask = in.readNBytes(4);
                byte[] payload = in.readNBytes(length);
                for (int i = 0; i < payload.length; i++) {
                    payload[i] ^= mask[i % 4];
                }
                if (opcode == 8) {
                    return;
                }
                if (opcode == 9) {
                    writeFrame(out, 10, payload);
                    continue;
                }
                if (opcode == 1) {
                    if (responder == null) {
                        writeFrame(out, opcode, payload);
                    } else {
                        String text = new String(payload, StandardCharsets.UTF_8);
                        List<String> replies = responder.respond(text);
                        if (replies != null) {
                            for (String reply : replies) {
                                writeFrame(out, 1, reply.getBytes(StandardCharsets.UTF_8));
                            }
                        }
                    }
                } else if (opcode == 2) {
                    writeFrame(out, opcode, payload);
                }
            }
        } catch (Exception ignored) {
            // The test keeps accepting new connections.
        }
    }

    private static void writeHttp(OutputStream out, String text) throws IOException {
        out.write(text.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    private static void writeFrame(OutputStream out, int opcode, byte[] payload)
            throws IOException {
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        frame.write(0x80 | (opcode & 0x0f));
        if (payload.length < 126) {
            frame.write(payload.length);
        } else if (payload.length <= 0xffff) {
            frame.write(126);
            frame.write((payload.length >> 8) & 0xff);
            frame.write(payload.length & 0xff);
        } else {
            frame.write(127);
            for (int i = 7; i >= 0; i--) {
                frame.write((int) (((long) payload.length >> (8 * i)) & 0xff));
            }
        }
        frame.write(payload);
        out.write(frame.toByteArray());
        out.flush();
    }

    private static String readLine(InputStream in) throws IOException {
        StringBuilder out = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') {
                break;
            }
            if (c != '\r') {
                out.append((char) c);
            }
        }
        return c < 0 && out.length() == 0 ? null : out.toString();
    }

    private static String acceptValue(String key) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-1");
        byte[] hash =
                digest.digest(
                        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                                .getBytes(StandardCharsets.UTF_8));
        return java.util.Base64.getEncoder().encodeToString(hash);
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }
}
