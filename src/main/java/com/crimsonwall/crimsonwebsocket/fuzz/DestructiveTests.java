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
package com.crimsonwall.crimsonwebsocket.fuzz;

import com.crimsonwall.crimsonwebsocket.active.ActiveSession;
import com.crimsonwall.crimsonwebsocket.active.ActiveWsClient;
import com.crimsonwall.crimsonwebsocket.active.HandshakeContext;
import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Runs tests that can harm a live target.
 *
 * <p>Every method here calls {@link ConsentGate#requireConsent(String)} first. A closed gate
 * stops the test before it sends anything. Do not run these tests without written authorization
 * for the target.
 */
public final class DestructiveTests {

    private static final Logger LOGGER = LogManager.getLogger(DestructiveTests.class);

    /** Largest frame count accepted by the flood test. */
    public static final int MAX_FRAME_COUNT = 100_000;

    /** Largest frame size in bytes accepted by the oversized test. */
    public static final int MAX_FRAME_BYTES = 10_000_000;

    /** Largest connection count accepted by the exhaustion test. */
    public static final int MAX_CONNECTIONS = 10_000;

    private DestructiveTests() {}

    /**
     * Sends many frames in a short time to test flood handling.
     *
     * @param client the active client used to open the connection
     * @param context the target connection settings
     * @param frameCount number of frames to send
     * @param gate the consent gate; must be open for this test to run
     * @return the run result
     * @throws IllegalStateException when the gate is closed
     * @throws IOException when the connection cannot be opened
     */
    public static DestructiveTestResult frameFlood(
            ActiveWsClient client, HandshakeContext context, int frameCount, ConsentGate gate)
            throws IOException {
        gate.requireConsent("frame-flood");
        if (frameCount < 1 || frameCount > MAX_FRAME_COUNT) {
            throw new IllegalArgumentException(
                    "frameCount must be between 1 and " + MAX_FRAME_COUNT);
        }
        long start = System.nanoTime();
        int sent = 0;
        try (ActiveSession session = client.connect(context)) {
            for (int i = 0; i < frameCount && session.isOpen(); i++) {
                // Send without waiting for a reply so the frames form a flood.
                if (!session.sendTextOnly("CW-FLOOD-" + i, Duration.ofSeconds(2))) {
                    break;
                }
                sent++;
            }
        }
        long elapsed = (System.nanoTime() - start) / 1_000_000L;
        return new DestructiveTestResult(
                "frame-flood", sent, elapsed, "sent " + sent + " of " + frameCount + " frames");
    }

    /**
     * Sends one frame larger than a normal payload to test size limits.
     *
     * @param client the active client used to open the connection
     * @param context the target connection settings
     * @param sizeBytes payload size in bytes
     * @param gate the consent gate; must be open for this test to run
     * @return the run result
     * @throws IllegalStateException when the gate is closed
     * @throws IOException when the connection cannot be opened
     */
    public static DestructiveTestResult oversizedFrame(
            ActiveWsClient client, HandshakeContext context, int sizeBytes, ConsentGate gate)
            throws IOException {
        gate.requireConsent("oversized-frame");
        if (sizeBytes < 1 || sizeBytes > MAX_FRAME_BYTES) {
            throw new IllegalArgumentException(
                    "sizeBytes must be between 1 and " + MAX_FRAME_BYTES);
        }
        String payload = oversizedPayload(sizeBytes);
        long start = System.nanoTime();
        try (ActiveSession session = client.connect(context)) {
            var reply = session.sendTextAndWait(payload, Duration.ofSeconds(5));
            long elapsed = (System.nanoTime() - start) / 1_000_000L;
            String note = reply.isClosed() ? "connection closed early" : "connection stayed open";
            return new DestructiveTestResult("oversized-frame", 1, elapsed, note);
        }
    }

    /**
     * Opens many connections at once to test connection limits.
     *
     * @param client the active client used to open each connection
     * @param context the target connection settings
     * @param connectionCount number of connections to attempt
     * @param gate the consent gate; must be open for this test to run
     * @return the run result
     * @throws IllegalStateException when the gate is closed
     */
    public static DestructiveTestResult socketExhaustion(
            ActiveWsClient client, HandshakeContext context, int connectionCount, ConsentGate gate) {
        gate.requireConsent("socket-exhaustion");
        if (connectionCount < 1 || connectionCount > MAX_CONNECTIONS) {
            throw new IllegalArgumentException(
                    "connectionCount must be between 1 and " + MAX_CONNECTIONS);
        }
        long start = System.nanoTime();
        List<ActiveSession> opened = new ArrayList<>();
        int succeeded = 0;
        try {
            for (int i = 0; i < connectionCount; i++) {
                ActiveSession session = client.tryConnect(context);
                if (session == null) {
                    break;
                }
                opened.add(session);
                succeeded++;
            }
        } finally {
            for (ActiveSession session : opened) {
                try {
                    session.close();
                } catch (RuntimeException e) {
                    LOGGER.debug("could not close a test socket cleanly: {}", e.getMessage());
                }
            }
        }
        long elapsed = (System.nanoTime() - start) / 1_000_000L;
        return new DestructiveTestResult(
                "socket-exhaustion",
                succeeded,
                elapsed,
                "opened " + succeeded + " of " + connectionCount + " connections");
    }

    private static String oversizedPayload(int sizeBytes) {
        StringBuilder builder = new StringBuilder("CW-OVERSIZED-");
        while (builder.length() < sizeBytes) {
            builder.append('A');
        }
        return builder.substring(0, sizeBytes);
    }
}
