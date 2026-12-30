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

import com.crimsonwall.crimsonwebsocket.protocol.ProtocolDecoders;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

/**
 * One open connection made by {@link ActiveWsClient}.
 *
 * <p>A session sends text, binary and fragmented frames. It measures the time to the first
 * reply, or reports an early close or a timeout.
 */
public final class ActiveSession implements AutoCloseable {

    private static final int MAX_STASHED_EVENTS = 256;
    private static final long FALLBACK_GRACE_NANOS = 25_000_000L;

    private final SessionTransport transport;
    private final Deque<FrameEvent> pending = new ArrayDeque<>();
    private final Deque<FrameEvent> unsolicited = new ArrayDeque<>();

    ActiveSession(SessionTransport transport) {
        this.transport = transport;
    }

    /**
     * Sends one text frame and waits for the first reply event.
     *
     * @param text frame payload
     * @param timeout time to wait for a reply
     * @return the reply
     */
    public Reply sendTextAndWait(String text, Duration timeout) {
        transport.drain();
        archivePending();
        long start = System.nanoTime();
        if (!transport.sendText(text, true, timeout)) {
            return Reply.closed(-1, elapsedMs(start));
        }
        String correlation = ProtocolDecoders.correlationId(text);
        if (!correlation.isEmpty()) {
            return waitForCorrelatedReply(
                    start, timeout, correlation, ProtocolDecoders.isKnownProtocol(text));
        }
        return waitForReply(start, timeout);
    }

    /**
     * Sends one text frame and waits only for the write to complete.
     *
     * @param text frame payload
     * @param timeout time to wait for the write
     * @return true when the frame was written
     */
    public boolean sendTextOnly(String text, Duration timeout) {
        try {
            return transport.sendText(text, true, timeout);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Sends one binary frame and waits for the first reply event.
     *
     * @param data frame payload
     * @param timeout time to wait for a reply
     * @return the reply
     */
    public Reply sendBinaryAndWait(byte[] data, Duration timeout) {
        transport.drain();
        archivePending();
        long start = System.nanoTime();
        if (!transport.sendBinary(data, timeout)) {
            return Reply.closed(-1, elapsedMs(start));
        }
        return waitForReply(start, timeout);
    }

    /**
     * Sends a text message as a sequence of fragments and waits for the first reply event.
     *
     * <p>Every part but the last is sent with the final flag off. This tests a server's
     * handling of fragmented frames.
     *
     * @param parts the fragments, sent in order
     * @param timeout time to wait for a reply
     * @return the reply
     */
    public Reply sendFragmentedAndWait(List<String> parts, Duration timeout) {
        if (parts.isEmpty()) {
            throw new IllegalArgumentException("a fragmented message needs at least one part");
        }
        transport.drain();
        archivePending();
        long start = System.nanoTime();
        for (int i = 0; i < parts.size(); i++) {
            boolean last = i == parts.size() - 1;
            if (!transport.sendText(parts.get(i), last, timeout)) {
                return Reply.closed(-1, elapsedMs(start));
            }
        }
        String joined = String.join("", parts);
        String correlation = ProtocolDecoders.correlationId(joined);
        if (!correlation.isEmpty()) {
            return waitForCorrelatedReply(
                    start, timeout, correlation, ProtocolDecoders.isKnownProtocol(joined));
        }
        return waitForReply(start, timeout);
    }

    /**
     * Waits for one reply event measured from a start time.
     *
     * @param startNanos start time from {@link System#nanoTime()}
     * @param timeout time to wait
     * @return the reply
     */
    public Reply waitForReply(long startNanos, Duration timeout) {
        FrameEvent event = pollAny(timeoutNanos(timeout));
        if (event == null) {
            return Reply.timeout(elapsedMs(startNanos));
        }
        return replyFrom(event, startNanos);
    }

    /**
     * Waits for a reply whose correlation id matches the request. Frames for another request or
     * unsolicited notifications are set aside for later inspection.
     */
    private Reply waitForCorrelatedReply(
            long startNanos, Duration timeout, String requestCorrelation, boolean strict) {
        long deadline = System.nanoTime() + timeoutNanos(timeout);
        FrameEvent fallback = null;
        long fallbackDeadline = 0L;
        while (true) {
            long now = System.nanoTime();
            long waitNanos = deadline - now;
            if (fallback != null) {
                waitNanos = Math.min(waitNanos, fallbackDeadline - now);
            }
            if (waitNanos <= 0L) {
                break;
            }
            FrameEvent event = pollListener(waitNanos);
            if (event == null) {
                break;
            }
            if (event.getKind() == FrameEvent.Kind.CLOSE
                    || event.getKind() == FrameEvent.Kind.ERROR) {
                return replyFrom(event, startNanos);
            }
            if (event.getKind() == FrameEvent.Kind.BINARY) {
                if (fallback == null) {
                    fallback = event;
                    fallbackDeadline =
                            Math.min(deadline, System.nanoTime() + FALLBACK_GRACE_NANOS);
                }
                continue;
            }
            String text = event.getText();
            String replyId = ProtocolDecoders.correlationId(text);
            if (!replyId.isEmpty()) {
                if (requestCorrelation.equals(replyId)) {
                    return replyFrom(event, startNanos);
                }
                if (strict) {
                    stash(event);
                    continue;
                }
                if (fallback == null) {
                    fallback = event;
                    fallbackDeadline =
                            Math.min(deadline, System.nanoTime() + FALLBACK_GRACE_NANOS);
                } else {
                    stash(event);
                }
                continue;
            }
            if (ProtocolDecoders.isUnsolicited(text)) {
                stash(event);
                continue;
            }
            if (fallback == null) {
                fallback = event;
                fallbackDeadline =
                        Math.min(deadline, System.nanoTime() + FALLBACK_GRACE_NANOS);
            } else {
                stash(event);
            }
        }
        if (fallback != null) {
            return replyFrom(fallback, startNanos);
        }
        return Reply.timeout(elapsedMs(startNanos));
    }

    /** Polls the local stash first and then the listener queue. */
    private FrameEvent pollAny(long timeoutNanos) {
        if (!pending.isEmpty()) {
            return pending.removeFirst();
        }
        return pollListener(timeoutNanos);
    }

    private FrameEvent pollListener(long timeoutNanos) {
        long timeoutMs = Math.max(0L, timeoutNanos / 1_000_000L);
        try {
            return transport.poll(timeoutMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void stash(FrameEvent event) {
        if (pending.size() >= MAX_STASHED_EVENTS) {
            FrameEvent removed = pending.removeFirst();
            rememberUnsolicited(removed);
        }
        pending.addLast(event);
    }

    private void archivePending() {
        while (!pending.isEmpty()) {
            rememberUnsolicited(pending.removeFirst());
        }
    }

    private void rememberUnsolicited(FrameEvent event) {
        if (unsolicited.size() >= MAX_STASHED_EVENTS) {
            unsolicited.removeFirst();
        }
        unsolicited.addLast(event);
    }

    /** Returns the text of messages that did not match any waiting request. */
    public List<String> getUnsolicitedTexts() {
        List<String> out = new ArrayList<>();
        for (FrameEvent event : unsolicited) {
            if (event.getKind() == FrameEvent.Kind.TEXT && event.getText() != null) {
                out.add(event.getText());
            }
        }
        for (FrameEvent event : pending) {
            if (event.getKind() == FrameEvent.Kind.TEXT && event.getText() != null) {
                out.add(event.getText());
            }
        }
        return out;
    }

    /** Removes and returns the text of messages that did not match any waiting request. */
    public List<String> drainUnsolicitedTexts() {
        archivePending();
        List<String> out = new ArrayList<>();
        while (!unsolicited.isEmpty()) {
            FrameEvent event = unsolicited.removeFirst();
            if (event.getKind() == FrameEvent.Kind.TEXT && event.getText() != null) {
                out.add(event.getText());
            }
        }
        return out;
    }

    private static long timeoutNanos(Duration timeout) {
        if (timeout == null) {
            return 0L;
        }
        long nanos = timeout.toNanos();
        return Math.max(0L, nanos);
    }

    private static Reply replyFrom(FrameEvent event, long startNanos) {
        long elapsed = Math.max(0L, (event.getTimestampNanos() - startNanos) / 1_000_000L);
        switch (event.getKind()) {
            case TEXT:
                return Reply.text(event.getText(), elapsed);
            case BINARY:
                return Reply.binary(event.getData(), elapsed);
            case CLOSE:
                return Reply.closed(event.getCloseCode(), elapsed);
            case ERROR:
            default:
                return Reply.closed(-1, elapsed);
        }
    }

    private static long elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }

    /** Returns true while the local side has not sent or received a close frame. */
    public boolean isOpen() {
        return transport.isOpen();
    }

    /** Returns the UTF-8 byte length of a text payload. */
    public int byteLength(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }

    @Override
    public void close() {
        transport.close();
    }
}
