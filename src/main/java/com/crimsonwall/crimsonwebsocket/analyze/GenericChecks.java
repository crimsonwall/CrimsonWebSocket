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
package com.crimsonwall.crimsonwebsocket.analyze;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import com.crimsonwall.crimsonwebsocket.profile.Profile;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.RegexGuard;

/**
 * The generic checks. They do not depend on a protocol.
 *
 * <p>Kinds: {@code transport}, {@code regexFrame}, {@code echoSecret} and {@code largeFrame}.
 */
final class GenericChecks {

    /** Default pattern that finds a secret value. Group 1 holds the value. */
    static final String DEFAULT_SECRET_PATTERN =
            "(?i)[\"']?(?:token|secret|api[_-]?key|password|authorization)[\"']?"
                    + "\\s*[:=]\\s*[\"']?([A-Za-z0-9._~+/=-]{6,})";

    /** Default largest frame length, in characters. */
    static final int DEFAULT_MAX_LENGTH = 65_536;

    private GenericChecks() {}

    /** Adds the generic kinds to an engine. */
    static void registerAll(CheckEngine engine) {
        engine.register("transport", GenericChecks::transport);
        engine.register("regexFrame", GenericChecks::regexFrame);
        engine.register("echoSecret", GenericChecks::echoSecret);
        engine.register("largeFrame", GenericChecks::largeFrame);
    }

    /** Finds channels that use cleartext ws://. */
    private static Check transport(Profile.CheckDef def) {
        boolean requireTls = !"false".equalsIgnoreCase(CheckSupport.param(def, "requireTls", "true"));
        Severity severity = CheckSupport.severity(def, Severity.MEDIUM);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                if (!requireTls) {
                    return;
                }
                Map<Integer, Long> firstFrame = new LinkedHashMap<>();
                for (FrameRecord frame : context.getFrames()) {
                    firstFrame.putIfAbsent(frame.getChannelId(), frame.getId());
                }
                for (Map.Entry<Integer, String> entry : context.getChannelUrls().entrySet()) {
                    String url = entry.getValue();
                    if (url == null) {
                        continue;
                    }
                    String normalized;
                    try {
                        normalized =
                                com.crimsonwall.crimsonwebsocket.active.HandshakeCapture
                                        .toWsUri(url)
                                        .toString();
                    } catch (RuntimeException e) {
                        normalized = url;
                    }
                    if (!normalized.toLowerCase(Locale.ROOT).startsWith("ws://")) {
                        continue;
                    }
                    sink.add(
                            Finding.builder(def.getId(), severity)
                                    .confidence(Confidence.HIGH)
                                    .title("Cleartext WebSocket transport")
                                    .description(
                                            "The channel uses ws:// and not wss://. "
                                                    + "An attacker on the network can read "
                                                    + "and change the frames.")
                                    .channelId(entry.getKey())
                                    .frameId(firstFrame.getOrDefault(entry.getKey(), -1L))
                                    .evidence(CheckSupport.clip(normalized))
                                    .cwe(319)
                                    .wascId(4)
                                    .build());
                }
            }
        };
    }

    /** Finds frames that match a pattern. */
    private static Check regexFrame(Profile.CheckDef def) {
        Pattern pattern = CheckSupport.pattern(def, CheckSupport.required(def, "pattern"));
        String direction = CheckSupport.param(def, "direction", "both");
        Severity severity = CheckSupport.severity(def, Severity.LOW);
        String title = CheckSupport.param(def, "title", "Sensitive value in a frame");
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                for (FrameRecord frame : context.getFrames()) {
                    String payload = CheckSupport.received(frame);
                    if (payload == null || !directionMatches(direction, frame.getDirection())) {
                        continue;
                    }
                    Matcher matcher = RegexGuard.matcher(pattern, payload, RegexGuard.DEFAULT_TIMEOUT_MS);
                    if (matcher.find()) {
                        sink.add(
                                Finding.builder(def.getId(), severity)
                                        .confidence(Confidence.MEDIUM)
                                        .title(title)
                                        .description(
                                                "The frame matches the pattern "
                                                        + pattern.pattern()
                                                        + ".")
                                        .channelId(frame.getChannelId())
                                        .frameId(frame.getId())
                                        .evidence(CheckSupport.clip(matcher.group()))
                                        .cwe(200)
                                        .wascId(13)
                                        .build());
                    }
                }
            }
        };
    }

    /** Finds a secret that the client sent and the server sent back. */
    private static Check echoSecret(Profile.CheckDef def) {
        Pattern pattern =
                CheckSupport.pattern(
                        def, CheckSupport.param(def, "pattern", DEFAULT_SECRET_PATTERN));
        Severity severity = CheckSupport.severity(def, Severity.MEDIUM);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                // Map each secret that a client frame holds to the frame that sent it.
                Map<String, FrameRecord> sent = new LinkedHashMap<>();
                Set<String> reported = new HashSet<>();
                for (FrameRecord frame : context.getFrames()) {
                    String payload = CheckSupport.received(frame);
                    if (payload == null) {
                        continue;
                    }
                    if ("c2s".equals(frame.getDirection())) {
                        Matcher matcher = RegexGuard.matcher(pattern, payload, RegexGuard.DEFAULT_TIMEOUT_MS);
                        while (matcher.find()) {
                            String value = matcher.groupCount() >= 1 ? matcher.group(1) : matcher.group();
                            if (value != null) {
                                sent.putIfAbsent(value, frame);
                            }
                        }
                        continue;
                    }
                    for (Map.Entry<String, FrameRecord> entry : sent.entrySet()) {
                        String key = entry.getKey() + "|" + frame.getId();
                        if (payload.contains(entry.getKey()) && reported.add(key)) {
                            sink.add(
                                    Finding.builder(def.getId(), severity)
                                            .confidence(Confidence.MEDIUM)
                                            .title("Secret echoed back in a frame")
                                            .description(
                                                    "The server sent back a secret that the client "
                                                            + "sent in frame "
                                                            + entry.getValue().getId()
                                                            + ".")
                                            .channelId(frame.getChannelId())
                                            .frameId(frame.getId())
                                            .evidence(CheckSupport.clip(entry.getKey()))
                                            .cwe(200)
                                            .wascId(13)
                                            .build());
                        }
                    }
                }
            }
        };
    }

    /** Finds frames that are very large or malformed. */
    private static Check largeFrame(Profile.CheckDef def) {
        int maxLength;
        try {
            maxLength = Integer.parseInt(CheckSupport.param(def, "maxLength", "" + DEFAULT_MAX_LENGTH));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("check " + def.getId() + " has a bad maxLength", e);
        }
        Severity severity = CheckSupport.severity(def, Severity.LOW);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                for (FrameRecord frame : context.getFrames()) {
                    String payload = CheckSupport.received(frame);
                    int length =
                            payload == null
                                    ? frame.getLength()
                                    : payload.getBytes(java.nio.charset.StandardCharsets.UTF_8)
                                            .length;
                    if (length > maxLength) {
                        sink.add(
                                build(frame, severity, "Large frame observed",
                                        "The frame has " + length
                                                + " characters. The limit is " + maxLength + "."));
                    }
                    if (frame.getError() != null && !frame.getError().startsWith("mutation:")) {
                        sink.add(
                                build(frame, Severity.INFO, "Unreadable frame observed",
                                        "The capture reported the error " + frame.getError() + "."));
                    } else if (isBrokenJson(payload)) {
                        sink.add(
                                build(frame, severity, "Malformed JSON frame observed",
                                        "The frame starts like JSON but does not parse."));
                    }
                }
            }

            private Finding build(FrameRecord frame, Severity level, String title, String text) {
                return Finding.builder(def.getId(), level)
                        .confidence(Confidence.HIGH)
                        .title(title)
                        .description(text)
                        .channelId(frame.getChannelId())
                        .frameId(frame.getId())
                        .evidence(CheckSupport.clip(CheckSupport.received(frame)))
                        .cwe(20)
                        .wascId(20)
                        .build();
            }
        };
    }

    private static boolean directionMatches(String wanted, String actual) {
        return "both".equalsIgnoreCase(wanted) || wanted.equalsIgnoreCase(actual);
    }

    /** Returns true when a text starts like JSON but does not parse. */
    private static boolean isBrokenJson(String payload) {
        if (payload == null) {
            return false;
        }
        String text = payload.trim();
        if (!text.startsWith("{") && !text.startsWith("[")) {
            return false;
        }
        try {
            JsonText.parse(text);
            return false;
        } catch (RuntimeException e) {
            return true;
        }
    }
}
