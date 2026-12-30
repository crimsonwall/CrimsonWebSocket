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
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.RegexGuard;

/**
 * Generic checks for JSON frames. A profile gives the field names and values.
 *
 * <p>A condition list has items like {@code type=opened,frame.type=x}. A path has dots, for
 * example {@code queues.p2u}. Kinds: {@code jsonUniquePerChannel}, {@code jsonReplyMismatch},
 * {@code jsonReplyReuse} and {@code jsonShapeAccepted}.
 */
final class JsonChecks {

    private JsonChecks() {}

    /** Adds the JSON kinds to an engine. */
    static void registerAll(CheckEngine engine) {
        engine.register("jsonUniquePerChannel", JsonChecks::uniquePerChannel);
        engine.register("jsonReplyMismatch", JsonChecks::replyMismatch);
        engine.register("jsonReplyReuse", JsonChecks::replyReuse);
        engine.register("jsonShapeAccepted", JsonChecks::shapeAccepted);
    }

    private static Finding finding(
            Profile.CheckDef def, Severity severity, String title, String text, FrameRecord frame,
            String evidence) {
        return Finding.builder(def.getId(), severity)
                .confidence(Confidence.MEDIUM)
                .title(CheckSupport.param(def, "title", title))
                .description(text)
                .channelId(frame.getChannelId())
                .frameId(frame.getId())
                .evidence(CheckSupport.clip(evidence))
                .cwe(Integer.parseInt(CheckSupport.param(def, "cwe", "639")))
                .wascId(Integer.parseInt(CheckSupport.param(def, "wasc", "2")))
                .build();
    }

    /** One value must stay on one channel. Params: where, paths. */
    private static Check uniquePerChannel(Profile.CheckDef def) {
        String where = CheckSupport.param(def, "where", "");
        List<String> paths = CheckSupport.list(CheckSupport.required(def, "paths"));
        Severity severity = CheckSupport.severity(def, Severity.HIGH);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                Map<String, Integer> owners = new HashMap<>();
                for (FrameRecord frame : context.getFrames()) {
                    JsonText.Node message = CheckSupport.json(CheckSupport.received(frame));
                    if (message == null || !CheckSupport.matches(message, where)) {
                        continue;
                    }
                    for (String path : paths) {
                        String value = CheckSupport.valueAt(message, path);
                        if (value.isEmpty()) {
                            continue;
                        }
                        Integer owner = owners.putIfAbsent(value, frame.getChannelId());
                        if (owner != null && owner != frame.getChannelId()) {
                            sink.add(
                                    finding(def, severity, "Value shared between channels",
                                            "The value is on channels " + owner + " and "
                                                    + frame.getChannelId() + ".",
                                            frame, value));
                        }
                    }
                }
            }
        };
    }

    /** A reply field must equal the request field. Params: requestWhere, replyWhere, fields. */
    private static Check replyMismatch(Profile.CheckDef def) {
        String requestWhere = CheckSupport.required(def, "requestWhere");
        String replyWhere = CheckSupport.required(def, "replyWhere");
        List<String> fields = CheckSupport.list(CheckSupport.required(def, "fields"));
        boolean caseSensitive =
                Boolean.parseBoolean(CheckSupport.param(def, "caseSensitive", "false"));
        Severity severity = CheckSupport.severity(def, Severity.HIGH);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                Map<Integer, Deque<JsonText.Node>> pending = new HashMap<>();
                Map<Integer, Deque<FrameRecord>> pendingFrames = new HashMap<>();
                for (FrameRecord frame : context.getFrames()) {
                    int channel = frame.getChannelId();
                    if ("c2s".equals(frame.getDirection())) {
                        JsonText.Node request = matching(frame, requestWhere);
                        if (request != null) {
                            pending.computeIfAbsent(channel, id -> new ArrayDeque<>())
                                    .addLast(request);
                            pendingFrames
                                    .computeIfAbsent(channel, id -> new ArrayDeque<>())
                                    .addLast(frame);
                        }
                        continue;
                    }
                    if (!"s2c".equals(frame.getDirection())) {
                        continue;
                    }
                    JsonText.Node reply = matching(frame, replyWhere);
                    if (reply == null) {
                        continue;
                    }
                    Deque<JsonText.Node> requests = pending.get(channel);
                    Deque<FrameRecord> requestFrames = pendingFrames.get(channel);
                    if (requests == null
                            || requests.isEmpty()
                            || requestFrames == null
                            || requestFrames.isEmpty()) {
                        continue;
                    }
                    JsonText.Node request = requests.pollFirst();
                    FrameRecord requestFrame = requestFrames.pollFirst();
                    for (String field : fields) {
                        String sent = CheckSupport.valueAt(request, field);
                        String echo = CheckSupport.valueAt(reply, field);
                        if (sent.isEmpty() || echo.isEmpty()) {
                            continue;
                        }
                        boolean same =
                                caseSensitive
                                        ? sent.trim().equals(echo.trim())
                                        : sent.trim().equalsIgnoreCase(echo.trim());
                        if (!same) {
                            sink.add(
                                    finding(def, severity, "Reply does not match the request",
                                            field + " was " + sent + " in frame "
                                                    + requestFrame.getId() + " and " + echo
                                                    + " in the reply.",
                                            frame, field + "=" + echo));
                        }
                    }
                }
            }
        };
    }

    /** A reply must not reuse a request value. Params: requestWhere, requestPaths, replyWhere, replyPaths. */
    private static Check replyReuse(Profile.CheckDef def) {
        String requestWhere = CheckSupport.required(def, "requestWhere");
        String replyWhere = CheckSupport.required(def, "replyWhere");
        List<String> requestPaths = CheckSupport.list(CheckSupport.required(def, "requestPaths"));
        List<String> replyPaths = CheckSupport.list(CheckSupport.required(def, "replyPaths"));
        Severity severity = CheckSupport.severity(def, Severity.HIGH);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                Map<Integer, Deque<Set<String>>> pending = new HashMap<>();
                Map<Integer, Deque<FrameRecord>> pendingFrames = new HashMap<>();
                for (FrameRecord frame : context.getFrames()) {
                    int channel = frame.getChannelId();
                    if ("c2s".equals(frame.getDirection())) {
                        JsonText.Node request = matching(frame, requestWhere);
                        if (request == null) {
                            continue;
                        }
                        Set<String> supplied = new HashSet<>();
                        for (String path : requestPaths) {
                            String value = CheckSupport.valueAt(request, path);
                            if (!value.isEmpty()) {
                                supplied.add(value);
                            }
                        }
                        if (!supplied.isEmpty()) {
                            pending.computeIfAbsent(channel, id -> new ArrayDeque<>())
                                    .addLast(supplied);
                            pendingFrames
                                    .computeIfAbsent(channel, id -> new ArrayDeque<>())
                                    .addLast(frame);
                        }
                        continue;
                    }
                    if (!"s2c".equals(frame.getDirection())) {
                        continue;
                    }
                    JsonText.Node reply = matching(frame, replyWhere);
                    if (reply == null) {
                        continue;
                    }
                    Deque<Set<String>> requests = pending.get(channel);
                    Deque<FrameRecord> requestFrames = pendingFrames.get(channel);
                    if (requests == null
                            || requests.isEmpty()
                            || requestFrames == null
                            || requestFrames.isEmpty()) {
                        continue;
                    }
                    Set<String> supplied = requests.pollFirst();
                    FrameRecord requestFrame = requestFrames.pollFirst();
                    for (String path : replyPaths) {
                        String value = CheckSupport.valueAt(reply, path);
                        if (supplied.contains(value)) {
                            sink.add(
                                    finding(def, severity, "Server reused a client value",
                                            "The value was sent in frame " + requestFrame.getId()
                                                    + " and the server used it.",
                                            frame, value));
                        }
                    }
                }
            }
        };
    }

    /**
     * A request with a bad value must get a refusal. Params: requestWhere, path, pattern,
     * refuseWhere, acceptWhere.
     */
    private static Check shapeAccepted(Profile.CheckDef def) {
        String requestWhere = CheckSupport.required(def, "requestWhere");
        String path = CheckSupport.required(def, "path");
        Pattern valid = CheckSupport.pattern(def, CheckSupport.required(def, "pattern"));
        String refuseWhere = CheckSupport.param(def, "refuseWhere", "type=error");
        String acceptWhere = CheckSupport.param(def, "acceptWhere", "");
        Severity severity = CheckSupport.severity(def, Severity.HIGH);
        return new Check() {
            @Override
            public String id() {
                return def.getId();
            }

            @Override
            public void run(CheckContext context, FindingSink sink) {
                Map<Integer, Deque<PendingBadRequest>> pending = new HashMap<>();
                for (FrameRecord frame : context.getFrames()) {
                    int channel = frame.getChannelId();
                    if ("c2s".equals(frame.getDirection())) {
                        JsonText.Node request = matching(frame, requestWhere);
                        if (request == null) {
                            continue;
                        }
                        String value = CheckSupport.valueAt(request, path);
                        if (value.isBlank() || RegexGuard.matches(valid, value.trim())) {
                            continue;
                        }
                        pending.computeIfAbsent(channel, id -> new ArrayDeque<>())
                                .addLast(new PendingBadRequest(frame, value));
                        continue;
                    }
                    if (!"s2c".equals(frame.getDirection())) {
                        continue;
                    }
                    JsonText.Node message = CheckSupport.json(CheckSupport.received(frame));
                    if (message == null) {
                        continue;
                    }
                    boolean refused = CheckSupport.matches(message, refuseWhere);
                    boolean accepted =
                            acceptWhere.isEmpty() || CheckSupport.matches(message, acceptWhere);
                    if (!refused && !accepted) {
                        continue;
                    }
                    Deque<PendingBadRequest> requests = pending.get(channel);
                    if (requests == null || requests.isEmpty()) {
                        continue;
                    }
                    PendingBadRequest request = requests.pollFirst();
                    if (!refused) {
                        sink.add(
                                finding(def, severity, "Bad value was accepted",
                                        "The value does not match " + valid.pattern()
                                                + " and the server did not refuse it.",
                                        request.frame, request.value));
                    }
                }
            }
        };
    }

    private static final class PendingBadRequest {
        final FrameRecord frame;
        final String value;

        PendingBadRequest(FrameRecord frame, String value) {
            this.frame = frame;
            this.value = value;
        }
    }

    /** Parses and matches a frame in a direction using the payload the receiver saw. */
    private static JsonText.Node matching(FrameRecord frame, String where) {
        JsonText.Node message = CheckSupport.json(CheckSupport.received(frame));
        return message != null && CheckSupport.matches(message, where) ? message : null;
    }
}
