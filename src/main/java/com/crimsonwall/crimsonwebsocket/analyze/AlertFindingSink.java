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

import com.crimsonwall.crimsonwebsocket.active.HandshakeCapture;
import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.db.TableFinding;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.IntFunction;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.extension.alert.ExtensionAlert;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.alerts.WebSocketAlertRaiser;
import org.zaproxy.zap.extension.websocket.alerts.WebSocketAlertWrapper;
import org.zaproxy.zap.extension.websocket.pscan.WebSocketScanHelper;

/**
 * The real finding sink. It raises a ZAP alert, writes the finding row and keeps a short list.
 *
 * <p>Plugin ids for alerts are in the range 60200 to 60299. This range stays apart from other
 * add-ons. Equal findings raise one alert only; repeats increase a count.
 */
public final class AlertFindingSink implements FindingSink {

    private static final Logger LOGGER = LogManager.getLogger(AlertFindingSink.class);

    /** First plugin id of the range for this add-on. */
    public static final int BASE_PLUGIN_ID = 60200;

    private static final int PLUGIN_ID_SPAN = 100;
    /** Most findings kept in memory and shown by the UI. */
    public static final int MAX_KEPT = 5000;
    private static final int MAX_RAISED_KEYS = 20_000;
    private static final long MAX_RAISED_BYTES = 4L * 1024 * 1024;

    private static final Map<String, Integer> FIXED_PLUGIN_IDS = new HashMap<>();
    private static final Map<String, Integer> DYNAMIC_PLUGIN_IDS = new HashMap<>();
    private static final boolean[] USED_PLUGIN_IDS = new boolean[PLUGIN_ID_SPAN];
    private static final Object PLUGIN_ID_LOCK = new Object();

    static {
        fix("cleartext-transport", 60200);
        fix("sensitive-value-in-frame", 60201);
        fix("cswsh-forged-origin", 60202);
        fix("cswsh-missing-origin", 60203);
        fix("cswsh-missing-credentials", 60204);
        fix("cswsh-downgraded-scheme", 60205);
        fix("authz-replay-foreign-credential", 60206);
        fix("authz-replay-no-credentials", 60207);
        fix("transport-cleartext", 60208);
        fix("transport-tls-invalid", 60209);
        fix("fuzz-reflected", 60210);
        fix("fuzz-error-match", 60211);
        fix("fuzz-connection-closed", 60212);
        fix("fuzz-timing", 60213);
        fix("fuzz-differential", 60214);
        fix("fuzz-no-reply", 60215);
        fix("fuzz-skipped", 60216);
        fix("writer-token-exposed", 60217);
        fix("queue-shared", 60218);
        fix("queue-supplied", 60219);
        fix("view-model-shared", 60220);
        fix("open-binding", 60221);
        fix("program-shape", 60222);
        fix("session-stays-open-after-logout", 60223);
    }

    private static void fix(String checkId, int pluginId) {
        FIXED_PLUGIN_IDS.put(checkId, pluginId);
        int index = pluginId - BASE_PLUGIN_ID;
        if (index >= 0 && index < USED_PLUGIN_IDS.length) {
            USED_PLUGIN_IDS[index] = true;
        }
    }

    /** A handshake that a channel already captured, used as the alert message and history item. */
    public static final class AlertTarget {
        private final String uri;
        private final HttpMessage message;
        private final HistoryReference reference;

        /**
         * Creates an alert target.
         *
         * @param uri channel URL
         * @param message handshake message, or null
         * @param reference handshake history reference, or null
         */
        public AlertTarget(String uri, HttpMessage message, HistoryReference reference) {
            this.uri = uri;
            this.message = message;
            this.reference = reference;
        }

        public String getUri() {
            return uri;
        }

        public HttpMessage getMessage() {
            return message;
        }

        public HistoryReference getReference() {
            return reference;
        }
    }

    /** Resolves a captured channel handshake for an alert. */
    @FunctionalInterface
    public interface HandshakeResolver {
        AlertTarget resolve(int channelId);
    }

    private final TableFinding table;
    private final Consumer<Finding> alertRaiser;
    private final Map<String, Finding> kept = new LinkedHashMap<>();
    private final Map<String, Integer> alertIds = new LinkedHashMap<>();
    private final LinkedHashMap<String, Integer> raised = new LinkedHashMap<>();
    private long raisedKeyBytes;
    private volatile IntFunction<String> uriResolver = id -> "ws://channel-" + id;
    private volatile HandshakeResolver handshakeResolver;

    /**
     * Creates a sink that raises real ZAP alerts.
     *
     * @param table the table for the finding rows
     */
    public AlertFindingSink(TableFinding table) {
        this(table, null);
    }

    /**
     * Creates a sink with a custom alert raiser. Tests use this constructor.
     *
     * @param table the table for the finding rows, or null for no rows
     * @param alertRaiser gets each new finding
     */
    public AlertFindingSink(TableFinding table, Consumer<Finding> alertRaiser) {
        this.table = table;
        this.alertRaiser = alertRaiser == null ? this::raiseZapAlert : alertRaiser;
    }

    /**
     * Sets the resolver that maps a channel id to a ZAP URI.
     *
     * @param resolver returns the channel URL, or null to use the fallback URI
     */
    public void setUriResolver(IntFunction<String> resolver) {
        this.uriResolver = resolver == null ? id -> "ws://channel-" + id : resolver;
    }

    /**
     * Sets the resolver that finds the captured handshake of a channel.
     *
     * @param resolver returns the handshake target, or null when the channel is not known
     */
    public void setHandshakeResolver(HandshakeResolver resolver) {
        this.handshakeResolver = resolver;
    }

    @Override
    public void add(Finding finding) {
        Finding recorded;
        // Keep the lock only for the record step.
        synchronized (this) {
            recorded = record(finding);
        }
        if (recorded == null) {
            return;
        }
        // Raise the alert without the lock. ZAP waits for the Swing thread here.
        // The Swing thread also needs this lock, so a lock here causes a deadlock.
        try {
            alertRaiser.accept(recorded);
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot raise an alert for check {}", finding.getCheckId(), e);
        }
    }

    /**
     * Records a finding without raising a normal ZAP alert. Native WebSocket passive scanners use
     * this and raise the alert through the native WebSocket alert builder instead.
     *
     * @param finding finding to record
     * @return true when the finding was new; false when it was null or a duplicate
     */
    public synchronized boolean addWithoutAlert(Finding finding) {
        return record(finding) != null;
    }

    private Finding record(Finding finding) {
        if (finding == null) {
            return null;
        }
        Finding masked = SecretMask.maskFinding(finding);
        String key = duplicateKey(masked);
        Integer previous = raised.get(key);
        if (previous != null) {
            int count = previous + 1;
            raised.put(key, count);
            Finding old = kept.get(key);
            if (old != null) {
                kept.put(key, old.withCount(count));
            }
            if (table != null) {
                table.updateCount(key, count);
            }
            return null;
        }
        putRaised(key, 1);
        remember(key, masked.getCount() <= 0 ? masked : masked.withCount(1));
        if (table != null) {
            table.insert(masked, key);
        }
        return masked;
    }

    /**
     * Raises a native ZAP WebSocket alert for a finding. The scanner helper supplies the message
     * and passive alert source. The plugin id is set to the finding check's stable plugin id.
     *
     * @param helper native WebSocket scan helper
     * @param message the WebSocket message that produced the finding
     * @param raw finding to raise
     * @return the raised ZAP alert id, or -1 when no alert id is available
     */
    public static int raiseNativeAlert(
            WebSocketScanHelper helper, WebSocketMessageDTO message, Finding raw) {
        if (helper == null || raw == null) {
            return -1;
        }
        Finding finding = SecretMask.maskFinding(raw);
        WebSocketAlertRaiser raiser = helper.newAlert();
        raiser.setPluginId(pluginIdFor(finding.getCheckId()));
        raiser.setName(finding.getTitle() == null ? "" : finding.getTitle());
        raiser.setDescription(
                finding.getDescription() == null ? "" : finding.getDescription());
        raiser.setSolution(solutionFor(finding));
        raiser.setReference(referenceFor(finding));
        raiser.setEvidence(finding.getEvidence() == null ? "" : finding.getEvidence());
        String attack =
                finding.getAttack() == null || finding.getAttack().isBlank()
                        ? finding.getEvidence()
                        : finding.getAttack();
        raiser.setAttack(attack == null ? "" : attack);
        raiser.setCweId(finding.getCwe());
        raiser.setWascId(finding.getWascId());
        raiser.setRiskConfidence(
                finding.getSeverity().rank(), finding.getConfidence().rank());
        WebSocketAlertWrapper wrapper = raiser.raise();
        return wrapper == null ? -1 : wrapper.getAlertId();
    }

    /** Returns the stored alert id for a finding key, or -1. */
    public synchronized int alertIdFor(Finding finding) {
        if (finding == null) {
            return -1;
        }
        return alertIdFor(SecretMask.maskFinding(finding).dedupeKey());
    }

    private static String duplicateKey(Finding finding) {
        return finding.dedupeKey();
    }

    private void putRaised(String key, int count) {
        raised.put(key, count);
        raisedKeyBytes += key.getBytes(StandardCharsets.UTF_8).length;
        Iterator<Map.Entry<String, Integer>> iterator = raised.entrySet().iterator();
        while (iterator.hasNext()
                && (raised.size() > MAX_RAISED_KEYS || raisedKeyBytes > MAX_RAISED_BYTES)) {
            Map.Entry<String, Integer> oldest = iterator.next();
            if (oldest.getKey().equals(key)) {
                if (raised.size() == 1) {
                    break;
                }
                continue;
            }
            raisedKeyBytes -= oldest.getKey().getBytes(StandardCharsets.UTF_8).length;
            iterator.remove();
        }
    }

    /** Returns the findings that this sink kept, oldest first, with repeat counts. */
    public synchronized List<Finding> findings() {
        return List.copyOf(new ArrayList<>(kept.values()));
    }

    /** Returns how many times an equal finding was reported. */
    public synchronized int countFor(String checkId, int channelId, String evidence) {
        String maskedEvidence = SecretMask.maskEvidence(checkId, evidence);
        String prefix = checkId + "|" + channelId + "|";
        String suffix = "|" + nullToEmpty(maskedEvidence);
        int count = 0;
        for (Map.Entry<String, Integer> entry : raised.entrySet()) {
            if (entry.getKey().startsWith(prefix)
                    && entry.getKey().endsWith(suffix)
                    && entry.getValue() > count) {
                count = entry.getValue();
            }
        }
        return count;
    }

    /** Returns how many times an equal finding was reported. */
    public synchronized int countFor(Finding finding) {
        if (finding == null) {
            return 0;
        }
        return raised.getOrDefault(SecretMask.maskFinding(finding).dedupeKey(), 0);
    }

    /**
     * Puts findings back in the list. Use it after a session loads. No alert is raised.
     *
     * @param findings the findings to keep
     */
    public synchronized void restore(List<Finding> findings) {
        for (Finding finding : findings) {
            if (finding == null) {
                continue;
            }
            Finding masked = SecretMask.maskFinding(finding);
            String key = duplicateKey(masked);
            int count = Math.max(1, masked.getCount());
            if (!raised.containsKey(key)) {
                putRaised(key, count);
            }
            remember(key, masked.withCount(count));
        }
    }

    /** Clears the list and the duplicate memory. Call it when the session changes. */
    public synchronized void clear() {
        kept.clear();
        alertIds.clear();
        raised.clear();
        raisedKeyBytes = 0L;
    }

    /** Removes one finding from memory. */
    public synchronized void removeKey(String key) {
        kept.remove(key);
        Integer removed = raised.remove(key);
        if (removed != null) {
            raisedKeyBytes -= key.getBytes(StandardCharsets.UTF_8).length;
            if (raisedKeyBytes < 0) {
                raisedKeyBytes = 0L;
            }
        }
    }

    /** Returns the keys of all kept findings with their alert ids. */
    public synchronized void setAlertId(String key, int alertId) {
        alertIds.put(key, alertId);
    }

    /** Removes a finding by its ZAP alert id. */
    public synchronized boolean removeByAlertId(int alertId) {
        String found = null;
        for (Map.Entry<String, Integer> entry : alertIds.entrySet()) {
            if (entry.getValue() != null && entry.getValue() == alertId) {
                found = entry.getKey();
                break;
            }
        }
        if (found == null) {
            return false;
        }
        alertIds.remove(found);
        removeKey(found);
        if (table != null) {
            table.deleteByDedupeKey(found);
        }
        return true;
    }

    /** Returns the stored alert id for a finding key, or -1. */
    public synchronized int alertIdFor(String key) {
        Integer id = alertIds.get(key);
        return id == null ? -1 : id;
    }

    private void remember(String key, Finding finding) {
        kept.put(key, finding);
        while (kept.size() > MAX_KEPT) {
            Iterator<Map.Entry<String, Finding>> iterator = kept.entrySet().iterator();
            if (!iterator.hasNext()) {
                break;
            }
            iterator.next();
            iterator.remove();
        }
    }

    /** Returns the fixed plugin id map for known check ids. */
    public static Map<String, Integer> knownPluginIds() {
        return Map.copyOf(FIXED_PLUGIN_IDS);
    }

    /** Returns the plugin id for a check id. Each known check has a fixed, unique id. */
    static int pluginIdFor(String checkId) {
        String id = checkId == null ? "" : checkId;
        Integer fixed = FIXED_PLUGIN_IDS.get(id);
        if (fixed != null) {
            return fixed;
        }
        synchronized (PLUGIN_ID_LOCK) {
            Integer existing = DYNAMIC_PLUGIN_IDS.get(id);
            if (existing != null) {
                return existing;
            }
            int start = Math.floorMod(id.hashCode(), PLUGIN_ID_SPAN);
            for (int offset = 0; offset < PLUGIN_ID_SPAN; offset++) {
                int index = (start + offset) % PLUGIN_ID_SPAN;
                if (!USED_PLUGIN_IDS[index]) {
                    USED_PLUGIN_IDS[index] = true;
                    int assigned = BASE_PLUGIN_ID + index;
                    DYNAMIC_PLUGIN_IDS.put(id, assigned);
                    return assigned;
                }
            }
            return BASE_PLUGIN_ID + start;
        }
    }

    private void raiseZapAlert(Finding finding) {
        Alert alert = buildAlert(finding);
        ExtensionAlert extAlert =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        if (extAlert == null) {
            return;
        }
        AlertTarget target = resolveTarget(finding);
        HistoryReference reference = target == null ? null : target.getReference();
        extAlert.alertFound(alert, reference);
        if (alert.getAlertId() > 0) {
            setAlertId(SecretMask.maskFinding(finding).dedupeKey(), alert.getAlertId());
        }
    }

    /**
     * Builds a ZAP alert with an HTTP message, site-tree URI, tags and metadata.
     *
     * @param finding the finding to convert
     * @return the alert, ready for {@code ExtensionAlert.alertFound}
     */
    public Alert buildAlert(Finding finding) {
        finding = SecretMask.maskFinding(finding);
        AlertTarget target = resolveTarget(finding);
        String uri = target != null ? target.getUri() : null;
        if (uri == null || uri.isBlank()) {
            uri = finding.getUri();
        }
        if ((uri == null || uri.isBlank()) && uriResolver != null) {
            uri = uriResolver.apply(finding.getChannelId());
        }
        if (uri == null || uri.isBlank()) {
            uri = "ws://channel-" + finding.getChannelId();
        }
        HttpMessage message = target == null ? null : target.getMessage();
        String alertUri;
        if (message == null) {
            alertUri = toHttpUri(uri);
            message = buildHttpMessage(alertUri, finding);
        } else {
            String messageUri = message.getRequestHeader().getURI().toString();
            alertUri = toHttpUri(uri);
            if (alertUri.isBlank()) {
                alertUri = toHttpUri(messageUri);
            }
        }
        Alert alert = new Alert(pluginIdFor(finding.getCheckId()));
        alert.setName(finding.getTitle());
        alert.setRisk(finding.getSeverity().rank());
        alert.setConfidence(finding.getConfidence().rank());
        alert.setDescription(finding.getDescription());
        alert.setEvidence(finding.getEvidence());
        alert.setCweId(finding.getCwe());
        alert.setWascId(finding.getWascId());
        String attack = finding.getAttack();
        if (attack == null || attack.isBlank()) {
            attack = finding.getEvidence();
        }
        alert.setAttack(attack);
        alert.setSolution(solutionFor(finding));
        alert.setReference(referenceFor(finding));
        alert.setUri(alertUri);
        alert.setMessage(message);
        Map<String, String> tags = new LinkedHashMap<>();
        tags.put("WSTG", "WSTG-CLNT-10");
        tags.put("OWASP", owaspCategory(finding.getCheckId()));
        if (finding.getCwe() > 0) {
            tags.put(
                    "CWE-" + finding.getCwe(),
                    "https://cwe.mitre.org/data/definitions/" + finding.getCwe() + ".html");
        }
        alert.setTags(tags);
        return alert;
    }

    private AlertTarget resolveTarget(Finding finding) {
        HandshakeResolver resolver = handshakeResolver;
        if (resolver == null || finding.getChannelId() < 0) {
            return null;
        }
        try {
            AlertTarget target = resolver.resolve(finding.getChannelId());
            // Use the captured handshake only for the endpoint that the test used.
            if (target == null || !usesCapturedRequest(finding, target.getUri())) {
                return null;
            }
            return target;
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot resolve the handshake of channel {}", finding.getChannelId(), e);
            return null;
        }
    }

    /** Returns true when the captured request describes the request of this finding. */
    private static boolean usesCapturedRequest(Finding finding, String capturedUri) {
        // A forged Origin request differs from the captured request.
        if (finding.getCheckId() != null && finding.getCheckId().startsWith("cswsh-")) {
            return false;
        }
        String tested = finding.getUri();
        if (tested == null || tested.isBlank()) {
            return true;
        }
        return endpoint(tested).equals(endpoint(capturedUri));
    }

    /** Returns the scheme, host, port and path of a URI in one comparable form. */
    private static String endpoint(String text) {
        try {
            URI uri = URI.create(toHttpUri(text));
            String scheme = String.valueOf(uri.getScheme()).toLowerCase(java.util.Locale.ROOT);
            int port = uri.getPort();
            if (port == -1) {
                port = "https".equals(scheme) ? 443 : 80;
            }
            String path = uri.getRawPath() == null || uri.getRawPath().isEmpty()
                    ? "/"
                    : uri.getRawPath();
            return scheme
                    + "://"
                    + String.valueOf(uri.getHost()).toLowerCase(java.util.Locale.ROOT)
                    + ":"
                    + port
                    + path;
        } catch (RuntimeException e) {
            return String.valueOf(text);
        }
    }

    private static String solutionFor(Finding finding) {
        String explicit = finding.getSolution();
        if (explicit != null && !explicit.isBlank()) {
            return explicit;
        }
        String check = finding.getCheckId() == null ? "" : finding.getCheckId();
        if (check.contains("cswsh") || check.contains("origin")) {
            return "Validate the Origin header against an allow list and require session credentials"
                    + " that a cross-site page cannot send. Use SameSite cookies and per-message"
                    + " authorization.";
        }
        if (check.contains("transport") || check.contains("cleartext")) {
            return "Use wss:// with a valid certificate for the target host and reject cleartext"
                    + " WebSocket connections.";
        }
        if (check.contains("authz") || check.contains("replay")) {
            return "Authenticate every WebSocket handshake and authorize each message for the"
                    + " authenticated user and object.";
        }
        if (check.startsWith("fuzz-")) {
            return "Validate and encode input on the server, use parameterized queries and return"
                    + " generic errors. Confirm the finding before you report it.";
        }
        return "Review the finding, validate the input on the server and apply the least privilege"
                + " required for the channel.";
    }

    private static String referenceFor(Finding finding) {
        String explicit = finding.getReference();
        if (explicit != null && !explicit.isBlank()) {
            return explicit;
        }
        return "WSTG-CLNT-10: https://owasp.org/www-project-web-security-testing-guide/latest/"
                + "4-Web_Application_Security_Testing/11-Client-side_Testing/"
                + "10-Testing_WebSockets";
    }

    private static String owaspCategory(String checkId) {
        String id = checkId == null ? "" : checkId;
        if (id.contains("cswsh") || id.contains("authz") || id.contains("replay")) {
            return "A01:2025 Broken Access Control";
        }
        if (id.contains("transport") || id.contains("cleartext") || id.contains("tls")) {
            return "A04:2025 Cryptographic Failures";
        }
        if (id.contains("secret") || id.contains("sensitive")) {
            return "A04:2025 Cryptographic Failures";
        }
        if (id.startsWith("fuzz-")) {
            return "A05:2025 Injection";
        }
        return "A02:2025 Security Misconfiguration";
    }

    static String toHttpUri(String uri) {
        if (uri == null) {
            return "";
        }
        try {
            URI parsed = URI.create(uri.trim());
            String scheme = parsed.getScheme();
            if (scheme == null) {
                return uri.trim();
            }
            String httpScheme;
            if ("wss".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme)) {
                httpScheme = "https";
            } else if ("ws".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme)) {
                httpScheme = "http";
            } else {
                httpScheme = scheme;
            }
            String rest = uri.trim().substring(scheme.length());
            return httpScheme + rest;
        } catch (RuntimeException e) {
            return uri;
        }
    }

    private static HttpMessage buildHttpMessage(String uri, Finding finding) {
        String httpUri = toHttpUri(uri);
        if (httpUri.isBlank()) {
            httpUri = "http://channel-" + finding.getChannelId() + "/ws";
        }
        try {
            URI parsed = URI.create(httpUri);
            String authority = parsed.getRawAuthority();
            if (authority == null || authority.isBlank()) {
                authority = "channel-" + finding.getChannelId();
                httpUri = parsed.getScheme() + "://" + authority + safePath(parsed);
            }
            String host = authority;
            int at = host.lastIndexOf('@');
            if (at >= 0) {
                host = host.substring(at + 1);
            }
            StringBuilder raw = new StringBuilder();
            raw.append("GET ").append(httpUri).append(" HTTP/1.1\r\n");
            raw.append("Host: ").append(sanitizeHeader(host)).append("\r\n");
            raw.append("Upgrade: websocket\r\n");
            raw.append("Connection: Upgrade\r\n");
            raw.append("Sec-WebSocket-Key: CW-ALERT\r\n");
            raw.append("Sec-WebSocket-Version: 13\r\n");
            for (Map.Entry<String, String> header : finding.getRequestHeaders().entrySet()) {
                String name = header.getKey();
                if (name == null || name.isBlank()) {
                    continue;
                }
                String lower = name.toLowerCase(java.util.Locale.ROOT);
                if (lower.equals("host")
                        || lower.equals("origin")
                        || lower.equals("upgrade")
                        || lower.equals("connection")
                        || lower.equals("sec-websocket-key")
                        || lower.equals("sec-websocket-version")
                        || lower.equals("content-length")) {
                    continue;
                }
                raw.append(sanitizeHeader(name))
                        .append(": ")
                        .append(sanitizeHeader(header.getValue()))
                        .append("\r\n");
            }
            if (finding.getOrigin() != null && !finding.getOrigin().isBlank()) {
                raw.append("Origin: ").append(sanitizeHeader(finding.getOrigin())).append("\r\n");
            }
            raw.append("\r\n");
            return new HttpMessage(new HttpRequestHeader(raw.toString()));
        } catch (Exception e) {
            LOGGER.debug("Cannot build an alert HTTP message for {}", httpUri, e);
            try {
                String fallback = "GET http://channel-" + finding.getChannelId() + "/ws HTTP/1.1\r\n"
                        + "Host: channel-" + finding.getChannelId() + "\r\n\r\n";
                return new HttpMessage(new HttpRequestHeader(fallback));
            } catch (Exception ignored) {
                return new HttpMessage();
            }
        }
    }

    private static String safePath(URI uri) {
        String path = uri.getRawPath();
        if (path == null || path.isEmpty()) {
            path = "/";
        }
        String query = uri.getRawQuery();
        return query == null || query.isEmpty() ? path : path + "?" + query;
    }

    private static String sanitizeHeader(String text) {
        if (text == null) {
            return "";
        }
        return text.replace("\r", "").replace("\n", "");
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
