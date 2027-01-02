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
package com.crimsonwall.crimsonwebsocket.db;

import com.crimsonwall.crimsonwebsocket.JsonText;
import com.crimsonwall.crimsonwebsocket.model.Confidence;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.SecretMask;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.DbUtils;

/**
 * Session database table for findings.
 *
 * <p>The table follows the ZAP session life cycle. Every method returns a safe value when no
 * connection exists.
 */
public class TableFinding extends FollowingTable {

    private static final Logger LOGGER = LogManager.getLogger(TableFinding.class);

    // Use upper case. DbUtils.hasTable compares the case, and HSQLDB saves names in upper case.
    static final String TABLE_NAME = "CRIMSONWEBSOCKET_FINDINGS";

    private static final int MAX_TEXT = 100_000;

    /** Largest number of finding rows kept in one session database. */
    static final int MAX_ROWS = 50_000;

    /** Number of extra rows allowed before old rows are removed in one batch. */
    static final int PRUNE_BATCH = 2500;

    private Connection connection;
    private PreparedStatement psInsert;
    private long rows;

    @Override
    protected void reconnect(Connection conn) throws DatabaseException {
        try {
            closeStatement();
            this.connection = conn;
            if (!DbUtils.hasTable(conn, TABLE_NAME)) {
                try (Statement stmt = conn.createStatement()) {
                    stmt.execute(
                            "CREATE CACHED TABLE "
                                    + TABLE_NAME
                                    + " (finding_id IDENTITY PRIMARY KEY, "
                                    + "check_id VARCHAR(128) NOT NULL, "
                                    + "severity VARCHAR(16) NOT NULL, "
                                    + "confidence VARCHAR(16) NOT NULL, "
                                    + "title VARCHAR(512), "
                                    + "description CLOB, "
                                    + "channel_id INTEGER NOT NULL, "
                                    + "frame_id BIGINT NOT NULL, "
                                    + "evidence CLOB, "
                                    + "cwe INTEGER NOT NULL, "
                                    + "wasc_id INTEGER NOT NULL, "
                                    + "repeat_count INTEGER DEFAULT 1 NOT NULL, "
                                    + "dedupe_key VARCHAR(128), "
                                    + "uri CLOB, "
                                    + "attack CLOB, "
                                    + "solution CLOB, "
                                    + "reference CLOB, "
                                    + "origin VARCHAR(512), "
                                    + "request_headers CLOB)");
                }
            } else {
                ensureColumn(conn, "repeat_count", "INTEGER DEFAULT 1 NOT NULL");
                ensureColumn(conn, "dedupe_key", "VARCHAR(128)");
                ensureColumn(conn, "uri", "CLOB");
                ensureColumn(conn, "attack", "CLOB");
                ensureColumn(conn, "solution", "CLOB");
                ensureColumn(conn, "reference", "CLOB");
                ensureColumn(conn, "origin", "VARCHAR(512)");
                ensureColumn(conn, "request_headers", "CLOB");
            }
            psInsert =
                    conn.prepareStatement(
                            "INSERT INTO "
                                    + TABLE_NAME
                                    + " (check_id, severity, confidence, title, description, "
                                    + "channel_id, frame_id, evidence, cwe, wasc_id, repeat_count,"
                                    + " dedupe_key, uri, attack, solution, reference, origin,"
                                    + " request_headers) "
                                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
            try (Statement stmt = conn.createStatement();
                    ResultSet rs =
                            stmt.executeQuery("SELECT COUNT(*) FROM " + TABLE_NAME)) {
                rows = rs.next() ? rs.getLong(1) : 0L;
            }
        } catch (SQLException e) {
            throw new DatabaseException(e);
        }
    }

    private static void ensureColumn(Connection conn, String column, String definition) {
        try (Statement stmt = conn.createStatement()) {
            stmt.executeQuery("SELECT " + column + " FROM " + TABLE_NAME + " WHERE 1=0").close();
        } catch (SQLException missing) {
            try (Statement stmt = conn.createStatement()) {
                stmt.executeUpdate(
                        "ALTER TABLE " + TABLE_NAME + " ADD COLUMN " + column + " " + definition);
            } catch (SQLException e) {
                LOGGER.debug("Cannot add finding column {}", column, e);
            }
        }
    }

    private void closeStatement() {
        if (psInsert != null) {
            try {
                psInsert.close();
            } catch (SQLException e) {
                LOGGER.debug("Cannot close the finding insert statement", e);
            }
            psInsert = null;
        }
    }

    /**
     * Saves one finding.
     *
     * @param finding the finding to save
     * @return true when the row was written
     */
    public synchronized boolean insert(Finding finding) {
        if (finding == null) {
            return false;
        }
        return insert(finding, finding.dedupeKey());
    }

    /**
     * Saves one finding with its dedupe key.
     *
     * @param finding the finding to save
     * @param dedupeKey the stable finding key
     * @return true when the row was written
     */
    public synchronized boolean insert(Finding finding, String dedupeKey) {
        reconnectWhenReplaced();
        if (psInsert == null || finding == null) {
            return false;
        }
        Finding masked = SecretMask.maskFinding(finding);
        try {
            psInsert.setString(1, masked.getCheckId());
            psInsert.setString(2, masked.getSeverity().name());
            psInsert.setString(3, masked.getConfidence().name());
            String title = masked.getTitle();
            psInsert.setString(
                    4, title != null && title.length() > 512 ? title.substring(0, 512) : title);
            psInsert.setString(5, clip(masked.getDescription()));
            psInsert.setInt(6, masked.getChannelId());
            psInsert.setLong(7, masked.getFrameId());
            psInsert.setString(8, clip(masked.getEvidence()));
            psInsert.setInt(9, masked.getCwe());
            psInsert.setInt(10, masked.getWascId());
            psInsert.setInt(11, Math.max(1, masked.getCount()));
            psInsert.setString(12, hashKey(dedupeKey));
            psInsert.setString(13, clip(masked.getUri()));
            psInsert.setString(14, clip(masked.getAttack()));
            psInsert.setString(15, clip(masked.getSolution()));
            psInsert.setString(16, clip(masked.getReference()));
            String origin = masked.getOrigin();
            psInsert.setString(
                    17, origin == null || origin.length() <= 512 ? origin : origin.substring(0, 512));
            psInsert.setString(18, serializeHeaders(masked.getRequestHeaders()));
            psInsert.executeUpdate();
            rows++;
            if (rows > MAX_ROWS + PRUNE_BATCH) {
                pruneOldRows();
            }
            return true;
        } catch (SQLException e) {
            LOGGER.warn("Cannot save a finding to the session database", e);
            return false;
        }
    }

    /** Updates the stored repeat count for a finding key. */
    public synchronized boolean updateCount(String dedupeKey, int count) {
        reconnectWhenReplaced();
        if (connection == null || dedupeKey == null) {
            return false;
        }
        try (PreparedStatement ps =
                connection.prepareStatement(
                        "UPDATE "
                                + TABLE_NAME
                                + " SET repeat_count=? WHERE dedupe_key=?")) {
            ps.setInt(1, Math.max(1, count));
            ps.setString(2, hashKey(dedupeKey));
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.debug("Cannot update a finding count", e);
            return false;
        }
    }

    /** Deletes one finding by its dedupe key. */
    public synchronized boolean deleteByDedupeKey(String dedupeKey) {
        reconnectWhenReplaced();
        if (connection == null || dedupeKey == null) {
            return false;
        }
        try (PreparedStatement ps =
                connection.prepareStatement(
                        "DELETE FROM " + TABLE_NAME + " WHERE dedupe_key=?")) {
            ps.setString(1, hashKey(dedupeKey));
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            LOGGER.debug("Cannot delete a finding", e);
            return false;
        }
    }

    /**
     * Reads all saved findings in the order they were saved.
     *
     * @return the findings, or an empty list when the table is not open
     */
    public synchronized List<Finding> loadAll() {
        List<Finding> out = new ArrayList<>();
        reconnectWhenReplaced();
        if (connection == null) {
            return out;
        }
        try (Statement stmt = connection.createStatement();
                ResultSet rs =
                        stmt.executeQuery("SELECT * FROM " + TABLE_NAME + " ORDER BY finding_id")) {
            while (rs.next()) {
                out.add(readFinding(rs));
            }
        } catch (SQLException | IllegalArgumentException e) {
            LOGGER.warn("Cannot read findings from the session database", e);
        }
        return out;
    }

    /**
     * Reads at most the newest findings, in save order.
     *
     * @param maximum maximum number to load
     * @return the newest findings in save order
     */
    public synchronized List<Finding> loadLast(int maximum) {
        List<Finding> out = new ArrayList<>();
        reconnectWhenReplaced();
        if (connection == null) {
            return out;
        }
        int limit = Math.max(1, maximum);
        try (Statement stmt = connection.createStatement();
                ResultSet rs =
                        stmt.executeQuery(
                                "SELECT * FROM "
                                        + TABLE_NAME
                                        + " ORDER BY finding_id DESC LIMIT "
                                        + limit)) {
            while (rs.next()) {
                out.add(readFinding(rs));
            }
        } catch (SQLException | IllegalArgumentException e) {
            LOGGER.warn("Cannot read findings from the session database", e);
        }
        java.util.Collections.reverse(out);
        return out;
    }

    private static Finding readFinding(ResultSet rs) throws SQLException {
        int count = 1;
        try {
            count = rs.getInt("repeat_count");
        } catch (SQLException ignored) {
            // Older table without repeat_count.
        }
        Finding.Builder builder =
                Finding.builder(
                                rs.getString("check_id"),
                                Severity.valueOf(rs.getString("severity")))
                        .confidence(Confidence.valueOf(rs.getString("confidence")))
                        .title(rs.getString("title"))
                        .description(rs.getString("description"))
                        .channelId(rs.getInt("channel_id"))
                        .frameId(rs.getLong("frame_id"))
                        .evidence(rs.getString("evidence"))
                        .cwe(rs.getInt("cwe"))
                        .wascId(rs.getInt("wasc_id"))
                        .count(count);
        String uri = optionalString(rs, "uri");
        if (uri != null && !uri.isBlank()) {
            builder.uri(uri);
        }
        String attack = optionalString(rs, "attack");
        if (attack != null) {
            builder.attack(attack);
        }
        String solution = optionalString(rs, "solution");
        if (solution != null) {
            builder.solution(solution);
        }
        String reference = optionalString(rs, "reference");
        if (reference != null) {
            builder.reference(reference);
        }
        String origin = optionalString(rs, "origin");
        if (origin != null && !origin.isBlank()) {
            builder.origin(origin);
        }
        Map<String, String> headers = parseHeaders(optionalString(rs, "request_headers"));
        if (!headers.isEmpty()) {
            builder.requestHeaders(headers);
        }
        return SecretMask.maskFinding(builder.build());
    }

    private static String optionalString(ResultSet rs, String column) {
        try {
            return rs.getString(column);
        } catch (SQLException ignored) {
            return null;
        }
    }

    private static String serializeHeaders(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) {
            return null;
        }
        StringBuilder out = new StringBuilder("{");
        int i = 0;
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            if (entry.getKey() == null || entry.getValue() == null) {
                continue;
            }
            if (i++ > 0) {
                out.append(',');
            }
            out.append(JsonText.quote(entry.getKey()))
                    .append(':')
                    .append(JsonText.quote(entry.getValue()));
        }
        out.append('}');
        return out.toString();
    }

    private static Map<String, String> parseHeaders(String json) {
        Map<String, String> out = new LinkedHashMap<>();
        if (json == null || json.isBlank()) {
            return out;
        }
        try {
            JsonText.Node root = JsonText.parse(json);
            if (root.isObject()) {
                for (JsonText.Entry entry : root.getEntries()) {
                    String value = JsonText.scalarString(entry.getValue());
                    if (value != null) {
                        out.put(entry.getKey(), value);
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Ignore malformed legacy rows.
        }
        return out;
    }

    private void pruneOldRows() {
        try (Statement stmt = connection.createStatement()) {
            stmt.executeUpdate(
                    "DELETE FROM "
                            + TABLE_NAME
                            + " WHERE finding_id < (SELECT MAX(finding_id) FROM "
                            + TABLE_NAME
                            + ") - "
                            + MAX_ROWS);
            rows = MAX_ROWS;
        } catch (SQLException e) {
            LOGGER.warn("Cannot prune old findings from the session database", e);
        }
    }

    /** Deletes all saved findings. */
    public synchronized void deleteAll() {
        reconnectWhenReplaced();
        if (connection == null) {
            return;
        }
        try (Statement stmt = connection.createStatement()) {
            stmt.executeUpdate("DELETE FROM " + TABLE_NAME);
            rows = 0;
        } catch (SQLException e) {
            LOGGER.warn("Cannot delete findings from the session database", e);
        }
    }

    private static String hashKey(String key) {
        if (key == null) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                out.append(String.format("%02x", b & 0xff));
            }
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(key.hashCode());
        }
    }

    private static String clip(String text) {
        if (text != null && text.length() > MAX_TEXT) {
            return text.substring(0, MAX_TEXT);
        }
        return text;
    }
}
