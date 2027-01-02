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

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.DbUtils;

/**
 * Session database table for captured frames.
 *
 * <p>The table follows the ZAP session life cycle. ZAP calls {@code reconnect} when a session
 * opens. Every method returns a safe value when no connection exists.
 */
public class TableFrame extends FollowingTable {

    private static final Logger LOGGER = LogManager.getLogger(TableFrame.class);

    // Use upper case. DbUtils.hasTable compares the case, and HSQLDB saves names in upper case.
    static final String TABLE_NAME = "CRIMSONWEBSOCKET_FRAMES";

    /** Largest text payload that the table keeps, in characters. */
    static final int MAX_TEXT = 512_000;

    /** Largest raw payload that the table keeps, in bytes. */
    static final int MAX_RAW = 10_000_000;

    /** Largest number of frame rows kept in one session database. */
    static final int MAX_ROWS = 200_000;

    /** Number of extra rows allowed before old rows are removed in one batch. */
    static final int PRUNE_BATCH = 5000;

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
                                    + " (row_id IDENTITY PRIMARY KEY, "
                                    + "frame_id BIGINT NOT NULL, "
                                    + "channel_id INTEGER NOT NULL, "
                                    + "direction VARCHAR(8) NOT NULL, "
                                    + "opcode INTEGER NOT NULL, "
                                    + "ts BIGINT NOT NULL, "
                                    + "length INTEGER NOT NULL, "
                                    + "payload CLOB, "
                                    + "forwarded CLOB, "
                                    + "mutated BOOLEAN NOT NULL, "
                                    + "error VARCHAR(256), "
                                    + "raw_payload BLOB)");
                }
            }
            psInsert =
                    conn.prepareStatement(
                            "INSERT INTO "
                                    + TABLE_NAME
                                    + " (frame_id, channel_id, direction, opcode, ts, length, "
                                    + "payload, forwarded, mutated, error, raw_payload) "
                                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
            try (Statement stmt = conn.createStatement();
                    ResultSet rs =
                            stmt.executeQuery("SELECT COUNT(*) FROM " + TABLE_NAME)) {
                rows = rs.next() ? rs.getLong(1) : 0L;
            }
        } catch (SQLException e) {
            throw new DatabaseException(e);
        }
    }

    private void closeStatement() {
        if (psInsert != null) {
            try {
                psInsert.close();
            } catch (SQLException e) {
                LOGGER.debug("Cannot close the frame insert statement", e);
            }
            psInsert = null;
        }
    }

    /**
     * Saves one frame.
     *
     * @param record the frame to save
     * @return true when the row was written
     */
    public synchronized boolean insert(FrameRecord record) {
        reconnectWhenReplaced();
        if (psInsert == null) {
            return false;
        }
        try {
            psInsert.setLong(1, record.getId());
            psInsert.setInt(2, record.getChannelId());
            psInsert.setString(3, record.getDirection());
            psInsert.setInt(4, record.getOpcode());
            psInsert.setLong(5, record.getTimestamp());
            psInsert.setInt(6, record.getLength());
            psInsert.setString(7, clip(record.getPayload()));
            psInsert.setString(8, clip(record.getForwarded()));
            psInsert.setBoolean(9, record.isMutated());
            String error = record.getError();
            psInsert.setString(10, error != null && error.length() > 256 ? error.substring(0, 256) : error);
            byte[] raw = record.getRawPayload();
            if (raw != null && raw.length <= MAX_RAW) {
                psInsert.setBytes(11, raw);
            } else {
                psInsert.setNull(11, java.sql.Types.BLOB);
            }
            psInsert.executeUpdate();
            rows++;
            if (rows > MAX_ROWS + PRUNE_BATCH) {
                pruneOldRows();
            }
            return true;
        } catch (SQLException e) {
            LOGGER.warn("Cannot save a frame to the session database", e);
            return false;
        }
    }

    /**
     * Reads all saved frames in capture order.
     *
     * @return the frames, or an empty list when the table is not open
     */
    public synchronized List<FrameRecord> loadAll() {
        List<FrameRecord> out = new ArrayList<>();
        reconnectWhenReplaced();
        if (connection == null) {
            return out;
        }
        try (Statement stmt = connection.createStatement();
                ResultSet rs =
                        stmt.executeQuery("SELECT * FROM " + TABLE_NAME + " ORDER BY row_id")) {
            while (rs.next()) {
                out.add(
                        new FrameRecord(
                                rs.getLong("frame_id"),
                                rs.getInt("channel_id"),
                                rs.getString("direction"),
                                rs.getInt("opcode"),
                                rs.getLong("ts"),
                                rs.getInt("length"),
                                rs.getString("payload"),
                                rs.getString("forwarded"),
                                rs.getBoolean("mutated"),
                                rs.getString("error"),
                                rs.getBytes("raw_payload")));
            }
        } catch (SQLException e) {
            LOGGER.warn("Cannot read frames from the session database", e);
        }
        return out;
    }

    private void pruneOldRows() {
        try (Statement stmt = connection.createStatement()) {
            stmt.executeUpdate(
                    "DELETE FROM "
                            + TABLE_NAME
                            + " WHERE row_id < (SELECT MAX(row_id) FROM "
                            + TABLE_NAME
                            + ") - "
                            + MAX_ROWS);
            rows = MAX_ROWS;
        } catch (SQLException e) {
            LOGGER.warn("Cannot prune old frames from the session database", e);
        }
    }

    /**
     * Reads the newest saved frames in capture order.
     *
     * @param maximum maximum number of frames to read
     * @return the newest frames in capture order
     */
    public synchronized List<FrameRecord> loadLast(int maximum) {
        return loadNewest(maximum, Long.MAX_VALUE);
    }

    /**
     * Reads the newest saved frames in capture order within a row and byte budget.
     *
     * @param maximum maximum number of frames to read
     * @param maxBytes approximate payload byte budget; below one means no byte limit
     * @return the newest frames in capture order
     */
    public synchronized List<FrameRecord> loadNewest(int maximum, long maxBytes) {
        List<FrameRecord> out = new ArrayList<>();
        reconnectWhenReplaced();
        if (connection == null) {
            return out;
        }
        int limit = Math.max(1, maximum);
        long used = 0L;
        try (Statement stmt = connection.createStatement();
                ResultSet rs =
                        stmt.executeQuery(
                                "SELECT * FROM "
                                        + TABLE_NAME
                                        + " ORDER BY row_id DESC LIMIT "
                                        + limit)) {
            while (rs.next()) {
                FrameRecord record =
                        new FrameRecord(
                                rs.getLong("frame_id"),
                                rs.getInt("channel_id"),
                                rs.getString("direction"),
                                rs.getInt("opcode"),
                                rs.getLong("ts"),
                                rs.getInt("length"),
                                rs.getString("payload"),
                                rs.getString("forwarded"),
                                rs.getBoolean("mutated"),
                                rs.getString("error"),
                                rs.getBytes("raw_payload"));
                long size = frameBytes(record);
                if (!out.isEmpty() && maxBytes > 0 && used + size > maxBytes) {
                    break;
                }
                out.add(record);
                used += size;
            }
        } catch (SQLException e) {
            LOGGER.warn("Cannot read frames from the session database", e);
        }
        java.util.Collections.reverse(out);
        return out;
    }

    private static long frameBytes(FrameRecord record) {
        long size = 64L;
        if (record.getPayload() != null) {
            size += record.getPayload().length() * 2L;
        }
        if (record.getForwarded() != null) {
            size += record.getForwarded().length() * 2L;
        }
        if (record.getRawPayload() != null) {
            size += record.getRawPayload().length;
        }
        return size;
    }

    /** Deletes all saved frames. */
    public synchronized void deleteAll() {
        reconnectWhenReplaced();
        if (connection == null) {
            return;
        }
        try (Statement stmt = connection.createStatement()) {
            stmt.executeUpdate("DELETE FROM " + TABLE_NAME);
            rows = 0;
        } catch (SQLException e) {
            LOGGER.warn("Cannot delete frames from the session database", e);
        }
    }

    private static String clip(String text) {
        if (text != null && text.length() > MAX_TEXT) {
            return text.substring(0, MAX_TEXT);
        }
        return text;
    }
}
