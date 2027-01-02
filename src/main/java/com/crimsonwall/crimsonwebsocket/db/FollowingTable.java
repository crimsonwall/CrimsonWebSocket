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

import java.util.function.Supplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.DatabaseServer;
import org.parosproxy.paros.db.DatabaseUnsupportedException;
import org.parosproxy.paros.db.paros.ParosAbstractTable;

/**
 * A table that connects again when ZAP has a new database server. ZAP removes all database
 * listeners when it closes a database. Each public method calls {@link #reconnectWhenReplaced}
 * first.
 */
public abstract class FollowingTable extends ParosAbstractTable {

    private static final Logger LOGGER = LogManager.getLogger(FollowingTable.class);

    /** Gives the database server that ZAP uses now. It is null until {@link #follow}. */
    private Supplier<DatabaseServer> current;

    /** The database server that the table was connected to, or tried to connect to. */
    private DatabaseServer connected;

    /** Sets how the table finds the present database server. */
    public synchronized void follow(Supplier<DatabaseServer> server) {
        current = server;
    }

    @Override
    public synchronized void databaseOpen(DatabaseServer server)
            throws DatabaseException, DatabaseUnsupportedException {
        // One try for each server. A failure must not repeat at each row.
        connected = server;
        super.databaseOpen(server);
    }

    /** Connects to the present database when it is not the one of the statements. */
    final void reconnectWhenReplaced() {
        DatabaseServer now = current == null ? null : current.get();
        if (now == null || now == connected) {
            return;
        }
        try {
            databaseOpen(now);
        } catch (DatabaseException | DatabaseUnsupportedException e) {
            LOGGER.warn("Cannot connect a table to the new session database", e);
        }
    }
}
