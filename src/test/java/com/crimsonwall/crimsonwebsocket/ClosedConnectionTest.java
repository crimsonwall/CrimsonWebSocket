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
package com.crimsonwall.crimsonwebsocket;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.sql.SQLNonTransientConnectionException;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.db.DatabaseException;

/** A closed database during a session change is not a warning. */
class ClosedConnectionTest {

    @Test
    void onlyAClosedConnectionIsExpected() {
        SQLException closed = new SQLNonTransientConnectionException("CW closed");
        assertTrue(ExtensionCrimsonWebSocket.isClosedConnection(closed));
        assertTrue(ExtensionCrimsonWebSocket.isClosedConnection(new DatabaseException(closed)));
        assertFalse(
                ExtensionCrimsonWebSocket.isClosedConnection(
                        new DatabaseException(new SQLException("CW other"))));
        assertFalse(ExtensionCrimsonWebSocket.isClosedConnection(new IllegalStateException("CW")));
    }
}
