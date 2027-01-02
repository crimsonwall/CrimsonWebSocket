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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.FrameRecord;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import com.crimsonwall.crimsonwebsocket.model.Severity;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.db.paros.ParosDatabase;
import org.parosproxy.paros.extension.option.DatabaseParam;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * Does to the tables what ZAP 2.17.1 does at a session change. A close removes all database
 * listeners. ZAP tells the extension of the add-on about a save, but not about a snapshot, and
 * this extension does not listen for it.
 */
class TableSessionTest {

    /** Connects a table in the same way as the analysis feature does. */
    private static void connect(ParosDatabase db, TableFrame frames, TableFinding findings) {
        db.addDatabaseListener(frames);
        db.addDatabaseListener(findings);
        frames.follow(db::getDatabaseServer);
        findings.follow(db::getDatabaseServer);
    }

    @Test
    void aSavedSessionOpensAgain(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableFrame frames = new TableFrame();
        TableFinding findings = new TableFinding();
        frames.databaseOpen(db.getDatabaseServer());
        findings.databaseOpen(db.getDatabaseServer());
        db.close(false, false);
        db.open(name(dir, "crimson-first"));
        // This threw "object name already exists".
        frames.databaseOpen(db.getDatabaseServer());
        findings.databaseOpen(db.getDatabaseServer());
        db.close(false, false);
    }

    @Test
    void rowsAreSavedWhenTheTableWasAddedAfterTheOpen(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableFrame frames = new TableFrame();
        TableFinding findings = new TableFinding();
        // ZAP opens the database before it calls hook.
        connect(db, frames, findings);
        assertSaves(frames, findings, 1);
        db.close(false, false);
    }

    @Test
    void rowsAreSavedAfterSaveAs(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableFrame frames = new TableFrame();
        TableFinding findings = new TableFinding();
        connect(db, frames, findings);
        db.close(false, false);
        copy(dir, "crimson-first", "crimson-second");
        db.open(name(dir, "crimson-second"));
        assertSaves(frames, findings, 1);
        // A later open of the file shows the rows.
        db.close(false, false);
        db.open(name(dir, "crimson-second"));
        assertEquals(1, frames.loadAll().size());
        assertEquals(1, findings.loadAll().size());
        db.close(false, false);
    }

    @Test
    void rowsAreSavedAfterASnapshot(@TempDir Path dir) throws Exception {
        ParosDatabase db = newSession(dir);
        TableFrame frames = new TableFrame();
        TableFinding findings = new TableFinding();
        connect(db, frames, findings);
        assertSaves(frames, findings, 1);
        db.close(false, false);
        copy(dir, "crimson-first", "crimson-snapshot");
        db.open(name(dir, "crimson-first"));
        assertSaves(frames, findings, 2);
        db.close(false, false);
    }

    /** Writes one row to each table and checks the number of rows. */
    private static void assertSaves(TableFrame frames, TableFinding findings, int rows) {
        assertTrue(
                frames.insert(new FrameRecord(rows, 1, "c2s", 1, 0L, 2, "CW", "CW", false, null)),
                "The frame is not saved");
        assertTrue(
                findings.insert(
                        Finding.builder("crimson-check", Severity.LOW)
                                .title("CW-" + rows)
                                .evidence("CW-" + rows)
                                .build()),
                "The finding is not saved");
        assertEquals(rows, frames.loadAll().size());
        assertEquals(rows, findings.loadAll().size());
    }

    private static String name(Path dir, String session) {
        return dir.resolve(session + ".session").toString();
    }

    /** Opens a new session database, as ZAP does: from its empty database script. */
    private static ParosDatabase newSession(Path dir) throws Exception {
        Constant.setZapHome(dir.resolve("home").toString());
        DatabaseParam options = new DatabaseParam();
        options.load(new ZapXmlConfiguration());
        ParosDatabase db = new ParosDatabase();
        db.setDatabaseOptions(options);
        try (InputStream script =
                Constant.class.getResourceAsStream("/org/zaproxy/zap/resources/zapdb.script")) {
            Files.copy(script, dir.resolve("crimson-first.session.script"));
        }
        db.open(name(dir, "crimson-first"));
        return db;
    }

    /** Copies the database files to a new name, as ZAP does at Save as and Snapshot. */
    private static void copy(Path dir, String from, String to) throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : files.toList()) {
                String name = file.getFileName().toString();
                if (name.startsWith(from + ".session")) {
                    Files.copy(file, dir.resolve(name.replace(from, to)));
                }
            }
        }
    }
}
