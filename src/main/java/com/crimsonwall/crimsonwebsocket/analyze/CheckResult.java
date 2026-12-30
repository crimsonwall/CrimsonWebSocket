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

import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.util.List;

/** The outcome of one check run. Immutable. */
public final class CheckResult {

    /** The check found nothing. */
    public static final String PASS = "PASS";

    /** The check found a problem. */
    public static final String FAIL = "FAIL";

    /** The check found only information. */
    public static final String OBSERVE = "OBSERVE";

    /** The engine did not run the check, for example an unknown kind. */
    public static final String SKIP = "SKIP";

    /** The check failed to run, for example a bad pattern. */
    public static final String ERROR = "ERROR";

    private final String id;
    private final String kind;
    private final String status;
    private final String detail;
    private final List<Finding> findings;

    /**
     * Creates a result.
     *
     * @param id check id
     * @param kind check kind
     * @param status one of the status constants
     * @param detail short text for the reader
     * @param findings the findings of this check
     */
    public CheckResult(
            String id, String kind, String status, String detail, List<Finding> findings) {
        this.id = id;
        this.kind = kind;
        this.status = status;
        this.detail = detail;
        this.findings = List.copyOf(findings);
    }

    public String getId() {
        return id;
    }

    public String getKind() {
        return kind;
    }

    public String getStatus() {
        return status;
    }

    public String getDetail() {
        return detail;
    }

    public List<Finding> getFindings() {
        return findings;
    }

    /** Returns the number of findings. */
    public int getCount() {
        return findings.size();
    }
}
