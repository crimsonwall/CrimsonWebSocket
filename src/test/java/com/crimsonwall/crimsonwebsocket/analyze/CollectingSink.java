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

import com.crimsonwall.crimsonwebsocket.core.FindingSink;
import com.crimsonwall.crimsonwebsocket.model.Finding;
import java.util.ArrayList;
import java.util.List;

/** Test sink. It keeps each finding in a list. */
final class CollectingSink implements FindingSink {

    final List<Finding> findings = new ArrayList<>();

    @Override
    public void add(Finding finding) {
        findings.add(finding);
    }

    long countFor(String checkId) {
        return findings.stream().filter(f -> f.getCheckId().equals(checkId)).count();
    }
}
