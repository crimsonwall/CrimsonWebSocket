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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

class RegexGuardTest {

    @Test
    void catastrophicRegexStopsAtTheDeadline() {
        Pattern pattern = Pattern.compile("(a+)+$");
        String input = "a".repeat(5000) + "!";
        assertThrows(
                RegexGuard.RegexTimeoutException.class,
                () -> RegexGuard.find(pattern, input, 20));
    }

    @Test
    void normalRegexStillMatches() {
        assertTrue(RegexGuard.find(Pattern.compile("token"), "a token value", 500));
    }

    @Test
    void deeplyNestedJsonIsRejected() {
        String deep = "[".repeat(300) + "]".repeat(300);
        assertThrows(IllegalArgumentException.class, () -> JsonText.parse(deep));
    }
}
