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
package com.crimsonwall.crimsonwebsocket.ui.attack;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** Tests the payload encoding helper of the Composer panel. */
class ComposerPanelTest {

    @Test
    void textFrameUsesUtf8Bytes() {
        assertArrayEquals(
                "CW-1".getBytes(StandardCharsets.UTF_8),
                ComposerPanel.encodePayload("CW-1", 1, "hex"));
    }

    @Test
    void binaryHexDecodesBytes() {
        assertArrayEquals(
                new byte[] {0x01, (byte) 0xfe},
                ComposerPanel.encodePayload("01 fe", 2, "hex"));
    }

    @Test
    void binaryBase64DecodesBytes() {
        assertArrayEquals(
                new byte[] {0x41, 0x42},
                ComposerPanel.encodePayload("QUI=", 2, "base64"));
    }
}
