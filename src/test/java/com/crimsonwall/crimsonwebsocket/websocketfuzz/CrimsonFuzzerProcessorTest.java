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
package com.crimsonwall.crimsonwebsocket.websocketfuzz;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwebsocket.mutation.MutationMode;
import org.junit.jupiter.api.Test;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;

class CrimsonFuzzerProcessorTest {

    @Test
    void processorMutatesJsonMessageForZapFuzzer() throws Exception {
        WebSocketMessageDTO message = new WebSocketMessageDTO();
        message.setOpcode(WebSocketMessage.OPCODE_TEXT);
        message.setOutgoing(true);
        message.setPayload("{\"id\":1,\"q\":\"base\"}");
        CrimsonFuzzerMessageProcessor processor =
                new CrimsonFuzzerMessageProcessor(MutationMode.TYPE_CONFUSION, "q");
        WebSocketMessageDTO result = processor.processMessage(message);
        assertEquals("{\"id\":1,\"q\":12345}", result.getPayload());
        assertEquals("Crimson WebSocket mutation (Type confusion)", processor.getName());
    }

    @Test
    void handlerAndPanelExposeDefaultConfiguration() {
        CrimsonFuzzerMessageProcessorUIHandler handler =
                new CrimsonFuzzerMessageProcessorUIHandler();
        assertTrue(handler.isEnabled(new WebSocketMessageDTO()));
        assertEquals("Crimson WebSocket mutation", handler.getName());
        assertFalse(handler.isDefault());
        assertNotNull(handler.createDefault());
        CrimsonFuzzerMessageProcessorUIPanel panel = handler.createPanel();
        assertNotNull(panel.getComponent());
        CrimsonFuzzerMessageProcessorUI ui = panel.getFuzzerMessageProcessorUI();
        assertEquals(MutationMode.TYPE_CONFUSION, ui.getFuzzerMessageProcessor().getMode());
        assertTrue(ui.isMutable());
        assertNotNull(ui.copy());
    }
}
