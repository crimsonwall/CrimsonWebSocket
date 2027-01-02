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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionLoader;
import org.parosproxy.paros.extension.option.OptionsParamView;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.OptionsParam;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventConsumer;
import org.zaproxy.zap.extension.websocket.ExtensionWebSocket;
import org.zaproxy.zap.extension.websocket.WebSocketChannelDTO;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;
import org.zaproxy.zap.extension.websocket.WebSocketProxy;
import org.zaproxy.zap.utils.I18N;

/** Tests the ZAP mode check for sends, and the events after an unload. */
class ModeAndUnloadTest {

    private static final int CHANNEL = 7;

    private final ExtensionWebSocket websocket = mock(ExtensionWebSocket.class);
    private final WebSocketProxy proxy = mock(WebSocketProxy.class);
    private final Control control = mock(Control.class);
    private final ExtensionCrimsonWebSocket extension = new ExtensionCrimsonWebSocket();

    // The static mocks apply to this thread only. Other tests see the usual ZAP singletons.
    private MockedStatic<Control> controls;
    private MockedStatic<Model> models;
    private I18N oldMessages;

    @BeforeEach
    void setUp() {
        ExtensionLoader loader = mock(ExtensionLoader.class);
        when(loader.getExtension(ExtensionWebSocket.class)).thenReturn(websocket);
        when(control.getExtensionLoader()).thenReturn(loader);
        // The WebSocket message class reads the messages and the locale when it loads.
        oldMessages = Constant.messages;
        Constant.messages = new I18N(Locale.ENGLISH);
        OptionsParamView view = mock(OptionsParamView.class);
        when(view.getLocale()).thenReturn("en_GB");
        OptionsParam options = mock(OptionsParam.class);
        when(options.getViewParam()).thenReturn(view);
        Model model = mock(Model.class);
        when(model.getOptionsParam()).thenReturn(options);
        controls = mockStatic(Control.class);
        controls.when(Control::getSingleton).thenReturn(control);
        models = mockStatic(Model.class);
        models.when(Model::getSingleton).thenReturn(model);
        // The DTO has no URL. The channel list is empty.
        when(proxy.getDTO()).thenReturn(new WebSocketChannelDTO());
        extension.getProxies().put(CHANNEL, proxy);
    }

    @AfterEach
    void closeMocks() {
        models.close();
        controls.close();
        Constant.messages = oldMessages;
    }

    @Test
    void unknownUrlIsRefusedInSafeAndProtectedMode() {
        for (Control.Mode mode : List.of(Control.Mode.safe, Control.Mode.protect)) {
            when(control.getMode()).thenReturn(mode);
            assertThrows(
                    IllegalStateException.class,
                    () -> extension.inject(CHANNEL, "c2s", 1, "CW-frame"),
                    mode.name());
        }
    }

    @Test
    void unknownUrlIsAllowedInStandardAndAttackMode() {
        for (Control.Mode mode : List.of(Control.Mode.standard, Control.Mode.attack)) {
            when(control.getMode()).thenReturn(mode);
            assertDoesNotThrow(() -> extension.inject(CHANNEL, "c2s", 1, "CW-frame"), mode.name());
        }
    }

    @Test
    void replayThatEndsAfterUnloadPublishesNothing() throws Exception {
        WebSocketChannelDTO channel = new WebSocketChannelDTO();
        channel.setId(CHANNEL);
        channel.setUrl("https://crimsonwall.com/CW-socket");
        channel.setStartTimestamp(1L);
        when(websocket.getChannels(any())).thenReturn(List.of(channel));
        List<Event> events = new ArrayList<>();
        EventConsumer consumer = events::add;
        ZAP.getEventBus().registerConsumer(consumer, "crimson.websocket");
        try {
            long id =
                    extension.getStore().add(CHANNEL, "c2s", 1, "CW-a", "CW-a", false, null, null)
                            .getId();
            // The first replay shows that the events arrive.
            assertTrue(extension.replay(id, ""));
            assertEquals(1, events.size());
            // The unload runs while the second replay sends its frame.
            doAnswer(
                            call -> {
                                extension.unload();
                                return null;
                            })
                    .when(proxy)
                    .sendAndNotify(any(WebSocketMessageDTO.class), any());
            assertTrue(extension.replay(id, ""));
            // The bus drops the consumer with the publisher. Thus, check the publisher itself.
            assertNull(publisher());
        } finally {
            ZAP.getEventBus().unregisterConsumer(consumer);
            CoverageEvents.close();
        }
    }

    // Reads the publisher that CoverageEvents registered. It is null when there is none.
    private static Object publisher() throws Exception {
        Field field = CoverageEvents.class.getDeclaredField("publisher");
        field.setAccessible(true);
        return field.get(null);
    }
}
