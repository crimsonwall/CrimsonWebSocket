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

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import javax.swing.JPanel;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.zaproxy.zap.extension.websocket.WebSocketMessage;
import org.zaproxy.zap.extension.websocket.WebSocketMessageDTO;

/**
 * Bridges the pure Crimson mutation processor to ZAP's WebSocket Fuzzer using dynamic proxies.
 *
 * <p>WebSocket add-on 38 marks {@code org.zaproxy.zap.extension.websocket.fuzz} as restricted,
 * so another add-on cannot link directly against those interfaces. The WebSocket Fuzzer
 * extension's own class loader can load them; this adapter obtains that loader and creates
 * proxies implementing the restricted interfaces without any compile-time reference to them.
 */
public final class RestrictedFuzzerAdapter {

    private static final Logger LOGGER = LogManager.getLogger(RestrictedFuzzerAdapter.class);
    private static final String FUZZER_EXTENSION =
            "org.zaproxy.zap.extension.websocket.fuzz.ExtensionWebSocketFuzzer";
    private static final String HANDLER_IFACE =
            "org.zaproxy.zap.extension.websocket.fuzz.WebSocketFuzzerMessageProcessorUIHandler";
    private static final String UI_IFACE =
            "org.zaproxy.zap.extension.websocket.fuzz.WebSocketFuzzerMessageProcessorUI";
    private static final String PANEL_IFACE =
            "org.zaproxy.zap.extension.websocket.fuzz.WebSocketFuzzerMessageProcessorUIPanel";
    private static final String PROCESSOR_IFACE =
            "org.zaproxy.zap.extension.websocket.fuzz.WebSocketFuzzerMessageProcessor";

    private final Extension fuzzer;
    private final ClassLoader loader;
    private final Class<?> handlerInterface;
    private final Class<?> uiInterface;
    private final Class<?> panelInterface;
    private final Class<?> processorInterface;
    private final Method addMethod;
    private final Method removeMethod;
    private final Object handlerProxy;

    private RestrictedFuzzerAdapter(
            Extension fuzzer,
            ClassLoader loader,
            Class<?> handlerInterface,
            Class<?> uiInterface,
            Class<?> panelInterface,
            Class<?> processorInterface)
            throws ReflectiveOperationException {
        this.fuzzer = fuzzer;
        this.loader = loader;
        this.handlerInterface = handlerInterface;
        this.uiInterface = uiInterface;
        this.panelInterface = panelInterface;
        this.processorInterface = processorInterface;
        this.addMethod =
                fuzzer.getClass()
                        .getMethod("addFuzzerMessageProcessorUIHandler", handlerInterface);
        this.removeMethod =
                fuzzer.getClass()
                        .getMethod("removeFuzzerMessageProcessorUIHandler", handlerInterface);
        this.handlerProxy = createHandlerProxy();
    }

    /**
     * Attaches the Crimson processor handler to the running WebSocket Fuzzer extension.
     *
     * @return adapter, or null when the fuzzer is not available
     */
    public static RestrictedFuzzerAdapter attach() {
        try {
            Control control = Control.getSingleton();
            if (control == null || control.getExtensionLoader() == null) {
                return null;
            }
            Extension extension =
                    control.getExtensionLoader().getExtensionByClassName(FUZZER_EXTENSION);
            if (extension == null) {
                return null;
            }
            ClassLoader loader = extension.getClass().getClassLoader();
            Class<?> handlerIface = Class.forName(HANDLER_IFACE, true, loader);
            Class<?> uiIface = Class.forName(UI_IFACE, true, loader);
            Class<?> panelIface = Class.forName(PANEL_IFACE, true, loader);
            Class<?> processorIface = Class.forName(PROCESSOR_IFACE, true, loader);
            RestrictedFuzzerAdapter adapter =
                    new RestrictedFuzzerAdapter(
                            extension, loader, handlerIface, uiIface, panelIface, processorIface);
            adapter.addMethod.invoke(extension, adapter.handlerProxy);
            LOGGER.info("Registered Crimson WebSocket WebSocket Fuzzer processor");
            return adapter;
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            LOGGER.debug("WebSocket Fuzzer integration is not available", e);
            return null;
        }
    }

    /** Removes the processor handler from the WebSocket Fuzzer. */
    public void detach() {
        try {
            removeMethod.invoke(fuzzer, handlerProxy);
        } catch (ReflectiveOperationException | RuntimeException e) {
            LOGGER.debug("Cannot remove WebSocket Fuzzer processor", e);
        }
    }

    private Object createHandlerProxy() {
        InvocationHandler handler =
                (proxy, method, args) -> {
                    String name = method.getName();
                    switch (name) {
                        case "isEnabled":
                            return args != null
                                    && args.length > 0
                                    && args[0] instanceof WebSocketMessageDTO dto
                                    && new CrimsonFuzzerMessageProcessorUIHandler().isEnabled(dto);
                        case "getMessageType":
                            return WebSocketMessageDTO.class;
                        case "getFuzzerMessageProcessorType":
                            return processorInterface;
                        case "getFuzzerMessageProcessorUIType":
                            // The fuzzer compares this with the class of the UI object.
                            return createUiProxy(null).getClass();
                        case "getName":
                            return new CrimsonFuzzerMessageProcessorUIHandler().getName();
                        case "createPanel":
                            return createPanelProxy();
                        case "isDefault":
                            return false;
                        case "createDefault":
                            return createUiProxy(
                                    new CrimsonFuzzerMessageProcessorUIHandler().createDefault());
                        case "equals":
                            return proxy == (args == null ? null : args[0]);
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "CrimsonWebSocketFuzzerHandler";
                        default:
                            return defaultValue(method.getReturnType());
                    }
                };
        return Proxy.newProxyInstance(loader, new Class<?>[] {handlerInterface}, handler);
    }

    private Object createUiProxy(CrimsonFuzzerMessageProcessorUI ui) {
        CrimsonFuzzerMessageProcessorUI model =
                ui == null ? new CrimsonFuzzerMessageProcessorUI(null) : ui;
        InvocationHandler handler = new UiHandler(model);
        return Proxy.newProxyInstance(loader, new Class<?>[] {uiInterface}, handler);
    }

    private final class UiHandler implements InvocationHandler, UiState {
        private final CrimsonFuzzerMessageProcessorUI model;

        UiHandler(CrimsonFuzzerMessageProcessorUI model) {
            this.model = model;
        }

        @Override
        public CrimsonFuzzerMessageProcessorUI model() {
            return model;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            String name = method.getName();
            switch (name) {
                case "isMutable":
                    return model.isMutable();
                case "getName":
                    return model.getName();
                case "getDescription":
                    return model.getDescription();
                case "getFuzzerMessageProcessor":
                    return createProcessorProxy(model.getFuzzerMessageProcessor());
                case "copy":
                    return createUiProxy(model.copy());
                case "equals":
                    return proxy == (args == null ? null : args[0]);
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "toString":
                    return "CrimsonWebSocketFuzzerUI";
                default:
                    return defaultValue(method.getReturnType());
            }
        }
    }

    private Object createProcessorProxy(CrimsonFuzzerMessageProcessor processor) {
        CrimsonFuzzerMessageProcessor model =
                processor == null ? new CrimsonFuzzerMessageProcessor() : processor;
        InvocationHandler handler =
                (proxy, method, args) -> {
                    String name = method.getName();
                    switch (name) {
                        case "getName":
                            return model.getName();
                        case "processMessage":
                            if (args == null || args.length < 2) {
                                return null;
                            }
                            return model.processMessage((WebSocketMessageDTO) args[1]);
                        case "equals":
                            return proxy == (args == null ? null : args[0]);
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "CrimsonWebSocketFuzzerProcessor";
                        default:
                            return defaultValue(method.getReturnType());
                    }
                };
        return Proxy.newProxyInstance(loader, new Class<?>[] {processorInterface}, handler);
    }

    private Object createPanelProxy() {
        CrimsonFuzzerMessageProcessorUIPanel panel = new CrimsonFuzzerMessageProcessorUIPanel();
        InvocationHandler handler =
                (proxy, method, args) -> {
                    String name = method.getName();
                    switch (name) {
                        case "init":
                            return null;
                        case "getComponent":
                            return panel.getComponent();
                        case "setFuzzerMessageProcessorUI":
                            if (args != null
                                    && args.length > 0
                                    && args[0] != null
                                    && Proxy.isProxyClass(args[0].getClass())
                                    && Proxy.getInvocationHandler(args[0]) instanceof UiState state) {
                                panel.setFuzzerMessageProcessorUI(state.model());
                            }
                            return null;
                        case "getFuzzerMessageProcessorUI":
                            return createUiProxy(panel.getFuzzerMessageProcessorUI());
                        case "validate":
                            return panel.validate();
                        case "clear":
                            panel.clear();
                            return null;
                        case "getHelpTarget":
                            return panel.getHelpTarget();
                        case "equals":
                            return proxy == (args == null ? null : args[0]);
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "CrimsonWebSocketFuzzerPanel";
                        default:
                            return defaultValue(method.getReturnType());
                    }
                };
        return Proxy.newProxyInstance(loader, new Class<?>[] {panelInterface}, handler);
    }

    /** Invocation handler marker that carries the pure UI model for panel state transfer. */
    private interface UiState {
        CrimsonFuzzerMessageProcessorUI model();
    }

    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) {
            return false;
        }
        if (type == byte.class) {
            return (byte) 0;
        }
        if (type == short.class) {
            return (short) 0;
        }
        if (type == int.class) {
            return 0;
        }
        if (type == long.class) {
            return 0L;
        }
        if (type == float.class) {
            return 0f;
        }
        if (type == double.class) {
            return 0d;
        }
        if (type == char.class) {
            return '\0';
        }
        return null;
    }
}
