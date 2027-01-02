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
package com.crimsonwall.crimsonwebsocket.active;

import com.crimsonwall.crimsonwebsocket.ui.Msg;
import java.net.URI;
import java.util.function.Predicate;
import java.util.function.Supplier;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;

/**
 * Safety control for active tests and fuzzing.
 *
 * <p>Safe mode refuses every active attack. Protected mode allows an attack only when the
 * target is in the ZAP session scope. Standard and attack modes allow the active tests.
 */
public final class SafetyGate {

    private final Supplier<Control.Mode> modeProvider;
    private final Predicate<String> scopeChecker;

    /** Creates a gate that reads the live ZAP mode and session scope. */
    public SafetyGate() {
        this(SafetyGate::currentMode, SafetyGate::isInScope);
    }

    /**
     * Creates a gate with custom providers, for tests.
     *
     * @param modeProvider returns the current ZAP mode
     * @param scopeChecker returns true when the target URL is in scope
     */
    public SafetyGate(Supplier<Control.Mode> modeProvider, Predicate<String> scopeChecker) {
        this.modeProvider =
                modeProvider == null ? () -> Control.Mode.standard : modeProvider;
        this.scopeChecker = scopeChecker == null ? url -> true : scopeChecker;
    }

    /**
     * Checks a target before an active test or fuzz run.
     *
     * @param context the target handshake
     * @throws IllegalStateException when the mode or scope refuses the target
     */
    public void check(HandshakeContext context) {
        if (context == null || context.getUri() == null) {
            return;
        }
        checkTarget(context.getUri().toString());
    }

    /**
     * Checks a target URL before an active test or fuzz run.
     *
     * @param uri target WebSocket or HTTP URI
     * @throws IllegalStateException when the mode or scope refuses the target
     */
    public void checkTarget(String uri) {
        Control.Mode mode = modeProvider.get();
        if (mode == Control.Mode.safe) {
            throw new IllegalStateException(
                    "Active WebSocket tests and fuzzing are disabled in Safe mode");
        }
        if (mode == Control.Mode.protect) {
            URI target = HandshakeCapture.toWsUri(uri);
            String httpUri =
                    target == null
                            ? String.valueOf(uri)
                            : HandshakeCapture.toHttpUri(target).toString();
            boolean inScope;
            try {
                inScope = scopeChecker.test(httpUri);
            } catch (RuntimeException e) {
                inScope = false;
            }
            if (!inScope) {
                throw new IllegalStateException(
                        "Target is out of scope in Protected mode: " + uri);
            }
        }
    }

    /**
     * Checks a send to a target with an unknown URL. The scope of such a target cannot be checked.
     *
     * @throws IllegalStateException in Safe mode and in Protected mode
     */
    public void checkUnknownTarget() {
        Control.Mode mode = modeProvider.get();
        if (mode == Control.Mode.safe || mode == Control.Mode.protect) {
            throw new IllegalStateException(Msg.get("crimsonwebsocket.safety.unknownUrl"));
        }
    }

    /** Returns true when active tests are allowed for the target. */
    public boolean isAllowed(String uri) {
        try {
            checkTarget(uri);
            return true;
        } catch (IllegalStateException e) {
            return false;
        }
    }

    /** Returns a short reason why active tests are blocked, or an empty string when allowed. */
    public String blockReason(String uri) {
        try {
            checkTarget(uri);
            return "";
        } catch (IllegalStateException e) {
            return e.getMessage() == null ? "blocked" : e.getMessage();
        }
    }

    private static Control.Mode currentMode() {
        try {
            Control control = Control.getSingleton();
            if (control != null && control.getMode() != null) {
                return control.getMode();
            }
        } catch (Throwable ignored) {
            // Headless tests do not initialize Control.
        }
        return Control.Mode.standard;
    }

    private static boolean isInScope(String url) {
        try {
            Model model = Model.getSingleton();
            if (model != null && model.getSession() != null) {
                return model.getSession().isInScope(url);
            }
        } catch (Throwable ignored) {
            // Without a session, do not block when running outside ZAP.
        }
        return true;
    }
}
