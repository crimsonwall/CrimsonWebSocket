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
package com.crimsonwall.crimsonwebsocket.scenario;

import java.util.concurrent.atomic.AtomicBoolean;

/** Cooperative pause/stop flags shared by a background scan and its engines. */
public final class ScanControl {

    /** Thrown when a scan is stopped cooperatively. */
    public static final class CancelledException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public CancelledException() {
            super("scan stopped");
        }
    }

    // All live controls. Weak keys free finished runs.
    private static final java.util.Set<ScanControl> LIVE =
            java.util.Collections.newSetFromMap(new java.util.WeakHashMap<>());

    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final AtomicBoolean paused = new AtomicBoolean();

    /** Creates a control that {@link #cancelEvery()} can stop. */
    public ScanControl() {
        synchronized (LIVE) {
            LIVE.add(this);
        }
    }

    /** Stops every live run. Use it when the mode, scope or session changes. */
    public static void cancelEvery() {
        synchronized (LIVE) {
            LIVE.forEach(ScanControl::cancel);
        }
    }

    public boolean isCancelled() {
        return cancelled.get();
    }

    public boolean isPaused() {
        return paused.get();
    }

    /** Requests a cooperative stop. */
    public void cancel() {
        cancelled.set(true);
        paused.set(false);
    }

    /** Sets or clears the pause state. */
    public void setPaused(boolean value) {
        paused.set(value);
    }

    /** Waits while paused and throws when the scan was stopped. */
    public void checkpoint() {
        while (paused.get() && !cancelled.get()) {
            try {
                Thread.sleep(50L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cancelled.set(true);
                break;
            }
        }
        if (cancelled.get() || Thread.currentThread().isInterrupted()) {
            throw new CancelledException();
        }
    }
}
