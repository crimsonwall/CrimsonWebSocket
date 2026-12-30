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

import com.crimsonwall.crimsonwebsocket.scenario.ScanControl;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Runs scenario scans in the background with status, pause and stop support. */
public final class BackgroundScanManager implements AutoCloseable {

    /** Possible states for one scan. */
    public enum Status {
        RUNNING,
        PAUSED,
        COMPLETED,
        STOPPED,
        FAILED
    }

    /** One managed scan. */
    public static final class Scan {
        private final String id;
        private final ScanControl control;
        private final long startedAt = System.currentTimeMillis();
        private volatile Status status = Status.RUNNING;
        private volatile ScenarioResult result;
        private volatile String error = "";
        private volatile long finishedAt;
        private volatile Future<?> future;

        Scan(String id) {
            this(id, new ScanControl());
        }

        Scan(String id, ScanControl control) {
            this.id = id;
            this.control = control == null ? new ScanControl() : control;
        }

        public String getId() {
            return id;
        }

        public Status getStatus() {
            return status;
        }

        public ScanControl getControl() {
            return control;
        }

        public ScenarioResult getResult() {
            return result;
        }

        public String getError() {
            return error;
        }

        public long getStartedAt() {
            return startedAt;
        }

        public long getFinishedAt() {
            return finishedAt;
        }
    }

    private static final int MAX_WORKERS = 4;
    private static final int QUEUE_CAPACITY = 64;
    private static final int MAX_RETAINED = 100;

    private final ExecutorService executor =
            new ThreadPoolExecutor(
                    MAX_WORKERS,
                    MAX_WORKERS,
                    0L,
                    TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(QUEUE_CAPACITY),
                    runnable -> {
                        Thread thread = new Thread(runnable, "crimson-background-scan");
                        thread.setDaemon(true);
                        return thread;
                    },
                    new ThreadPoolExecutor.AbortPolicy());
    private final AtomicInteger ids = new AtomicInteger();
    private final Map<String, Scan> scans = new ConcurrentHashMap<>();

    /** Starts one scan and returns its id. */
    public synchronized String start(String name, ScanControl control, Callable<ScenarioResult> task) {
        String id = "scan-" + ids.incrementAndGet();
        Scan scan = new Scan(id, control);
        scans.put(id, scan);
        pruneRetention();
        try {
            scan.future =
                    executor.submit(
                            () -> {
                                try {
                                    if (scan.control.isPaused()) {
                                        scan.status = Status.PAUSED;
                                    }
                                    ScenarioResult value = task.call();
                                    scan.result = value;
                                    if (scan.control.isCancelled()) {
                                        scan.status = Status.STOPPED;
                                    } else {
                                        scan.status = Status.COMPLETED;
                                    }
                                } catch (ScanControl.CancelledException e) {
                                    scan.status = Status.STOPPED;
                                } catch (Exception e) {
                                    if (scan.control.isCancelled()
                                            || e instanceof InterruptedException
                                            || Thread.currentThread().isInterrupted()) {
                                        scan.status = Status.STOPPED;
                                    } else {
                                        scan.error =
                                                e.getMessage() == null
                                                        ? e.toString()
                                                        : e.getMessage();
                                        scan.status = Status.FAILED;
                                    }
                                } finally {
                                    scan.finishedAt = System.currentTimeMillis();
                                    pruneRetention();
                                }
                            });
        } catch (RejectedExecutionException e) {
            scan.error = "background scan queue is full";
            scan.status = Status.FAILED;
            scan.finishedAt = System.currentTimeMillis();
        }
        return id;
    }

    /** Starts a scan with a newly created control owned by the manager. */
    public String start(String name, Callable<ScenarioResult> task) {
        return start(name, new ScanControl(), task);
    }

    private void pruneRetention() {
        if (scans.size() <= MAX_RETAINED) {
            return;
        }
        List<Scan> finished = new ArrayList<>();
        for (Scan scan : scans.values()) {
            Status status = scan.status;
            if (status == Status.COMPLETED
                    || status == Status.STOPPED
                    || status == Status.FAILED) {
                finished.add(scan);
            }
        }
        finished.sort(Comparator.comparingLong(scan -> scan.finishedAt));
        int remove = Math.max(0, scans.size() - MAX_RETAINED);
        for (int i = 0; i < Math.min(remove, finished.size()); i++) {
            scans.remove(finished.get(i).id);
        }
    }

    public Scan get(String id) {
        return id == null ? null : scans.get(id);
    }

    public List<Scan> list() {
        List<Scan> out = new ArrayList<>(scans.values());
        out.sort(Comparator.comparingLong(scan -> scan.startedAt));
        return out;
    }

    /** Stops a scan. */
    public boolean stop(String id) {
        Scan scan = get(id);
        if (scan == null) {
            return false;
        }
        scan.control.cancel();
        Future<?> future = scan.future;
        if (future != null) {
            future.cancel(true);
        }
        if (scan.status == Status.RUNNING || scan.status == Status.PAUSED) {
            scan.status = Status.STOPPED;
            scan.finishedAt = System.currentTimeMillis();
        }
        return true;
    }

    /** Pauses or resumes a scan. */
    public boolean pause(String id, boolean paused) {
        Scan scan = get(id);
        if (scan == null) {
            return false;
        }
        scan.control.setPaused(paused);
        if (scan.status == Status.RUNNING && paused) {
            scan.status = Status.PAUSED;
        } else if (scan.status == Status.PAUSED && !paused) {
            scan.status = Status.RUNNING;
        }
        return true;
    }

    /** Returns a map view for the API. */
    public Map<String, String> toMap(Scan scan) {
        Map<String, String> out = new LinkedHashMap<>();
        if (scan == null) {
            return out;
        }
        out.put("scanId", scan.getId());
        out.put("status", scan.getStatus().name());
        out.put("startedAt", String.valueOf(scan.getStartedAt()));
        out.put("finishedAt", String.valueOf(scan.getFinishedAt()));
        out.put("error", scan.getError());
        return out;
    }

    /** Cancels every scan that is still running or paused. */
    public int cancelAll() {
        int cancelled = 0;
        for (Scan scan : scans.values()) {
            if (scan.status == Status.RUNNING || scan.status == Status.PAUSED) {
                scan.control.cancel();
                Future<?> future = scan.future;
                if (future != null) {
                    future.cancel(true);
                }
                scan.status = Status.STOPPED;
                scan.finishedAt = System.currentTimeMillis();
                cancelled++;
            }
        }
        return cancelled;
    }

    @Override
    public void close() {
        cancelAll();
        executor.shutdownNow();
    }
}
