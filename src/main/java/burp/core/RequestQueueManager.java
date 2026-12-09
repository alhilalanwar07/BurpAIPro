package burp.core;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.PriorityBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Thread-safe AI Request Queue, Rate Limiter, and Auto-Scan Debouncer (Java 21).
 */
public final class RequestQueueManager implements AutoCloseable {
    public static final int DEFAULT_MAX_CONCURRENT = 3;
    public static final long DEFAULT_DEBOUNCE_MS = 500L;
    public static final int DEFAULT_MAX_QUEUE_SIZE = 50;

    public enum Priority {
        MANUAL(0),
        AUTO_SCAN(1);

        final int rank;

        Priority(int rank) {
            this.rank = rank;
        }
    }

    public record QueueStats(
            int active,
            int maxConcurrent,
            int queued,
            int maxQueueSize,
            int debouncing,
            long completed,
            long collapsedByDebounce,
            long dropped
    ) {
        public String formatSummary() {
            return String.format(
                    "Active: %d/%d | Queued: %d/%d | Debouncing: %d | Done: %d | Debounced: %d | Dropped: %d",
                    active, maxConcurrent, queued, maxQueueSize, debouncing, completed, collapsedByDebounce, dropped
            );
        }
    }

    private record DebounceEntry(long generation, ScheduledFuture<?> future) {
    }

    private static final class QueuedTask implements Comparable<QueuedTask> {
        final Priority priority;
        final long sequence;
        final String label;
        final Runnable action;

        QueuedTask(Priority priority, long sequence, String label, Runnable action) {
            this.priority = priority;
            this.sequence = sequence;
            this.label = label;
            this.action = action;
        }

        @Override
        public int compareTo(QueuedTask other) {
            int cmp = Integer.compare(this.priority.rank, other.priority.rank);
            return cmp != 0 ? cmp : Long.compare(this.sequence, other.sequence);
        }
    }

    private final int maxConcurrent;
    private final long debounceMillis;
    private final int maxQueueSize;

    private final PriorityBlockingQueue<QueuedTask> queue = new PriorityBlockingQueue<>();
    private final ConcurrentHashMap<String, DebounceEntry> pendingDebounces = new ConcurrentHashMap<>();
    private final Semaphore concurrencySlots;
    private final ScheduledExecutorService debounceScheduler;
    private final ExecutorService workerExecutor;
    private final Thread dispatcherThread;

    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final AtomicLong sequence = new AtomicLong(0);
    private final AtomicInteger activeCount = new AtomicInteger(0);
    private final AtomicLong completedCount = new AtomicLong(0);
    private final AtomicLong collapsedCount = new AtomicLong(0);
    private final AtomicLong droppedCount = new AtomicLong(0);

    private volatile Consumer<QueueStats> statsListener;
    private volatile Consumer<String> errorLogger;

    public RequestQueueManager() {
        this(DEFAULT_MAX_CONCURRENT, DEFAULT_DEBOUNCE_MS, DEFAULT_MAX_QUEUE_SIZE);
    }

    public RequestQueueManager(int maxConcurrent, long debounceMillis, int maxQueueSize) {
        if (maxConcurrent < 1) {
            throw new IllegalArgumentException("maxConcurrent harus >= 1");
        }
        if (debounceMillis < 0) {
            throw new IllegalArgumentException("debounceMillis harus >= 0");
        }
        if (maxQueueSize < 1) {
            throw new IllegalArgumentException("maxQueueSize harus >= 1");
        }

        this.maxConcurrent = maxConcurrent;
        this.debounceMillis = debounceMillis;
        this.maxQueueSize = maxQueueSize;
        this.concurrencySlots = new Semaphore(maxConcurrent);

        this.debounceScheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread t = new Thread(runnable, "BurpAI-Debounce");
            t.setDaemon(true);
            return t;
        });
        this.workerExecutor = Executors.newVirtualThreadPerTaskExecutor();
        this.dispatcherThread = Thread.ofVirtual()
                .name("BurpAI-QueueDispatcher")
                .start(this::dispatchLoop);
    }

    public void setStatsListener(Consumer<QueueStats> statsListener) {
        this.statsListener = statsListener;
        notifyStats();
    }

    public void setErrorLogger(Consumer<String> errorLogger) {
        this.errorLogger = errorLogger;
    }

    public boolean submitManual(String label, Runnable action) {
        if (closed.get() || action == null) {
            return false;
        }
        queue.offer(new QueuedTask(Priority.MANUAL, sequence.incrementAndGet(), label, action));
        notifyStats();
        return true;
    }

    public void submitAutoScanDebounced(String debounceKey, String label, Runnable action) {
        if (closed.get() || action == null) {
            return;
        }
        String key = (debounceKey == null || debounceKey.isBlank()) ? label : debounceKey;
        if (debounceMillis == 0) {
            enqueueAutoScan(label, action);
            return;
        }

        long gen = sequence.incrementAndGet();
        pendingDebounces.compute(key, (k, existing) -> {
            if (existing != null) {
                existing.future().cancel(false);
                collapsedCount.incrementAndGet();
            }
            if (closed.get()) {
                return null;
            }
            ScheduledFuture<?> future = debounceScheduler.schedule(() -> {
                boolean[] shouldEnqueue = {false};
                pendingDebounces.computeIfPresent(k, (ck, entry) -> {
                    if (entry.generation() == gen) {
                        shouldEnqueue[0] = true;
                        return null;
                    }
                    return entry;
                });
                if (shouldEnqueue[0] && !closed.get()) {
                    enqueueAutoScan(label, action);
                } else {
                    notifyStats();
                }
            }, debounceMillis, TimeUnit.MILLISECONDS);
            return new DebounceEntry(gen, future);
        });
        notifyStats();
    }

    private boolean enqueueAutoScan(String label, Runnable action) {
        if (closed.get()) {
            return false;
        }
        if (queue.size() >= maxQueueSize) {
            droppedCount.incrementAndGet();
            notifyStats();
            return false;
        }
        queue.offer(new QueuedTask(Priority.AUTO_SCAN, sequence.incrementAndGet(), label, action));
        notifyStats();
        return true;
    }

    private void dispatchLoop() {
        while (!closed.get()) {
            boolean permitAcquired = false;
            try {
                concurrencySlots.acquire();
                permitAcquired = true;

                QueuedTask task = queue.take();
                if (closed.get()) {
                    concurrencySlots.release();
                    break;
                }

                activeCount.incrementAndGet();
                notifyStats();
                permitAcquired = false;

                try {
                    workerExecutor.submit(() -> {
                        try {
                            task.action.run();
                            completedCount.incrementAndGet();
                        } catch (Throwable t) {
                            Consumer<String> logger = this.errorLogger;
                            if (logger != null) {
                                logger.accept("Worker error (" + task.label + "): " + t.getMessage());
                            }
                        } finally {
                            activeCount.decrementAndGet();
                            concurrencySlots.release();
                            notifyStats();
                        }
                    });
                } catch (Throwable submitErr) {
                    activeCount.decrementAndGet();
                    concurrencySlots.release();
                    notifyStats();
                    if (!closed.get()) {
                        Consumer<String> logger = this.errorLogger;
                        if (logger != null) {
                            logger.accept("Worker submit error: " + submitErr.getMessage());
                        }
                    }
                }
            } catch (InterruptedException ie) {
                if (permitAcquired) {
                    concurrencySlots.release();
                }
                if (closed.get()) {
                    break;
                }
                Thread.currentThread().interrupt();
                break;
            } catch (Throwable t) {
                if (permitAcquired) {
                    concurrencySlots.release();
                }
                Consumer<String> logger = this.errorLogger;
                if (logger != null) {
                    logger.accept("Queue dispatcher error: " + t.getMessage());
                }
            }
        }
    }

    public int clearPending() {
        int cleared = 0;
        for (String key : new ArrayList<>(pendingDebounces.keySet())) {
            DebounceEntry removed = pendingDebounces.remove(key);
            if (removed != null) {
                removed.future().cancel(false);
                cleared++;
            }
        }
        List<QueuedTask> drained = new ArrayList<>();
        queue.drainTo(drained);
        cleared += drained.size();
        notifyStats();
        return cleared;
    }

    public QueueStats getStats() {
        return new QueueStats(
                activeCount.get(),
                maxConcurrent,
                queue.size(),
                maxQueueSize,
                pendingDebounces.size(),
                completedCount.get(),
                collapsedCount.get(),
                droppedCount.get()
        );
    }

    private void notifyStats() {
        Consumer<QueueStats> listener = this.statsListener;
        if (listener != null) {
            try {
                listener.accept(getStats());
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        clearPending();
        debounceScheduler.shutdownNow();
        dispatcherThread.interrupt();
        workerExecutor.shutdownNow();
    }
}
