package burp.core;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #2: RequestQueueManager.
 */
class RequestQueueManagerTest {

    @Test
    void enforcesMaxThreeConcurrentTasks() throws Exception {
        int totalTasks = 9;
        CountDownLatch allDone = new CountDownLatch(totalTasks);
        AtomicInteger currentActive = new AtomicInteger(0);
        AtomicInteger peakActive = new AtomicInteger(0);

        try (RequestQueueManager qm = new RequestQueueManager(3, 0, 50)) {
            for (int i = 0; i < totalTasks; i++) {
                qm.submitManual("task-" + i, () -> {
                    int now = currentActive.incrementAndGet();
                    peakActive.accumulateAndGet(now, Math::max);
                    try {
                        Thread.sleep(80);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                    } finally {
                        currentActive.decrementAndGet();
                        allDone.countDown();
                    }
                });
            }

            assertTrue(allDone.await(5, TimeUnit.SECONDS));
            assertTrue(peakActive.get() <= 3);
            assertTrue(peakActive.get() >= 2);
            assertEquals(totalTasks, qm.getStats().completed());
        }
    }

    @Test
    void debouncesAutoScanBurstToSingleLatestExecution() throws Exception {
        CountDownLatch executedLatch = new CountDownLatch(1);
        AtomicInteger executionCount = new AtomicInteger(0);
        AtomicReference<String> lastExecutedPayload = new AtomicReference<>("");

        try (RequestQueueManager qm = new RequestQueueManager(3, 500L, 50)) {
            String key = "GET http://lab.local/api/search";
            for (int i = 1; i <= 5; i++) {
                String payload = "req-" + i;
                qm.submitAutoScanDebounced(key, payload, () -> {
                    executionCount.incrementAndGet();
                    lastExecutedPayload.set(payload);
                    executedLatch.countDown();
                });
                Thread.sleep(30);
            }

            assertEquals(0, executionCount.get());
            assertTrue(executedLatch.await(2, TimeUnit.SECONDS));
            Thread.sleep(150);

            assertEquals(1, executionCount.get());
            assertEquals("req-5", lastExecutedPayload.get());
            assertEquals(4L, qm.getStats().collapsedByDebounce());
        }
    }

    @Test
    void prioritizesManualAheadOfQueuedAutoScan() throws Exception {
        CountDownLatch blockerStarted = new CountDownLatch(1);
        CountDownLatch releaseBlocker = new CountDownLatch(1);
        CountDownLatch remainingDone = new CountDownLatch(3);
        List<String> order = Collections.synchronizedList(new ArrayList<>());

        try (RequestQueueManager qm = new RequestQueueManager(1, 0, 50)) {
            qm.submitManual("blocker", () -> {
                blockerStarted.countDown();
                try {
                    releaseBlocker.await(3, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(blockerStarted.await(2, TimeUnit.SECONDS));

            qm.submitAutoScanDebounced("k1", "auto-1", () -> {
                order.add("auto-1");
                remainingDone.countDown();
            });
            qm.submitAutoScanDebounced("k2", "auto-2", () -> {
                order.add("auto-2");
                remainingDone.countDown();
            });
            qm.submitManual("manual-1", () -> {
                order.add("manual-1");
                remainingDone.countDown();
            });

            releaseBlocker.countDown();
            assertTrue(remainingDone.await(3, TimeUnit.SECONDS));

            assertEquals(List.of("manual-1", "auto-1", "auto-2"), order);
        }
    }

    @Test
    void dropsExcessAutoScanWhenQueueIsFullAndClearPendingCancelsWaiting() throws Exception {
        CountDownLatch blockerStarted = new CountDownLatch(1);
        CountDownLatch releaseBlocker = new CountDownLatch(1);

        try (RequestQueueManager qm = new RequestQueueManager(1, 0, 2)) {
            qm.submitManual("blocker", () -> {
                blockerStarted.countDown();
                try {
                    releaseBlocker.await(3, TimeUnit.SECONDS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(blockerStarted.await(2, TimeUnit.SECONDS));

            for (int i = 0; i < 4; i++) {
                qm.submitAutoScanDebounced("key-" + i, "auto-" + i, () -> {
                });
            }

            RequestQueueManager.QueueStats stats = qm.getStats();
            assertEquals(2, stats.queued());
            assertEquals(2L, stats.dropped());

            int cleared = qm.clearPending();
            assertEquals(2, cleared);
            assertEquals(0, qm.getStats().queued());

            releaseBlocker.countDown();
        }
    }
}
