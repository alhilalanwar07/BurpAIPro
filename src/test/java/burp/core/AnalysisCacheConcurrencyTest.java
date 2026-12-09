package burp.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 concurrency, TTL, single-flight, and eviction tests for AnalysisCache (§1.2 v2.1.1).
 */
class AnalysisCacheConcurrencyTest {

    private static final class MutableClock extends Clock {
        private final AtomicLong millis;

        MutableClock(long initialMillis) {
            this.millis = new AtomicLong(initialMillis);
        }

        void advanceMillis(long delta) {
            millis.addAndGet(delta);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis.get());
        }

        @Override
        public long millis() {
            return millis.get();
        }
    }

    @Test
    void fiftyThreadsSameKeyInvokeLoaderExactlyOnceViaSingleFlight() throws Exception {
        int threads = 50;
        AtomicInteger loaderCalls = new AtomicInteger(0);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch go = new CountDownLatch(1);

        try (AnalysisCache<String> cache = new AnalysisCache<>(v -> v != null && !v.startsWith("ERR"));
             ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {

            List<Future<AnalysisCache.LookupResult<String>>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    go.await(3, TimeUnit.SECONDS);
                    return cache.getOrCompute("same-key", "/api/profile", () -> {
                        loaderCalls.incrementAndGet();
                        try {
                            Thread.sleep(150);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                        return "OK-RESULT";
                    }, 5_000L);
                }));
            }

            assertTrue(ready.await(3, TimeUnit.SECONDS));
            go.countDown();

            for (Future<AnalysisCache.LookupResult<String>> f : futures) {
                assertEquals("OK-RESULT", f.get(5, TimeUnit.SECONDS).value());
            }

            assertEquals(1, loaderCalls.get(), "50 thread untuk key yang sama hanya boleh memanggil loader tepat 1 kali");
            assertEquals(49L, cache.getStats().inFlightCoalesced());
            assertEquals(0, cache.getStats().inFlightCount());
        }
    }

    @Test
    void slowLoaderExceedingWaiterTimeoutThrowsTimeoutWithoutPoisoningLoader() throws Exception {
        CountDownLatch loaderStarted = new CountDownLatch(1);
        CountDownLatch allowLoaderFinish = new CountDownLatch(1);

        try (AnalysisCache<String> cache = new AnalysisCache<>(v -> v != null);
             ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {

            Future<AnalysisCache.LookupResult<String>> primary = pool.submit(() ->
                    cache.getOrCompute("slow-key", "/api/slow", () -> {
                        loaderStarted.countDown();
                        try {
                            allowLoaderFinish.await(5, TimeUnit.SECONDS);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                        return "FINAL-OK";
                    }, 5_000L)
            );

            assertTrue(loaderStarted.await(2, TimeUnit.SECONDS));

            // Waiter dengan timeout singkat (80ms) harus menerima TimeoutException
            CompletionException ex = assertThrows(CompletionException.class, () ->
                    cache.getOrCompute("slow-key", "/api/slow", () -> "SHOULD-NOT-RUN", 80L)
            );
            assertInstanceOf(TimeoutException.class, ex.getCause());

            // Loader utama TIDAK boleh ikut rusak/dibatalkan oleh timeout waiter
            allowLoaderFinish.countDown();
            assertEquals("FINAL-OK", primary.get(3, TimeUnit.SECONDS).value());
            assertEquals("FINAL-OK", cache.get("slow-key"));
        }
    }

    @Test
    void failedResultsAreNeverCached() {
        AtomicInteger calls = new AtomicInteger(0);
        try (AnalysisCache<String> cache = new AnalysisCache<>(v -> v != null && !v.startsWith("ERROR"))) {
            var r1 = cache.getOrCompute("err-key", "/api/test", () -> {
                calls.incrementAndGet();
                return "ERROR-503";
            }, 2_000L);
            assertEquals("ERROR-503", r1.value());
            assertNull(cache.get("err-key"), "Hasil error tidak boleh masuk cache");

            var r2 = cache.getOrCompute("err-key", "/api/test", () -> {
                calls.incrementAndGet();
                return "SUCCESS-OK";
            }, 2_000L);
            assertEquals("SUCCESS-OK", r2.value());
            assertEquals(2, calls.get());
            assertEquals("SUCCESS-OK", cache.get("err-key"));
        }
    }

    @Test
    void enforces60MinDefaultAnd5MinVolatileTtlUsingClock() {
        MutableClock clock = new MutableClock(1_000_000L);
        try (AnalysisCache<String> cache = new AnalysisCache<>(
                100,
                AnalysisCache.DEFAULT_TTL_MILLIS,
                AnalysisCache.DEFAULT_VOLATILE_TTL_MILLIS,
                AnalysisCache.DEFAULT_VOLATILE_PATH_REGEX,
                0L,
                clock,
                v -> v != null
        )) {
            cache.put("k-normal", "V-NORMAL", "/api/products/{n}");
            cache.put("k-volatile", "V-CART", "/api/v1/cart/items");

            // Setelah 6 menit: volatile sudah expired, normal masih aktif
            clock.advanceMillis(TimeUnit.MINUTES.toMillis(6));
            assertNull(cache.get("k-volatile"), "Endpoint volatil /cart harus expire setelah 5 menit");
            assertEquals("V-NORMAL", cache.get("k-normal"), "Endpoint normal harus masih aktif di menit ke-6");

            // Setelah +55 menit (total 61 menit): normal juga expired
            clock.advanceMillis(TimeUnit.MINUTES.toMillis(55));
            assertNull(cache.get("k-normal"), "Endpoint normal harus expire setelah 60 menit");
        }
    }

    @Test
    void sizeNeverExceedsMaxEntriesAfterFiveThousandInserts() {
        int maxEntries = 250;
        try (AnalysisCache<String> cache = new AnalysisCache<>(
                maxEntries,
                AnalysisCache.DEFAULT_TTL_MILLIS,
                AnalysisCache.DEFAULT_VOLATILE_TTL_MILLIS,
                AnalysisCache.DEFAULT_VOLATILE_PATH_REGEX,
                0L,
                Clock.systemUTC(),
                v -> v != null
        )) {
            for (int i = 0; i < 5_000; i++) {
                cache.put("key-" + i, "val-" + i, "/api/item/" + i);
            }
            assertTrue(cache.size() <= maxEntries, "size() = " + cache.size() + " melebihi maxEntries=" + maxEntries);
            assertTrue(cache.getStats().evictions() >= 4_750L);
        }
    }
}
