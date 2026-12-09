package burp.core;

import java.time.Clock;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Lock-free Approximate LRU + TTL + Single-Flight AnalysisCache (§1.2 v2.1.1).
 *
 * Concurrency & correctness guarantees:
 * - Zero global read/write locks: backed by ConcurrentHashMap + ConcurrentLinkedDeque + lastAccessNanos.
 * - Dynamic TTL: 60 minutes default, 5 minutes for volatile paths matching configurable regex.
 * - Single-flight deduplication: concurrent callers for the same key share 1 loader call.
 * - Non-destructive waiter timeout: uses existing.copy().orTimeout(...) so a fast waiter
 *   NEVER cancels or poisons the primary loader's shared CompletableFuture.
 * - Success-only caching: transient errors/failures are never stored in cache.
 * - Periodic 60-second background sweep removes expired entries and trims to maxEntries.
 */
public final class AnalysisCache<V> implements AutoCloseable {
    public static final int DEFAULT_MAX_ENTRIES = 1_000;
    public static final long DEFAULT_TTL_MILLIS = TimeUnit.MINUTES.toMillis(60);
    public static final long DEFAULT_VOLATILE_TTL_MILLIS = TimeUnit.MINUTES.toMillis(5);
    public static final long DEFAULT_SWEEP_INTERVAL_SECONDS = 60L;
    public static final String DEFAULT_VOLATILE_PATH_REGEX =
            "(?i).*/(cart|balance|session|status|feed|notifications|token|refresh|poll|events|metrics).*";

    public record CacheStats(
            int size,
            int maxEntries,
            long hits,
            long misses,
            long inFlightCoalesced,
            long evictions,
            long expired,
            int inFlightCount
    ) {
        public double hitRatePercent() {
            long total = hits + misses;
            return total == 0 ? 0.0 : (hits * 100.0) / total;
        }

        public String formatSummary() {
            return String.format(
                    "Entries: %d/%d | Hits: %d | Miss: %d (%.1f%%) | Coalesced: %d | Expired: %d | Evicted: %d | InFlight: %d",
                    size, maxEntries, hits, misses, hitRatePercent(), inFlightCoalesced, expired, evictions, inFlightCount
            );
        }
    }

    public record LookupResult<V>(V value, boolean fromCache, boolean coalesced) {
    }

    private static final class Entry<V> {
        final V value;
        final long expiresAtMillis;
        volatile long lastAccessNanos;

        Entry(V value, long expiresAtMillis, long nowNanos) {
            this.value = value;
            this.expiresAtMillis = expiresAtMillis;
            this.lastAccessNanos = nowNanos;
        }
    }

    private final int maxEntries;
    private final long defaultTtlMillis;
    private final long volatileTtlMillis;
    private final Clock clock;
    private final Predicate<V> cacheablePredicate;

    private final ConcurrentHashMap<String, Entry<V>> store = new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<String> lru = new ConcurrentLinkedDeque<>();
    private final ConcurrentHashMap<String, CompletableFuture<V>> inFlight = new ConcurrentHashMap<>();

    private final AtomicLong hits = new AtomicLong(0);
    private final AtomicLong misses = new AtomicLong(0);
    private final AtomicLong inFlightCoalesced = new AtomicLong(0);
    private final AtomicLong evictions = new AtomicLong(0);
    private final AtomicLong expired = new AtomicLong(0);
    private final AtomicBoolean closed = new AtomicBoolean(false);

    private volatile Pattern volatilePattern;
    private volatile Consumer<CacheStats> statsListener;
    private final ScheduledExecutorService sweeper;

    public AnalysisCache(Predicate<V> cacheablePredicate) {
        this(
                DEFAULT_MAX_ENTRIES,
                DEFAULT_TTL_MILLIS,
                DEFAULT_VOLATILE_TTL_MILLIS,
                DEFAULT_VOLATILE_PATH_REGEX,
                DEFAULT_SWEEP_INTERVAL_SECONDS,
                Clock.systemUTC(),
                cacheablePredicate
        );
    }

    public AnalysisCache(
            int maxEntries,
            long defaultTtlMillis,
            long volatileTtlMillis,
            String volatilePathRegex,
            long sweepIntervalSeconds,
            Clock clock,
            Predicate<V> cacheablePredicate
    ) {
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries harus >= 1");
        }
        if (defaultTtlMillis < 1 || volatileTtlMillis < 1) {
            throw new IllegalArgumentException("TTL harus >= 1ms");
        }
        this.maxEntries = maxEntries;
        this.defaultTtlMillis = defaultTtlMillis;
        this.volatileTtlMillis = volatileTtlMillis;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.cacheablePredicate = cacheablePredicate == null ? (v -> v != null) : cacheablePredicate;
        setVolatilePathRegex(volatilePathRegex);

        this.sweeper = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "BurpAI-CacheSweeper");
            t.setDaemon(true);
            return t;
        });
        if (sweepIntervalSeconds > 0) {
            this.sweeper.scheduleAtFixedRate(
                    this::sweepExpiredAndTrim,
                    sweepIntervalSeconds,
                    sweepIntervalSeconds,
                    TimeUnit.SECONDS
            );
        }
    }

    public void setVolatilePathRegex(String regex) {
        String effective = (regex == null || regex.isBlank()) ? DEFAULT_VOLATILE_PATH_REGEX : regex.trim();
        this.volatilePattern = Pattern.compile(effective);
    }

    public void setStatsListener(Consumer<CacheStats> statsListener) {
        this.statsListener = statsListener;
        notifyStats();
    }

    public long ttlMillisForPath(String normalizedPath) {
        if (normalizedPath != null && volatilePattern.matcher(normalizedPath).matches()) {
            return volatileTtlMillis;
        }
        return defaultTtlMillis;
    }

    /**
     * Checks cache without launching a loader. Returns null on miss or expiry.
     */
    public V get(String key) {
        if (key == null) {
            return null;
        }
        Entry<V> e = store.get(key);
        if (e == null) {
            misses.incrementAndGet();
            notifyStats();
            return null;
        }
        if (e.expiresAtMillis <= clock.millis()) {
            if (store.remove(key, e)) {
                lru.remove(key);
                expired.incrementAndGet();
            }
            misses.incrementAndGet();
            notifyStats();
            return null;
        }
        e.lastAccessNanos = System.nanoTime();
        if (!key.equals(lru.peekFirst())) {
            lru.remove(key);
            lru.addFirst(key);
        }
        hits.incrementAndGet();
        notifyStats();
        return e.value;
    }

    public void put(String key, V value, String normalizedPath) {
        putWithTtl(key, value, ttlMillisForPath(normalizedPath));
    }

    public void putWithTtl(String key, V value, long ttlMillis) {
        if (key == null || value == null || !cacheablePredicate.test(value)) {
            return;
        }
        long expiresAt = clock.millis() + ttlMillis;
        Entry<V> entry = new Entry<>(value, expiresAt, System.nanoTime());
        store.put(key, entry);
        lru.remove(key);
        lru.addFirst(key);
        trimToMaxEntries();
        notifyStats();
    }

    /**
     * Single-flight get-or-compute:
     * - Returns cached entry immediately on hit.
     * - Coalesces concurrent requests for the same key into 1 loader invocation.
     * - Waiters use existing.copy().orTimeout(...) so a waiter timeout never poisons the loader future.
     * - Only stores result in cache if cacheablePredicate.test(result) is true.
     */
    public LookupResult<V> getOrCompute(
            String key,
            String normalizedPath,
            Supplier<V> loader,
            long waiterTimeoutMs
    ) {
        V cached = get(key);
        if (cached != null) {
            return new LookupResult<>(cached, true, false);
        }

        CompletableFuture<V> mine = new CompletableFuture<>();
        CompletableFuture<V> existing = inFlight.putIfAbsent(key, mine);
        if (existing != null) {
            inFlightCoalesced.incrementAndGet();
            notifyStats();
            try {
                // Non-destructive copy(): timeout hanya memutus waiter ini, tidak meracuni loader utama
                V sharedValue = existing.copy()
                        .orTimeout(Math.max(1L, waiterTimeoutMs), TimeUnit.MILLISECONDS)
                        .join();
                return new LookupResult<>(sharedValue, true, true);
            } catch (CompletionException ce) {
                if (ce.getCause() instanceof RuntimeException re) {
                    throw re;
                }
                throw ce;
            }
        }

        notifyStats();
        try {
            V computed = loader.get();
            if (computed != null && cacheablePredicate.test(computed)) {
                put(key, computed, normalizedPath);
            }
            mine.complete(computed);
            return new LookupResult<>(computed, false, false);
        } catch (Throwable ex) {
            mine.completeExceptionally(ex);
            if (ex instanceof RuntimeException re) {
                throw re;
            }
            throw new CompletionException(ex);
        } finally {
            inFlight.remove(key, mine); // 2-arg remove: jangan hapus future milik caller lain
            notifyStats();
        }
    }

    public void sweepExpiredAndTrim() {
        long now = clock.millis();
        for (Map.Entry<String, Entry<V>> entry : store.entrySet()) {
            if (entry.getValue().expiresAtMillis <= now) {
                if (store.remove(entry.getKey(), entry.getValue())) {
                    lru.remove(entry.getKey());
                    expired.incrementAndGet();
                }
            }
        }
        trimToMaxEntries();
        notifyStats();
    }

    private void trimToMaxEntries() {
        int excess = store.size() - maxEntries;
        if (excess <= 0) {
            return;
        }
        // Evict dari ekor deque (approximate LRU), lalu fallback ke oldest lastAccessNanos jika deque terdesinkronisasi
        int attempts = excess * 3 + 16;
        while (store.size() > maxEntries && attempts-- > 0) {
            String candidate = lru.pollLast();
            if (candidate == null) {
                break;
            }
            if (store.remove(candidate) != null) {
                evictions.incrementAndGet();
            }
        }
        while (store.size() > maxEntries) {
            String oldestKey = store.entrySet().stream()
                    .min(Comparator.comparingLong(e -> e.getValue().lastAccessNanos))
                    .map(Map.Entry::getKey)
                    .orElse(null);
            if (oldestKey == null) {
                break;
            }
            if (store.remove(oldestKey) != null) {
                lru.remove(oldestKey);
                evictions.incrementAndGet();
            }
        }
    }

    public void clear() {
        store.clear();
        lru.clear();
        for (Map.Entry<String, CompletableFuture<V>> entry : inFlight.entrySet()) {
            if (entry.getValue().isDone()) {
                inFlight.remove(entry.getKey(), entry.getValue());
            }
        }
        notifyStats();
    }

    public int size() {
        return store.size();
    }

    public CacheStats getStats() {
        return new CacheStats(
                store.size(),
                maxEntries,
                hits.get(),
                misses.get(),
                inFlightCoalesced.get(),
                evictions.get(),
                expired.get(),
                inFlight.size()
        );
    }

    private void notifyStats() {
        Consumer<CacheStats> listener = this.statsListener;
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
        sweeper.shutdownNow();
        clear();
    }
}
