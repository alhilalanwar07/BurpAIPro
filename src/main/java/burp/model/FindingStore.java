package burp.model;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * Thread-safe bounded FindingStore with optional findings.jsonl persistence (default OFF)
 * and 30-day automatic retention policy (§3.7 v2.1.1).
 */
public final class FindingStore {
    public static final int DEFAULT_MAX_RECORDS = 2_000;
    public static final long RETENTION_DAYS = 30L;
    private static final long RETENTION_MILLIS = TimeUnit.DAYS.toMillis(RETENTION_DAYS);

    private final int maxRecords;
    private final Clock clock;
    private final Object lock = new Object();
    private final List<FindingRecord> records = new ArrayList<>();
    private final CopyOnWriteArrayList<Runnable> changeListeners = new CopyOnWriteArrayList<>();
    private final AtomicBoolean unexportedFindings = new AtomicBoolean(false);

    private volatile boolean persistEnabled = false;
    private volatile Path persistencePath;
    private volatile Consumer<String> errorLogger;

    public FindingStore() {
        this(DEFAULT_MAX_RECORDS, Clock.systemUTC());
    }

    public FindingStore(int maxRecords, Clock clock) {
        if (maxRecords < 1) {
            throw new IllegalArgumentException("maxRecords harus >= 1");
        }
        this.maxRecords = maxRecords;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public static Path resolveDefaultProjectPath(String projectId) {
        String safeId = (projectId == null || projectId.isBlank())
                ? "default"
                : projectId.replaceAll("[^a-zA-Z0-9._-]", "_");
        if (safeId.length() > 64) {
            safeId = safeId.substring(0, 64);
        }
        return Path.of(System.getProperty("user.home"), ".burpai-pro", "projects", safeId + "-findings.jsonl");
    }

    public void setErrorLogger(Consumer<String> errorLogger) {
        this.errorLogger = errorLogger;
    }

    public void addChangeListener(Runnable listener) {
        if (listener != null) {
            changeListeners.add(listener);
        }
    }

    public void configurePersistence(boolean enabled, Path jsonlPath) {
        this.persistEnabled = enabled;
        this.persistencePath = jsonlPath;
    }

    public boolean isPersistEnabled() {
        return persistEnabled;
    }

    public Path getPersistencePath() {
        return persistencePath;
    }

    /**
     * Loads findings from findings.jsonl when persistence is enabled, pruning records older than 30 days.
     */
    public int loadFromDiskIfEnabled() {
        if (!persistEnabled || persistencePath == null || !Files.exists(persistencePath)) {
            return 0;
        }
        long cutoff = clock.millis() - RETENTION_MILLIS;
        List<FindingRecord> loaded = new ArrayList<>();
        boolean prunedAny = false;

        try (BufferedReader reader = Files.newBufferedReader(persistencePath, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                FindingRecord rec = FindingRecord.fromJsonLine(line);
                if (rec == null) {
                    continue;
                }
                if (rec.timestampMillis() < cutoff) {
                    prunedAny = true;
                    continue;
                }
                loaded.add(rec.markRestored());
            }
        } catch (IOException ex) {
            logError("Gagal membaca findings.jsonl: " + ex.getMessage());
            return 0;
        }

        // Newest first di memori
        loaded.sort((a, b) -> Long.compare(b.timestampMillis(), a.timestampMillis()));
        if (loaded.size() > maxRecords) {
            loaded = new ArrayList<>(loaded.subList(0, maxRecords));
            prunedAny = true;
        }

        synchronized (lock) {
            records.clear();
            records.addAll(loaded);
        }
        if (prunedAny) {
            rewriteDiskLockedSafe();
        }
        notifyListeners();
        return loaded.size();
    }

    public void add(FindingRecord record) {
        if (record == null) {
            return;
        }
        synchronized (lock) {
            records.add(0, record);
            while (records.size() > maxRecords) {
                records.remove(records.size() - 1);
            }
            if (!record.isClean()) {
                unexportedFindings.set(true);
            }
            if (persistEnabled && persistencePath != null) {
                appendToDisk(record);
            }
        }
        notifyListeners();
    }

    public boolean updateStatus(String id, FindingRecord.Status newStatus) {
        if (id == null || newStatus == null) {
            return false;
        }
        boolean updated = false;
        synchronized (lock) {
            for (int i = 0; i < records.size(); i++) {
                FindingRecord existing = records.get(i);
                if (id.equals(existing.id())) {
                    records.set(i, existing.withStatus(newStatus));
                    updated = true;
                    break;
                }
            }
            if (updated && persistEnabled && persistencePath != null) {
                rewriteDiskLocked();
            }
        }
        if (updated) {
            notifyListeners();
        }
        return updated;
    }

    /**
     * Dynamically re-evaluates all stored findings against a new Min Confidence Threshold
     * using each record's preserved originalRisk (zero extra AI calls — §2 #9 v2.1.1).
     */
    public int reEvaluateThreshold(int newMinConfidenceThreshold) {
        int changed = 0;
        synchronized (lock) {
            for (int i = 0; i < records.size(); i++) {
                FindingRecord before = records.get(i);
                FindingRecord after = before.reEvaluate(newMinConfidenceThreshold);
                if (after != before) {
                    records.set(i, after);
                    changed++;
                }
            }
            if (changed > 0 && persistEnabled && persistencePath != null) {
                rewriteDiskLocked();
            }
        }
        if (changed > 0) {
            notifyListeners();
        }
        return changed;
    }

    public List<FindingRecord> snapshot() {
        synchronized (lock) {
            return List.copyOf(records);
        }
    }

    public int size() {
        synchronized (lock) {
            return records.size();
        }
    }

    public int countNonClean() {
        synchronized (lock) {
            int count = 0;
            for (FindingRecord r : records) {
                if (!r.isClean()) {
                    count++;
                }
            }
            return count;
        }
    }

    public boolean hasUnexportedFindings() {
        return unexportedFindings.get() && countNonClean() > 0;
    }

    public void markExported() {
        unexportedFindings.set(false);
    }

    /**
     * Purges all in-memory history and deletes findings.jsonl if present (§3.7).
     */
    public int purgeAll() {
        int removed;
        synchronized (lock) {
            removed = records.size();
            records.clear();
            unexportedFindings.set(false);
            if (persistencePath != null) {
                try {
                    Files.deleteIfExists(persistencePath);
                } catch (IOException ex) {
                    logError("Gagal menghapus file findings.jsonl saat purge: " + ex.getMessage());
                }
            }
        }
        notifyListeners();
        return removed;
    }

    private void appendToDisk(FindingRecord record) {
        try {
            Path parent = persistencePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try (BufferedWriter writer = Files.newBufferedWriter(
                    persistencePath,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            )) {
                writer.write(record.toJsonLine());
                writer.newLine();
            }
        } catch (IOException ex) {
            logError("Gagal menyimpan temuan ke findings.jsonl: " + ex.getMessage());
        }
    }

    private void rewriteDiskLockedSafe() {
        synchronized (lock) {
            rewriteDiskLocked();
        }
    }

    private void rewriteDiskLocked() {
        if (persistencePath == null) {
            return;
        }
        try {
            Path parent = persistencePath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path tmp = persistencePath.resolveSibling(persistencePath.getFileName().toString() + ".tmp");
            try (BufferedWriter writer = Files.newBufferedWriter(
                    tmp,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING
            )) {
                for (int i = records.size() - 1; i >= 0; i--) {
                    writer.write(records.get(i).toJsonLine());
                    writer.newLine();
                }
            }
            Files.move(tmp, persistencePath, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ex) {
            logError("Gagal menulis ulang findings.jsonl: " + ex.getMessage());
        }
    }

    private void notifyListeners() {
        for (Runnable listener : changeListeners) {
            try {
                listener.run();
            } catch (Throwable ignored) {
            }
        }
    }

    private void logError(String msg) {
        Consumer<String> logger = this.errorLogger;
        if (logger != null) {
            logger.accept(msg);
        }
    }
}
