package burp.core;

import burp.model.FindingRecord;
import burp.model.VulnCatalog;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure-Java Observability & KPI Aggregator for DashboardPanel (Feature #14 — BurpAI Pro v2.1.1).
 * Zero Swing/Montoya dependencies for 100% JUnit 5 testability.
 */
public final class DashboardMetrics {
    public static final int MAX_TOP_CATEGORIES = 8;
    public static final int MAX_TOP_HOSTS = 8;

    public record CategoryCount(VulnCatalog rule, int count) {
    }

    public record HostCount(String host, int findingsCount, int highCriticalCount) {
    }

    public record SeverityBreakdown(
            int critical,
            int high,
            int medium,
            int low,
            int info,
            int clean
    ) {
        public int total() {
            return critical + high + medium + low + info + clean;
        }

        public int maxBucket() {
            return Math.max(1, Math.max(
                    Math.max(critical, high),
                    Math.max(Math.max(medium, low), Math.max(info, clean))
            ));
        }
    }

    public record Snapshot(
            int totalScanned,
            int totalFindings,
            int criticalAndHighCount,
            int falsePositives,
            int fixedCount,
            int downgradedToInfoCount,
            double avgAiLatencyMs,
            double cacheHitRatePercent,
            long cacheHits,
            long cacheMisses,
            int queueActive,
            int queueQueued,
            int inventoryTotal,
            int openApiAndGraphQlCount,
            SeverityBreakdown severity,
            List<CategoryCount> topCategories,
            List<HostCount> topHosts
    ) {
    }

    private DashboardMetrics() {
    }

    public static Snapshot compute(
            List<FindingRecord> records,
            AnalysisCache.CacheStats cacheStats,
            RequestQueueManager.QueueStats queueStats,
            ApiSurfaceExtractor.InventoryStats inventoryStats
    ) {
        List<FindingRecord> safeRecords = records == null ? List.of() : records;

        int critical = 0;
        int high = 0;
        int medium = 0;
        int low = 0;
        int info = 0;
        int clean = 0;
        int totalFindings = 0;
        int falsePositives = 0;
        int fixed = 0;
        int downgraded = 0;

        long latencySum = 0L;
        int latencySamples = 0;

        Map<VulnCatalog, Integer> catCounts = new EnumMap<>(VulnCatalog.class);
        Map<String, int[]> hostCounts = new HashMap<>();

        for (FindingRecord r : safeRecords) {
            if (r == null) {
                continue;
            }
            String riskUpper = r.risk() == null ? "INFO" : r.risk().trim().toUpperCase(Locale.ROOT);
            switch (riskUpper) {
                case "CRITICAL" -> critical++;
                case "HIGH" -> high++;
                case "MEDIUM" -> medium++;
                case "LOW" -> low++;
                case "CLEAN" -> clean++;
                default -> info++;
            }

            if (r.downgradedToInfo()) {
                downgraded++;
            }
            if (r.status() == FindingRecord.Status.FALSE_POSITIVE) {
                falsePositives++;
            } else if (r.status() == FindingRecord.Status.FIXED) {
                fixed++;
            }

            // Exclude cache hits and 0ms local detectors from AI latency average
            if (!r.fromCache()
                    && !"LOCAL_ASVS".equalsIgnoreCase(r.provider())
                    && r.latencyMs() > 0L) {
                latencySum += r.latencyMs();
                latencySamples++;
            }

            if (!r.isClean()) {
                totalFindings++;
                VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
                catCounts.merge(rule, 1, Integer::sum);

                String host = (r.host() == null || r.host().isBlank()) ? "(unknown)" : r.host().trim().toLowerCase(Locale.ROOT);
                int[] hc = hostCounts.computeIfAbsent(host, k -> new int[2]);
                hc[0]++;
                if ("CRITICAL".equals(riskUpper) || "HIGH".equals(riskUpper)) {
                    hc[1]++;
                }
            }
        }

        List<CategoryCount> topCats = new ArrayList<>();
        for (Map.Entry<VulnCatalog, Integer> e : catCounts.entrySet()) {
            topCats.add(new CategoryCount(e.getKey(), e.getValue()));
        }
        topCats.sort(Comparator.comparingInt(CategoryCount::count).reversed()
                .thenComparing(c -> c.rule().ruleId()));
        if (topCats.size() > MAX_TOP_CATEGORIES) {
            topCats = topCats.subList(0, MAX_TOP_CATEGORIES);
        }

        List<HostCount> topHosts = new ArrayList<>();
        for (Map.Entry<String, int[]> e : hostCounts.entrySet()) {
            topHosts.add(new HostCount(e.getKey(), e.getValue()[0], e.getValue()[1]));
        }
        topHosts.sort(Comparator.comparingInt(HostCount::findingsCount).reversed()
                .thenComparing(HostCount::host));
        if (topHosts.size() > MAX_TOP_HOSTS) {
            topHosts = topHosts.subList(0, MAX_TOP_HOSTS);
        }

        double avgLatency = latencySamples == 0 ? 0.0 : ((double) latencySum / latencySamples);
        double hitRate = cacheStats == null ? 0.0 : cacheStats.hitRatePercent();
        long hits = cacheStats == null ? 0L : cacheStats.hits();
        long misses = cacheStats == null ? 0L : cacheStats.misses();
        int qActive = queueStats == null ? 0 : queueStats.active();
        int qQueued = queueStats == null ? 0 : queueStats.queued();
        int invTotal = inventoryStats == null ? 0 : inventoryStats.totalEntries();
        int specAndGql = inventoryStats == null ? 0 : (inventoryStats.openApiItems() + inventoryStats.graphQlItems());

        return new Snapshot(
                safeRecords.size(),
                totalFindings,
                critical + high,
                falsePositives,
                fixed,
                downgraded,
                avgLatency,
                hitRate,
                hits,
                misses,
                qActive,
                qQueued,
                invTotal,
                specAndGql,
                new SeverityBreakdown(critical, high, medium, low, info, clean),
                List.copyOf(topCats),
                List.copyOf(topHosts)
        );
    }

    /**
     * Computes relative luminance (Rec. 709) to adapt chart contrast dynamically
     * between Burp Dark Theme and Burp Light Theme inside {@code paintComponent}.
     */
    public static boolean isDarkBackground(int red, int green, int blue) {
        double luminance = 0.2126 * red + 0.7152 * green + 0.0722 * blue;
        return luminance < 128.0;
    }

    /**
     * Filters non-CLEAN findings matching a specific {@link VulnCatalog} rule for Dashboard drill-down.
     */
    public static List<FindingRecord> filterByCategory(List<FindingRecord> records, VulnCatalog rule) {
        if (records == null || rule == null) {
            return List.of();
        }
        List<FindingRecord> matched = new ArrayList<>();
        for (FindingRecord r : records) {
            if (r != null && !r.isClean() && VulnCatalog.classify(r.vuln(), r.evidence()) == rule) {
                matched.add(r);
            }
        }
        return List.copyOf(matched);
    }

    /**
     * Filters findings matching a specific risk bucket (Critical/High/Medium/Low/Info/CLEAN).
     */
    public static List<FindingRecord> filterByRisk(List<FindingRecord> records, String risk) {
        if (records == null || risk == null || risk.isBlank()) {
            return List.of();
        }
        String target = risk.trim();
        List<FindingRecord> matched = new ArrayList<>();
        for (FindingRecord r : records) {
            if (r != null && r.risk() != null && r.risk().equalsIgnoreCase(target)) {
                matched.add(r);
            }
        }
        return List.copyOf(matched);
    }

    /**
     * Filters non-CLEAN findings matching a specific host for Dashboard host drill-down.
     */
    public static List<FindingRecord> filterByHost(List<FindingRecord> records, String host) {
        if (records == null || host == null || host.isBlank()) {
            return List.of();
        }
        String target = host.trim().toLowerCase(Locale.ROOT);
        List<FindingRecord> matched = new ArrayList<>();
        for (FindingRecord r : records) {
            if (r == null || r.isClean()) {
                continue;
            }
            String h = (r.host() == null || r.host().isBlank()) ? "(unknown)" : r.host().trim().toLowerCase(Locale.ROOT);
            if (h.equals(target)) {
                matched.add(r);
            }
        }
        return List.copyOf(matched);
    }
}
