package burp.core;

import burp.model.FindingRecord;
import burp.model.VulnCatalog;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class DashboardMetricsTest {

    @Test
    void computesKpisSeverityTopCategoriesTopHostsAndExcludesCachedAndLocalLatency() {
        FindingRecord r1 = FindingRecord.create(
                1000L, "GET", "api.lab", "https://api.lab/v1/users/1", "/v1/users/{n}",
                "High", 90, 60, "IDOR Indicator", "BOLA on user id", "Enforce ownership", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 800L, "fp1"
        );
        FindingRecord r2 = FindingRecord.create(
                2000L, "GET", "api.lab", "https://api.lab/v1/users/2", "/v1/users/{n}",
                "High", 85, 60, "IDOR Indicator", "BOLA on user id", "Enforce ownership", "", "", "",
                "", "", true, "NVIDIA_NIM", "nemotron", 5L, "fp2" // cached -> excluded from AI avg
        ).withStatus(FindingRecord.Status.FIXED);
        FindingRecord r3 = FindingRecord.create(
                3000L, "POST", "web.lab", "https://web.lab/login", "/login",
                "Medium", 92, 60, "Weak Cookie Flags", "Missing HttpOnly", "Add HttpOnly", "", "", "",
                "", "", false, "LOCAL_ASVS", "asvs-v2-v3-detector", 0L, "local" // local -> excluded from AI avg
        );
        FindingRecord r4 = FindingRecord.create(
                4000L, "GET", "web.lab", "https://web.lab/search", "/search",
                "Medium", 40, 60, "Possible XSS", "Low conf signal", "Encode output", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 1200L, "fp4" // downgraded to Info
        ).withStatus(FindingRecord.Status.FALSE_POSITIVE);
        FindingRecord r5 = FindingRecord.create(
                5000L, "GET", "api.lab", "https://api.lab/health", "/health",
                "CLEAN", 95, 60, "None", "", "", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 400L, "fp5"
        );

        AnalysisCache.CacheStats cacheStats = new AnalysisCache.CacheStats(20, 1000, 30, 10, 2, 0, 1, 0);
        RequestQueueManager.QueueStats queueStats = new RequestQueueManager.QueueStats(1, 3, 2, 50, 0, 15, 4, 0);
        ApiSurfaceExtractor.InventoryStats invStats = new ApiSurfaceExtractor.InventoryStats(42, 2, 15, 10, 5, 2, 10);

        DashboardMetrics.Snapshot snap = DashboardMetrics.compute(
                List.of(r1, r2, r3, r4, r5), cacheStats, queueStats, invStats
        );

        assertEquals(5, snap.totalScanned());
        assertEquals(4, snap.totalFindings());
        assertEquals(2, snap.criticalAndHighCount());
        assertEquals(1, snap.fixedCount());
        assertEquals(1, snap.falsePositives());
        assertEquals(1, snap.downgradedToInfoCount());

        // Avg AI latency = (800 + 1200 + 400) / 3 = 800.0 ms (r2 cached & r3 LOCAL_ASVS excluded)
        assertEquals(800.0, snap.avgAiLatencyMs(), 0.01);
        assertEquals(75.0, snap.cacheHitRatePercent(), 0.01);
        assertEquals(1, snap.queueActive());
        assertEquals(2, snap.queueQueued());
        assertEquals(42, snap.inventoryTotal());
        assertEquals(7, snap.openApiAndGraphQlCount());

        assertEquals(2, snap.severity().high());
        assertEquals(1, snap.severity().medium());
        assertEquals(1, snap.severity().info());
        assertEquals(1, snap.severity().clean());

        assertFalse(snap.topCategories().isEmpty());
        assertEquals(VulnCatalog.IDOR, snap.topCategories().get(0).rule());
        assertEquals(2, snap.topCategories().get(0).count());

        assertEquals(2, snap.topHosts().size());
        assertEquals("api.lab", snap.topHosts().get(0).host());
        assertEquals(2, snap.topHosts().get(0).highCriticalCount());
    }

    @Test
    void handlesEmptyInputsAndDetectsDarkVsLightThemeLuminance() {
        DashboardMetrics.Snapshot empty = DashboardMetrics.compute(List.of(), null, null, null);
        assertEquals(0, empty.totalScanned());
        assertEquals(0, empty.totalFindings());
        assertEquals(0.0, empty.avgAiLatencyMs(), 0.001);
        assertEquals(0.0, empty.cacheHitRatePercent(), 0.001);
        assertTrue(empty.topCategories().isEmpty());
        assertTrue(empty.topHosts().isEmpty());

        assertTrue(DashboardMetrics.isDarkBackground(43, 43, 43), "Burp Darcula #2B2B2B must detect as dark");
        assertFalse(DashboardMetrics.isDarkBackground(242, 242, 242), "Burp Light #F2F2F2 must detect as light");
    }

    @Test
    void drillDownFiltersAndPrimaryTitleCatalogClassificationWorkAccurately() {
        // Real-world regression: cookie finding whose evidence mentions XSS MUST classify as WEAK_COOKIE_FLAGS, NOT XSS
        FindingRecord cookieRec = FindingRecord.create(
                1000L, "GET", "sso.lab", "https://sso.lab/sessions/authorize", "/sessions/authorize",
                "Medium", 95, 60,
                "Insecure Cookie Configuration (Missing Secure, SameSite, and HttpOnly Flags)",
                "XSRF-TOKEN lacks HttpOnly, increasing exposure to XSS theft.",
                "Add Secure and SameSite flags", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 500L, "fp-cookie"
        );
        FindingRecord idorRec = FindingRecord.create(
                2000L, "GET", "api.lab", "https://api.lab/orders/1", "/orders/{n}",
                "High", 90, 60,
                "IDOR on Order Endpoint",
                "Object ID accessible across accounts",
                "Verify ownership", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 600L, "fp-idor"
        );
        FindingRecord cleanRec = FindingRecord.create(
                3000L, "GET", "sso.lab", "https://sso.lab/health", "/health",
                "CLEAN", 98, 60, "None", "", "", "", "", "",
                "", "", false, "NVIDIA_NIM", "nemotron", 200L, "fp-clean"
        );

        assertEquals(VulnCatalog.WEAK_COOKIE_FLAGS, VulnCatalog.classify(cookieRec.vuln(), cookieRec.evidence()));

        List<FindingRecord> all = List.of(cookieRec, idorRec, cleanRec);
        assertEquals(1, DashboardMetrics.filterByCategory(all, VulnCatalog.WEAK_COOKIE_FLAGS).size());
        assertEquals(0, DashboardMetrics.filterByCategory(all, VulnCatalog.XSS).size());
        assertEquals(1, DashboardMetrics.filterByRisk(all, "High").size());
        assertEquals(1, DashboardMetrics.filterByRisk(all, "CLEAN").size());
        assertEquals(1, DashboardMetrics.filterByHost(all, "sso.lab").size());
    }
}
