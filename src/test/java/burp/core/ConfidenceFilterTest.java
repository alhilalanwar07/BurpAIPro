package burp.core;

import burp.model.FindingRecord;
import burp.model.FindingStore;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #9: ConfidenceFilter & dynamic FindingStore re-evaluation.
 */
class ConfidenceFilterTest {

    @Test
    void downgradesFindingsBelow60PercentToInfoAndBlocksIssueReporting() {
        ConfidenceFilter.Evaluation below = ConfidenceFilter.evaluate("High", 59, 60);
        assertEquals("High", below.originalRisk());
        assertEquals("Info", below.effectiveRisk());
        assertTrue(below.downgradedToInfo());
        assertFalse(below.eligibleAsBurpIssue());
        assertEquals(ConfidenceFilter.ConfidenceBand.LOW_INFO_ONLY, below.band());

        ConfidenceFilter.Evaluation exact = ConfidenceFilter.evaluate("High", 60, 60);
        assertEquals("High", exact.effectiveRisk());
        assertFalse(exact.downgradedToInfo());
        assertTrue(exact.eligibleAsBurpIssue());
        assertEquals(ConfidenceFilter.ConfidenceBand.FIRM, exact.band());

        ConfidenceFilter.Evaluation certain = ConfidenceFilter.evaluate("Critical", 92, 60);
        assertEquals("Critical", certain.effectiveRisk());
        assertTrue(certain.eligibleAsBurpIssue());
        assertEquals(ConfidenceFilter.ConfidenceBand.CERTAIN, certain.band());

        ConfidenceFilter.Evaluation clean = ConfidenceFilter.evaluate("CLEAN", 20, 60);
        assertEquals("CLEAN", clean.effectiveRisk());
        assertFalse(clean.downgradedToInfo());
        assertFalse(clean.eligibleAsBurpIssue());
    }

    @Test
    void findingStoreDynamicallyReEvaluatesThresholdWithoutDataLoss() {
        FindingStore store = new FindingStore();
        FindingRecord rec = FindingRecord.create(
                1_750_000_000_000L, "GET", "lab.local", "https://lab.local/api/orders/1", "/api/orders/{n}",
                "High", 55, 60,
                "IDOR Indicator", "Evidence", "Fix", "Verify", "", "", "GET /api/orders/1 HTTP/1.1", "",
                false, "NVIDIA_NIM", "nvidia/nemotron-3-ultra-550b-a55b", 120L, "1234567890ab"
        );
        store.add(rec);

        // Awalnya di bawah threshold 60% -> turun ke Info
        FindingRecord initial = store.snapshot().get(0);
        assertEquals("Info", initial.risk());
        assertEquals("High", initial.originalRisk());
        assertTrue(initial.downgradedToInfo());

        // Turunkan threshold ke 50% -> otomatis kembali ke High tanpa panggilan AI ulang
        int changedUp = store.reEvaluateThreshold(50);
        assertEquals(1, changedUp);
        FindingRecord promoted = store.snapshot().get(0);
        assertEquals("High", promoted.risk());
        assertFalse(promoted.downgradedToInfo());

        // Naikkan threshold ke 75% -> turun lagi ke Info
        int changedDown = store.reEvaluateThreshold(75);
        assertEquals(1, changedDown);
        FindingRecord demoted = store.snapshot().get(0);
        assertEquals("Info", demoted.risk());
        assertTrue(demoted.downgradedToInfo());
    }
}
