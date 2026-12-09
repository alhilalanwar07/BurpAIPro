package burp.core;

import java.util.Locale;

/**
 * False Positive Filter & Confidence Evaluator (Feature #9 — BurpAI Pro v2.1.1):
 * - Findings with confidence < minConfidenceThreshold (default 60%) are downgraded to "Info"
 *   and are NOT reported as Burp Scanner Issues or high-severity alerts.
 * - Maps scores >= 85% to CERTAIN, threshold..84% to FIRM, and < threshold to TENTATIVE (Info only).
 */
public final class ConfidenceFilter {
    public static final int DEFAULT_MIN_THRESHOLD = 60;
    public static final int CERTAIN_THRESHOLD = 85;

    public enum ConfidenceBand {
        CERTAIN,
        FIRM,
        LOW_INFO_ONLY
    }

    public record Evaluation(
            String originalRisk,
            String effectiveRisk,
            int confidence,
            int thresholdApplied,
            boolean downgradedToInfo,
            boolean eligibleAsBurpIssue,
            ConfidenceBand band
    ) {
    }

    private ConfidenceFilter() {
    }

    public static int clampThreshold(int threshold) {
        return Math.max(0, Math.min(100, threshold));
    }

    public static Evaluation evaluate(String rawOriginalRisk, int confidence, int minThreshold) {
        int threshold = clampThreshold(minThreshold);
        String original = normalizeRisk(rawOriginalRisk);

        if ("CLEAN".equalsIgnoreCase(original)) {
            return new Evaluation(original, "CLEAN", confidence, threshold, false, false, ConfidenceBand.CERTAIN);
        }

        boolean belowThreshold = confidence >= 0 && confidence < threshold;
        if (belowThreshold) {
            boolean wasHigherThanInfo = !"Info".equalsIgnoreCase(original);
            return new Evaluation(
                    original,
                    "Info",
                    confidence,
                    threshold,
                    wasHigherThanInfo,
                    false,
                    ConfidenceBand.LOW_INFO_ONLY
            );
        }

        // Confidence >= threshold (atau -1 bila model tidak mengembalikan angka)
        ConfidenceBand band = (confidence >= CERTAIN_THRESHOLD)
                ? ConfidenceBand.CERTAIN
                : (confidence >= threshold ? ConfidenceBand.FIRM : ConfidenceBand.LOW_INFO_ONLY);

        boolean eligible = confidence >= threshold;
        return new Evaluation(original, original, confidence, threshold, false, eligible, band);
    }

    public static String normalizeRisk(String risk) {
        if (risk == null || risk.isBlank()) {
            return "Info";
        }
        return switch (risk.trim().toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "Critical";
            case "HIGH" -> "High";
            case "MEDIUM" -> "Medium";
            case "LOW" -> "Low";
            case "CLEAN" -> "CLEAN";
            default -> "Info";
        };
    }
}
