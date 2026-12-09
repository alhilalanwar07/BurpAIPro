package burp.core;

import burp.model.VulnCatalog;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PassiveIssueDeduplicatorTest {

    @Test
    void normalizeBaseUrlCanonicalizesHostPortPathAndStripsQueryFragment() {
        String url1 = "HTTPS://API.Example.com:443/v1/users/12345/profile?debug=true#section";
        String url2 = "https://api.example.com/v1/users/99999/profile?lang=id";

        String norm1 = PassiveIssueDeduplicator.normalizeBaseUrl(url1);
        String norm2 = PassiveIssueDeduplicator.normalizeBaseUrl(url2);

        assertEquals("https://api.example.com/v1/users/{n}/profile", norm1);
        assertEquals(norm1, norm2);

        assertEquals(
                "http://lab.local:8080/orders/{u}/receipt/{h}",
                PassiveIssueDeduplicator.normalizeBaseUrl(
                        "http://LAB.LOCAL:8080/orders/550e8400-e29b-41d4-a716-446655440000/receipt/abcdef0123456789abcdef?x=1"
                )
        );
        assertEquals(
                "http://lab.local/login",
                PassiveIssueDeduplicator.normalizeBaseUrl("http://lab.local:80/login")
        );
    }

    @Test
    void markIfNewDeduplicatesByRuleIdAndNormalizedUrl() {
        PassiveIssueDeduplicator dedup = new PassiveIssueDeduplicator();

        assertTrue(dedup.markIfNew("BURPAI-IDOR", "https://app.lab/api/orders/101?expand=1"));
        assertFalse(dedup.markIfNew("burpai-idor", "https://app.lab/api/orders/202?expand=0"));
        assertEquals(1L, dedup.duplicatesSuppressed());

        // Different ruleId on same normalized endpoint MUST still be reported
        assertTrue(dedup.markIfNew("BURPAI-MISSING-HSTS", "https://app.lab/api/orders/202"));

        // Same ruleId on a different endpoint MUST still be reported
        assertTrue(dedup.markIfNew("BURPAI-IDOR", "https://app.lab/api/invoices/101"));
        assertEquals(3, dedup.size());

        dedup.clear();
        assertEquals(0, dedup.size());
        assertTrue(dedup.markIfNew("BURPAI-IDOR", "https://app.lab/api/orders/101"));
    }

    @Test
    void boundedCapacityEvictsOldestEntries() {
        PassiveIssueDeduplicator dedup = new PassiveIssueDeduplicator(20);
        for (int i = 0; i < 60; i++) {
            assertTrue(dedup.markIfNew("BURPAI-GENERIC", "https://app.lab/ep" + i));
        }
        assertEquals(20, dedup.size());
        assertFalse(dedup.contains("BURPAI-GENERIC", "https://app.lab/ep0"));
        assertTrue(dedup.contains("BURPAI-GENERIC", "https://app.lab/ep59"));
    }

    @Test
    void shouldKeepExistingMatchesMontoyaConsolidationRules() {
        String name = PassiveIssueDeduplicator.formatIssueName(VulnCatalog.MISSING_HSTS);
        assertEquals("BurpAI: BURPAI-MISSING-HSTS", name);

        assertTrue(PassiveIssueDeduplicator.shouldKeepExisting(
                name,
                "https://app.lab/users/10?a=1",
                "burpai: burpai-missing-hsts",
                "https://app.lab/users/99?b=2"
        ));

        assertFalse(PassiveIssueDeduplicator.shouldKeepExisting(
                name,
                "https://app.lab/users/10",
                PassiveIssueDeduplicator.formatIssueName(VulnCatalog.MISSING_CSP),
                "https://app.lab/users/10"
        ));

        assertFalse(PassiveIssueDeduplicator.shouldKeepExisting(
                name,
                "https://app.lab/users/10",
                name,
                "https://app.lab/admin/settings"
        ));
    }

    @Test
    void buildCompactPassiveContextPreservesBothRequestAndResponseHeaders() {
        String hugeReq = "POST /api/profile HTTP/1.1\r\nHost: app.lab\r\n\r\n" + "A".repeat(8000);
        String resp = "HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: sid=abc; Path=/\r\n\r\n" + "B".repeat(5000);

        String combined = PassiveIssueDeduplicator.buildCompactPassiveContext(hugeReq, resp);

        assertTrue(combined.contains("=== REQUEST ==="));
        assertTrue(combined.contains("=== RESPONSE ==="));
        assertTrue(combined.contains("POST /api/profile HTTP/1.1"));
        assertTrue(combined.contains("HTTP/1.1 200 OK"));
        assertTrue(combined.contains("Set-Cookie: sid=abc; Path=/"));
        assertTrue(combined.length() < 6000, "Combined passive context should stay under /autoscan 6000-char limit");
    }

    @Test
    void htmlBuildersEscapeXssAndMaskSensitiveSecrets() {
        String hostileEvidence = "Header echoed \"><script>alert(1)</script> with Authorization: Bearer supersecretjwtvalue123456";
        String hostileRemediation = "Fix <img src=x onerror=alert(1)> immediately";

        String detail = PassiveIssueDeduplicator.buildSafeHtmlDetail(
                VulnCatalog.WEAK_COOKIE_FLAGS,
                "High",
                88,
                "Weak <script> Cookie",
                hostileEvidence,
                "Check response headers",
                "a1b2c3d4e5f6",
                "nvidia/nemotron-3-ultra-550b-a55b"
        );
        String rem = PassiveIssueDeduplicator.buildSafeHtmlRemediation(
                VulnCatalog.WEAK_COOKIE_FLAGS,
                hostileRemediation,
                "Confirm HttpOnly & Secure flags"
        );

        assertFalse(detail.contains("<script>"), "Raw <script> tag must be escaped");
        assertTrue(detail.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assertFalse(detail.contains("supersecretjwtvalue123456"), "Bearer token must be masked");
        assertTrue(detail.contains("BURPAI-WEAK-COOKIE"));
        assertTrue(detail.contains("CWE-614"));

        assertFalse(rem.contains("<img"), "Raw <img> tag must be escaped");
        assertTrue(rem.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assertTrue(rem.contains("CWE-614"));
    }
}
