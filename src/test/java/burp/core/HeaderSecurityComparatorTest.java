package burp.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HeaderSecurityComparatorTest {

    @Test
    void detectsImprovementWhenHardeningHeadersAndCookieFlagsAreAdded() {
        String before = ""
                + "HTTP/1.1 200 OK\r\n"
                + "Server: Apache/2.4.49\r\n"
                + "X-Powered-By: PHP/8.1.2\r\n"
                + "Set-Cookie: sessionid=supersecretcookie999; Path=/\r\n"
                + "Content-Type: text/html\r\n\r\n"
                + "<html>ok</html>";

        String after = ""
                + "HTTP/1.1 200 OK\r\n"
                + "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
                + "Content-Security-Policy: default-src 'self'\r\n"
                + "X-Frame-Options: DENY\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "Referrer-Policy: strict-origin-when-cross-origin\r\n"
                + "Permissions-Policy: geolocation=(), camera=()\r\n"
                + "Set-Cookie: sessionid=newsupersecretvalue888;Secure;HttpOnly;SameSite=Lax\r\n"
                + "Content-Type: text/html\r\n\r\n"
                + "<html>ok</html>";

        HeaderSecurityComparator.ComparisonReport report =
                HeaderSecurityComparator.compareRawResponses(before, after);

        assertEquals(200, report.beforeStatusCode());
        assertEquals(200, report.afterStatusCode());
        assertTrue(report.hadBaselineResponse());
        assertEquals(HeaderSecurityComparator.OverallOutcome.IMPROVED, report.outcome());
        assertEquals(0, report.regressedCount());
        assertEquals(0, report.remainingWeakCount());
        assertTrue(report.improvedCount() >= 8);

        String formatted = HeaderSecurityComparator.formatReport("GET", "https://lab.local/dashboard", true, 42L, report);
        assertTrue(formatted.contains("IMPROVED"));
        assertTrue(formatted.contains("sessionid [Secure=YES, HttpOnly=YES, SameSite=Lax]"));
        assertFalse(formatted.contains("supersecretcookie999"), "Raw before cookie value must never leak");
        assertFalse(formatted.contains("newsupersecretvalue888"), "Raw after cookie value must never leak");
    }

    @Test
    void detectsRegressionWhenSecurityControlsAreWeakenedOrRemoved() {
        String before = ""
                + "HTTP/1.1 200 OK\r\n"
                + "Strict-Transport-Security: max-age=31536000\r\n"
                + "X-Content-Type-Options: nosniff\r\n"
                + "Access-Control-Allow-Origin: https://trusted.lab\r\n\r\n";

        String after = ""
                + "HTTP/1.1 200 OK\r\n"
                + "Access-Control-Allow-Origin: *\r\n"
                + "Access-Control-Allow-Credentials: true\r\n"
                + "X-Powered-By: Express\r\n\r\n";

        HeaderSecurityComparator.ComparisonReport report =
                HeaderSecurityComparator.compareRawResponses(before, after);

        assertEquals(HeaderSecurityComparator.OverallOutcome.REGRESSED, report.outcome());
        assertEquals(0, report.improvedCount());
        assertTrue(report.regressedCount() >= 4);
    }

    @Test
    void missingBaselineDoesNotFalselyClaimImproved() {
        String after = ""
                + "HTTP/1.1 200 OK\r\n"
                + "Strict-Transport-Security: max-age=31536000\r\n"
                + "X-Content-Type-Options: nosniff\r\n\r\n";

        HeaderSecurityComparator.ComparisonReport report =
                HeaderSecurityComparator.compareRawResponses("", after);

        assertFalse(report.hadBaselineResponse());
        assertEquals(-1, report.beforeStatusCode());
        assertEquals(200, report.afterStatusCode());
        assertEquals(0, report.improvedCount());
        assertEquals(HeaderSecurityComparator.OverallOutcome.UNCHANGED, report.outcome());
    }

    @Test
    void absentSetCookieOnRecheckDoesNotFalselyClaimImproved() {
        String before = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=weakval123; Path=/\r\n\r\n";
        String after = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}";

        HeaderSecurityComparator.ComparisonReport report =
                HeaderSecurityComparator.compareRawResponses(before, after);

        HeaderSecurityComparator.HeaderComparison cookieRow = report.comparisons().stream()
                .filter(c -> c.checkName().startsWith("Set-Cookie"))
                .findFirst()
                .orElseThrow();

        assertEquals(HeaderSecurityComparator.ChangeState.UNCHANGED_INFO, cookieRow.state());
        assertEquals(0, report.improvedCount());
    }

    @Test
    void identifiesStateChangingMethodsAndExposesComparedHeaderList() {
        assertTrue(HeaderSecurityComparator.isStateChangingMethod("POST"));
        assertTrue(HeaderSecurityComparator.isStateChangingMethod("put"));
        assertTrue(HeaderSecurityComparator.isStateChangingMethod("PATCH"));
        assertTrue(HeaderSecurityComparator.isStateChangingMethod("DELETE"));
        assertFalse(HeaderSecurityComparator.isStateChangingMethod("GET"));
        assertFalse(HeaderSecurityComparator.isStateChangingMethod("HEAD"));
        assertFalse(HeaderSecurityComparator.isStateChangingMethod("OPTIONS"));

        assertTrue(HeaderSecurityComparator.comparedHeaderNames().size() >= 9);
    }
}
