package burp.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #8: RepeaterRequestPreparer
 * (tab naming, auth header classification, and masked diff preview).
 */
class RepeaterRequestPreparerTest {

    @Test
    void buildsConciseRepeaterTabNames() {
        assertEquals("BurpAI-GET-/api/orders/{n}", RepeaterRequestPreparer.buildTabName("get", "/api/orders/{n}"));

        String longName = RepeaterRequestPreparer.buildTabName(
                "POST", "/api/v2/organizations/{u}/departments/{n}/invoices/export"
        );
        assertTrue(longName.length() <= 36);
        assertTrue(longName.endsWith("..."));
    }

    @Test
    void identifiesAuthHeadersCaseInsensitively() {
        assertTrue(RepeaterRequestPreparer.isAuthHeader("Authorization"));
        assertTrue(RepeaterRequestPreparer.isAuthHeader("cookie"));
        assertTrue(RepeaterRequestPreparer.isAuthHeader("X-API-Key"));
        assertTrue(RepeaterRequestPreparer.isAuthHeader("X-Auth-Token"));
        assertFalse(RepeaterRequestPreparer.isAuthHeader("Content-Type"));
        assertFalse(RepeaterRequestPreparer.isAuthHeader("Host"));
    }

    @Test
    void buildsMaskedDiffPreviewForKeepAndStripAuthModes() {
        String raw = "GET /api/orders/101 HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Authorization: Bearer super_secret_jwt_99999\r\n"
                + "Cookie: PHPSESSID=secret_session_88888\r\n"
                + "Accept: application/json\r\n\r\n";

        String keepPreview = RepeaterRequestPreparer.buildDiffPreview(raw, true);
        assertTrue(keepPreview.contains("= Authorization:"));
        assertTrue(keepPreview.contains("[KEEP]"));
        assertFalse(keepPreview.contains("super_secret_jwt_99999"), "Preview tidak boleh membocorkan token mentah");
        assertFalse(keepPreview.contains("secret_session_88888"), "Preview tidak boleh membocorkan cookie mentah");

        String stripPreview = RepeaterRequestPreparer.buildDiffPreview(raw, false);
        assertTrue(stripPreview.contains("- Authorization:"));
        assertTrue(stripPreview.contains("- Cookie:"));
        assertTrue(stripPreview.contains("[STRIPPED]"));
        assertTrue(stripPreview.contains("Hapus 2 header autentikasi"));
        assertFalse(stripPreview.contains("super_secret_jwt_99999"));
    }
}
