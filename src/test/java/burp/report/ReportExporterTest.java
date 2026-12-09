package burp.report;

import burp.core.Sanitizer;
import burp.model.FindingRecord;
import burp.model.VulnCatalog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #5: VulnCatalog & ReportExporter
 * (HTML XSS escaping, CSV formula-injection guard, SARIF 2.1.0 structure & partialFingerprints, MD/JSON).
 */
class ReportExporterTest {

    @Test
    void vulnCatalogMapsKeywordsToStandardCweAndOwaspRules() {
        assertEquals(VulnCatalog.IDOR, VulnCatalog.classify("Potential IDOR / BOLA", "Numeric order_id"));
        assertEquals(VulnCatalog.XSS, VulnCatalog.classify("Reflected XSS Risk", "Unencoded search param"));
        assertEquals(VulnCatalog.SSRF, VulnCatalog.classify("SSRF Indicator", "callback url"));
        assertEquals(VulnCatalog.MISSING_CSP, VulnCatalog.classify("Missing CSP", "No Content-Security-Policy"));
        assertEquals(VulnCatalog.WEAK_COOKIE_FLAGS, VulnCatalog.classify("Weak Cookie Flags", "Missing HttpOnly"));
        assertEquals("CWE-639", VulnCatalog.IDOR.cweId());
        assertEquals("CWE-614", VulnCatalog.WEAK_COOKIE_FLAGS.cweId());
    }

    @Test
    void htmlReportStrictlyEscapesXssPayloads() {
        String xss = "\"><script>alert(1)</script>";
        FindingRecord rec = FindingRecord.create(
                1_750_000_000_000L,
                "GET",
                "lab.local",
                "https://lab.local/search?q=" + xss,
                "/search",
                "High",
                90,
                "Reflected XSS " + xss,
                "Reflected unsanitized value: " + xss,
                "Encode HTML output & enforce CSP",
                "Check response escaping in unit test",
                "",
                "",
                "GET /search?q=" + xss + " HTTP/1.1",
                "",
                false,
                "NVIDIA_NIM",
                "nvidia/nemotron-3-ultra-550b-a55b",
                310L,
                "a1b2c3d4e5f6"
        );

        String html = ReportExporter.toHtml(List.of(rec), "Proj " + xss);

        assertFalse(html.contains("<script>alert(1)</script>"), "Raw <script> tag tidak boleh muncul di HTML report");
        assertTrue(html.contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
        assertTrue(html.contains("BURPAI-XSS"));
        assertTrue(html.contains("CWE-79"));
    }

    @Test
    void csvReportNeutralizesSpreadsheetFormulaInjection() {
        assertEquals("\"'=HYPERLINK(\"\"http://evil\"\",\"\"click\"\")\"",
                ReportExporter.escapeCsv("=HYPERLINK(\"http://evil\",\"click\")"));
        assertEquals("\"'=1+1\"", ReportExporter.escapeCsv("=1+1"));
        assertEquals("\"'+cmd|' /C calc'!A0\"", ReportExporter.escapeCsv("+cmd|' /C calc'!A0"));
        assertEquals("\"'-2+3\"", ReportExporter.escapeCsv("-2+3"));
        assertEquals("\"'@SUM(A1:A2)\"", ReportExporter.escapeCsv("@SUM(A1:A2)"));
        assertEquals("\"Normal text\"", ReportExporter.escapeCsv("Normal text"));

        FindingRecord rec = FindingRecord.create(
                1_750_000_000_000L,
                "GET",
                "lab.local",
                "https://lab.local/item",
                "/item",
                "Medium",
                75,
                "=HYPERLINK(\"http://evil\",\"click\")",
                "=1+1",
                "Add validation",
                "Verify fix",
                "", "", "", "", false, "OPENAI", "gpt-5-mini", 100L, "1234567890ab"
        );

        String csv = ReportExporter.toCsv(List.of(rec));
        assertTrue(csv.contains("\"'=HYPERLINK("));
        assertTrue(csv.contains("\"'=1+1\""));
    }

    @Test
    void sarifReportFollowsSarif210SchemaWithRulesAndPartialFingerprints() {
        FindingRecord highIdor = FindingRecord.create(
                1_750_000_000_000L,
                "GET",
                "lab.local",
                "https://lab.local/api/orders/101",
                "/api/orders/{n}",
                "High",
                88,
                "IDOR / BOLA Indicator",
                "Sequential numeric order ID without ownership proof",
                "Enforce object-level authorization check",
                "Verify cross-account access returns 403",
                "", "", "", "", false, "NVIDIA_NIM", "nvidia/nemotron-3-ultra-550b-a55b", 200L, "deadbeef1234"
        );
        FindingRecord cleanRec = FindingRecord.create(
                1_750_000_001_000L,
                "GET",
                "lab.local",
                "https://lab.local/health",
                "/health",
                "CLEAN",
                95,
                "None",
                "", "", "", "", "", "", "", false, "NVIDIA_NIM", "nvidia/nemotron-3-ultra-550b-a55b", 50L, "000011112222"
        );

        String sarif = ReportExporter.toSarif(List.of(highIdor, cleanRec), "Lab Assessment");

        assertEquals(ReportExporter.SARIF_SCHEMA, Sanitizer.extractJsonString(sarif, "$schema"));
        assertEquals("2.1.0", Sanitizer.extractJsonString(sarif, "version"));
        assertEquals(ReportExporter.TOOL_NAME, Sanitizer.extractJsonString(sarif, "name"));
        assertTrue(sarif.contains("\"id\": \"BURPAI-IDOR\""));
        assertTrue(sarif.contains("\"ruleId\": \"BURPAI-IDOR\""));
        assertTrue(sarif.contains("\"level\": \"error\""));
        assertTrue(sarif.contains("\"uri\": \"https://lab.local/api/orders/101\""));
        assertTrue(sarif.contains("CWE-639"));
        assertFalse(sarif.contains("https://lab.local/health"), "CLEAN records tidak boleh masuk SARIF results");

        String fp = Sanitizer.extractJsonString(sarif, "primaryLocationLineHash");
        assertEquals(64, fp.length(), "partialFingerprints harus SHA-256 64-hex stabil");
    }

    @Test
    void exportToFileWritesMarkdownAndJsonCleanly(@TempDir Path tempDir) throws Exception {
        FindingRecord rec = FindingRecord.create(
                1_750_000_000_000L,
                "POST",
                "lab.local",
                "https://lab.local/api/login",
                "/api/login",
                "Low",
                70,
                "Weak Cookie Flags",
                "Set-Cookie missing Secure attribute",
                "Add Secure and HttpOnly attributes",
                "Inspect Set-Cookie header",
                "", "", "POST /api/login HTTP/1.1", "", false, "OLLAMA", "qwen3", 180L, "cafebabe1234"
        );

        Path mdPath = tempDir.resolve("report.md");
        Path jsonPath = tempDir.resolve("report.json");

        ReportExporter.exportToFile(ReportExporter.Format.MARKDOWN, List.of(rec), "Lab", mdPath);
        ReportExporter.exportToFile(ReportExporter.Format.JSON, List.of(rec), "Lab", jsonPath);

        String md = Files.readString(mdPath);
        String json = Files.readString(jsonPath);

        assertTrue(md.contains("# BurpAI Pro — Security Assessment Report"));
        assertTrue(md.contains("BURPAI-WEAK-COOKIE"));
        assertTrue(md.contains("CWE-614"));

        assertEquals(ReportExporter.TOOL_NAME, Sanitizer.extractJsonString(json, "tool"));
        assertEquals("BURPAI-WEAK-COOKIE", Sanitizer.extractJsonString(json, "ruleId"));
    }
}
