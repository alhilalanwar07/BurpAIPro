package burp.core;

import burp.model.VulnCatalog;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #7: ParameterRiskAnalyzer (CWE/OWASP static parameter classifier).
 */
class ParameterRiskAnalyzerTest {

    @Test
    void classifiesPathQueryAndJsonParametersIntoVulnCatalogRules() {
        String raw = "POST /api/orders/1042?q=laptop&next=/home&file=invoice.pdf HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"order_id\":1042,\"webhook_url\":\"https://hooks.example.com/cb\",\"role\":\"admin\"}";

        List<ParameterRiskAnalyzer.ParameterFinding> findings = ParameterRiskAnalyzer.analyzeRawHttpRequest(raw);

        assertTrue(findings.stream().anyMatch(f -> f.location() == ParameterRiskAnalyzer.Location.PATH
                && f.rule() == VulnCatalog.IDOR));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("q")
                && f.rule() == VulnCatalog.XSS));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("next")
                && f.rule() == VulnCatalog.OPEN_REDIRECT));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("file")
                && f.rule() == VulnCatalog.PATH_TRAVERSAL));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("order_id")
                && f.rule() == VulnCatalog.SQLI));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("webhook_url")
                && f.rule() == VulnCatalog.SSRF));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("role")
                && f.rule() == VulnCatalog.IDOR));

        String hints = ParameterRiskAnalyzer.formatCompactHintsForAi(findings);
        assertTrue(hints.contains("BURPAI-IDOR"));
        assertTrue(hints.contains("CWE-79"));
        assertTrue(hints.contains("CWE-918"));
        assertFalse(hints.contains("hooks.example.com"), "Nilai mentah parameter tidak boleh muncul di compact hints");
    }

    @Test
    void detectsFormParametersAndFormatsDetailedReportSafely() {
        String formReq = "POST /search HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "search=hello+world&user_id=77&password=MySecretFormPass99";

        List<ParameterRiskAnalyzer.ParameterFinding> findings = ParameterRiskAnalyzer.analyzeRawHttpRequest(formReq);
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("search") && f.rule() == VulnCatalog.XSS));
        assertTrue(findings.stream().anyMatch(f -> f.parameterName().equals("user_id") && f.rule() == VulnCatalog.IDOR));

        String report = ParameterRiskAnalyzer.formatDetailedReport("POST https://lab.local/search", findings);
        assertTrue(report.contains("PARAMETER RISK PROFILE & SAFE VALIDATION GUIDE"));
        assertFalse(report.contains("MySecretFormPass99"), "Nilai password mentah tidak boleh muncul di laporan");
    }
}
