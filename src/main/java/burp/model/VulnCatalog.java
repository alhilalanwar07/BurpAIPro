package burp.model;

import java.util.Locale;

/**
 * Standardized AppSec Vulnerability Catalog (CWE + OWASP WSTG/ASVS — §4 v2.1.1).
 * Single source of truth for SARIF ruleId, ReportExporter, ParameterRiskAnalyzer,
 * PassiveScanCheck consolidation, and Dashboard category charts.
 */
public enum VulnCatalog {
    IDOR(
            "BURPAI-IDOR",
            "CWE-639",
            "WSTG-ATHZ-04 / ASVS V4.1",
            "Broken Object Level Authorization / IDOR Indicator",
            "https://cwe.mitre.org/data/definitions/639.html"
    ),
    XSS(
            "BURPAI-XSS",
            "CWE-79",
            "WSTG-INPV-01 / ASVS V5.3",
            "Cross-Site Scripting (XSS) / Output Encoding Risk",
            "https://cwe.mitre.org/data/definitions/79.html"
    ),
    SQLI(
            "BURPAI-SQLI",
            "CWE-89",
            "WSTG-INPV-05 / ASVS V5.3",
            "SQL Injection / Parameterized Query Risk",
            "https://cwe.mitre.org/data/definitions/89.html"
    ),
    SSRF(
            "BURPAI-SSRF",
            "CWE-918",
            "WSTG-INPV-19 / ASVS V12.6",
            "Server-Side Request Forgery (SSRF) Risk",
            "https://cwe.mitre.org/data/definitions/918.html"
    ),
    PATH_TRAVERSAL(
            "BURPAI-PATH-TRAVERSAL",
            "CWE-22",
            "WSTG-ATHZ-01 / ASVS V12.3",
            "Path Traversal / File Access Validation Risk",
            "https://cwe.mitre.org/data/definitions/22.html"
    ),
    OPEN_REDIRECT(
            "BURPAI-OPEN-REDIRECT",
            "CWE-601",
            "WSTG-CLNT-04 / ASVS V5.1",
            "Unvalidated Open Redirect Risk",
            "https://cwe.mitre.org/data/definitions/601.html"
    ),
    MISSING_HSTS(
            "BURPAI-MISSING-HSTS",
            "CWE-319",
            "WSTG-CONF-07 / ASVS V14.4",
            "Missing Strict-Transport-Security (HSTS) Header",
            "https://cwe.mitre.org/data/definitions/319.html"
    ),
    MISSING_CSP(
            "BURPAI-MISSING-CSP",
            "CWE-693",
            "WSTG-CONF-12 / ASVS V14.4",
            "Missing or Weak Content-Security-Policy (CSP) Header",
            "https://cwe.mitre.org/data/definitions/693.html"
    ),
    MISSING_SECURITY_HEADERS(
            "BURPAI-MISSING-HEADERS",
            "CWE-693",
            "WSTG-CONF-07 / ASVS V14.4",
            "Missing HTTP Security Hardening Headers",
            "https://cwe.mitre.org/data/definitions/693.html"
    ),
    WEAK_COOKIE_FLAGS(
            "BURPAI-WEAK-COOKIE",
            "CWE-614",
            "WSTG-SESS-02 / ASVS V3.4",
            "Weak Cookie Security Attributes (Secure / HttpOnly / SameSite)",
            "https://cwe.mitre.org/data/definitions/614.html"
    ),
    SESSION_EXPIRY(
            "BURPAI-SESSION-AUTH",
            "CWE-613",
            "WSTG-SESS-06 / ASVS V3.2",
            "Session Management or Authentication Weaknesses",
            "https://cwe.mitre.org/data/definitions/613.html"
    ),
    SENSITIVE_DATA_EXPOSURE(
            "BURPAI-DATA-EXPOSURE",
            "CWE-200",
            "WSTG-INFO-05 / ASVS V8.3",
            "Sensitive Information Exposure in HTTP Traffic",
            "https://cwe.mitre.org/data/definitions/200.html"
    ),
    CSRF(
            "BURPAI-CSRF",
            "CWE-352",
            "WSTG-SESS-05 / ASVS V4.2",
            "Cross-Site Request Forgery (CSRF) Protection Risk",
            "https://cwe.mitre.org/data/definitions/352.html"
    ),
    CORS_MISCONFIG(
            "BURPAI-CORS",
            "CWE-942",
            "WSTG-CLNT-07 / ASVS V14.5",
            "Permissive Cross-Origin Resource Sharing (CORS) Configuration",
            "https://cwe.mitre.org/data/definitions/942.html"
    ),
    GENERIC_PASSIVE_FINDING(
            "BURPAI-GENERIC",
            "CWE-693",
            "WSTG-CONF-01 / ASVS V14.1",
            "Passive Security Configuration or Design Observation",
            "https://cwe.mitre.org/data/definitions/693.html"
    );

    private final String ruleId;
    private final String cweId;
    private final String owaspRef;
    private final String shortDescription;
    private final String helpUri;

    VulnCatalog(String ruleId, String cweId, String owaspRef, String shortDescription, String helpUri) {
        this.ruleId = ruleId;
        this.cweId = cweId;
        this.owaspRef = owaspRef;
        this.shortDescription = shortDescription;
        this.helpUri = helpUri;
    }

    public String ruleId() {
        return ruleId;
    }

    public String cweId() {
        return cweId;
    }

    public String owaspRef() {
        return owaspRef;
    }

    public String shortDescription() {
        return shortDescription;
    }

    public String helpUri() {
        return helpUri;
    }

    /**
     * Classifies free-form AI vulnerability name & evidence into a stable catalog rule.
     * Matches the primary {@code vulnName} first so secondary risk mentions inside {@code evidence}
     * (e.g. "missing HttpOnly increases XSS exposure") do not misclassify cookie findings as XSS.
     */
    public static VulnCatalog classify(String vulnName, String evidence) {
        VulnCatalog byTitle = classifySingle(vulnName);
        if (byTitle != null) {
            return byTitle;
        }
        VulnCatalog byEvidence = classifySingle(evidence);
        return byEvidence != null ? byEvidence : GENERIC_PASSIVE_FINDING;
    }

    private static VulnCatalog classifySingle(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String text = raw.toLowerCase(Locale.ROOT);

        if (text.contains("idor") || text.contains("bola") || text.contains("object level authorization")) {
            return IDOR;
        }
        if (text.contains("cookie") || text.contains("httponly") || text.contains("samesite")) {
            return WEAK_COOKIE_FLAGS;
        }
        if (text.contains("hsts") || text.contains("strict-transport-security")) {
            return MISSING_HSTS;
        }
        if (text.contains("csp") || text.contains("content-security-policy")) {
            return MISSING_CSP;
        }
        if (text.contains("cors") || text.contains("access-control-allow-origin")) {
            return CORS_MISCONFIG;
        }
        if (text.contains("xss") || text.contains("cross-site scripting") || text.contains("script injection")) {
            return XSS;
        }
        if (text.contains("sqli") || text.contains("sql injection")) {
            return SQLI;
        }
        if (text.contains("ssrf") || text.contains("server-side request forgery")) {
            return SSRF;
        }
        if (text.contains("path traversal") || text.contains("directory traversal") || text.contains("lfi")) {
            return PATH_TRAVERSAL;
        }
        if (text.contains("open redirect") || text.contains("unvalidated redirect")) {
            return OPEN_REDIRECT;
        }
        if (text.contains("csrf") || text.contains("cross-site request forgery")) {
            return CSRF;
        }
        if (text.contains("session") || text.contains("jwt") || text.contains("auth") || text.contains("401")) {
            return SESSION_EXPIRY;
        }
        if (text.contains("header") || text.contains("x-frame-options") || text.contains("x-content-type-options")) {
            return MISSING_SECURITY_HEADERS;
        }
        if (text.contains("sensitive") || text.contains("exposure") || text.contains("leak") || text.contains("disclosure")) {
            return SENSITIVE_DATA_EXPOSURE;
        }
        return null;
    }
}
