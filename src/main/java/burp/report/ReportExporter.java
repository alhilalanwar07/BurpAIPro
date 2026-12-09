package burp.report;

import burp.core.RequestFingerprinter;
import burp.core.Sanitizer;
import burp.model.FindingRecord;
import burp.model.VulnCatalog;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Multi-format Report Exporter (§4 #5 v2.1.1):
 * - Markdown (.md)
 * - Self-Contained HTML5 (.html) with strict XSS escaping
 * - CSV (.csv) with Excel/Sheets Formula Injection Guard
 * - JSON (.json)
 * - SARIF 2.1.0 (.sarif) with VulnCatalog rules & stable SHA-256 partialFingerprints
 */
public final class ReportExporter {
    public static final String TOOL_NAME = "BurpAI Pro";
    public static final String TOOL_VERSION = "2.1.0";
    public static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";

    private static final DateTimeFormatter ISO_UTC =
            DateTimeFormatter.ISO_INSTANT.withZone(ZoneOffset.UTC);

    public enum Format {
        HTML("HTML Report (.html)", "html"),
        MARKDOWN("Markdown Report (.md)", "md"),
        CSV("CSV Spreadsheet (.csv)", "csv"),
        SARIF("SARIF 2.1.0 (.sarif)", "sarif"),
        JSON("JSON Report (.json)", "json");

        private final String displayName;
        private final String extension;

        Format(String displayName, String extension) {
            this.displayName = displayName;
            this.extension = extension;
        }

        public String displayName() {
            return displayName;
        }

        public String extension() {
            return extension;
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    private ReportExporter() {
    }

    /**
     * Strict HTML entity escaping (prevents Stored XSS in generated HTML reports).
     */
    public static String escapeHtml(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    /**
     * RFC-4180 CSV quoting + Spreadsheet Formula Injection Guard (=, +, -, @, \t, \r).
     */
    public static String escapeCsv(String s) {
        String val = s == null ? "" : s;
        String q = val.replace("\"", "\"\"");
        if (!q.isEmpty() && "=+-@\t\r".indexOf(q.charAt(0)) >= 0) {
            q = "'" + q;
        }
        return "\"" + q + "\"";
    }

    public static void exportToFile(
            Format format,
            List<FindingRecord> records,
            String projectName,
            Path targetFile
    ) throws IOException {
        String content = render(format, records, projectName);
        Path parent = targetFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(targetFile, content, StandardCharsets.UTF_8);
    }

    public static String render(Format format, List<FindingRecord> records, String projectName) {
        return switch (format) {
            case MARKDOWN -> toMarkdown(records, projectName);
            case HTML -> toHtml(records, projectName);
            case CSV -> toCsv(records);
            case JSON -> toJson(records, projectName);
            case SARIF -> toSarif(records, projectName);
        };
    }

    public static String toMarkdown(List<FindingRecord> records, String projectName) {
        List<FindingRecord> sorted = sortBySeverityDesc(records);
        String proj = (projectName == null || projectName.isBlank()) ? "Authorized Assessment" : projectName.trim();
        Map<String, Integer> counts = countRisks(sorted);

        StringBuilder md = new StringBuilder(4096);
        md.append("# ").append(TOOL_NAME).append(" — Security Assessment Report\n\n");
        md.append("- **Project:** ").append(proj).append('\n');
        md.append("- **Generated (UTC):** ").append(ISO_UTC.format(Instant.now())).append('\n');
        md.append("- **Total Records:** ").append(sorted.size()).append("\n\n");

        md.append("## Executive Summary\n\n");
        md.append("| Severity | Count |\n|---|---:|\n");
        for (String level : List.of("Critical", "High", "Medium", "Low", "Info", "CLEAN")) {
            md.append("| ").append(level).append(" | ").append(counts.getOrDefault(level, 0)).append(" |\n");
        }
        md.append("\n## Findings\n\n");

        if (sorted.isEmpty()) {
            md.append("_Tidak ada temuan untuk diekspor._\n");
            return md.toString();
        }

        int idx = 1;
        for (FindingRecord r : sorted) {
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            String conf = r.confidence() >= 0 ? r.confidence() + "%" : "N/A";
            md.append("### ").append(idx++).append(". [").append(r.risk()).append("] ")
                    .append(r.vuln()).append('\n');
            md.append("- **Rule / CWE / OWASP:** `").append(rule.ruleId()).append("` | ")
                    .append(rule.cweId()).append(" | ").append(rule.owaspRef()).append('\n');
            md.append("- **Endpoint:** `").append(r.method()).append(' ').append(r.url()).append("`\n");
            md.append("- **Confidence:** ").append(conf)
                    .append(" | **Status:** ").append(r.status().displayName())
                    .append(" | **Time:** ").append(r.formattedFullTimestamp())
                    .append(" | **Cache:** ").append(r.fromCache() ? "HIT" : "LIVE").append("\n\n");

            md.append("**Evidence:**\n\n").append(r.evidence().isBlank() ? "-" : r.evidence()).append("\n\n");
            md.append("**Remediation (Fix):**\n\n").append(r.remediation().isBlank() ? "-" : r.remediation()).append("\n\n");
            md.append("**Safe Verification:**\n\n").append(r.verification().isBlank() ? "-" : r.verification()).append("\n\n");

            if (!r.sanitizedRequest().isBlank()) {
                md.append("<details><summary>Sanitized HTTP Request</summary>\n\n```http\n")
                        .append(r.sanitizedRequest().replace("```", "` ` `"))
                        .append("\n```\n</details>\n\n");
            }
            md.append("---\n\n");
        }
        return md.toString();
    }

    public static String toHtml(List<FindingRecord> records, String projectName) {
        List<FindingRecord> sorted = sortBySeverityDesc(records);
        String proj = escapeHtml((projectName == null || projectName.isBlank()) ? "Authorized Assessment" : projectName.trim());
        Map<String, Integer> counts = countRisks(sorted);

        StringBuilder html = new StringBuilder(8192);
        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")
                .append("<title>").append(TOOL_NAME).append(" Report — ").append(proj).append("</title>\n")
                .append("<style>\n")
                .append("body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f172a;color:#e2e8f0;line-height:1.55}\n")
                .append("header{background:#1e293b;padding:24px 32px;border-bottom:1px solid #334155}\n")
                .append("main{max-width:1120px;margin:24px auto;padding:0 20px 48px}\n")
                .append(".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:20px 0}\n")
                .append(".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px;text-align:center}\n")
                .append(".card .num{font-size:26px;font-weight:700}\n")
                .append(".finding{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:18px;margin-bottom:16px}\n")
                .append(".badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;color:#fff}\n")
                .append(".b-critical{background:#dc2626}.b-high{background:#ea580c}.b-medium{background:#ca8a04}.b-low{background:#2563eb}.b-info{background:#475569}.b-clean{background:#16a34a}\n")
                .append("code,pre{font-family:ui-monospace,Consolas,monospace;background:#0b1220;border:1px solid #334155;border-radius:6px}\n")
                .append("pre{padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:12px}\n")
                .append(".meta{color:#94a3b8;font-size:13px;margin:6px 0 12px}\n")
                .append("@media print{body{background:#fff;color:#111}header,.card,.finding{background:#fff;border-color:#cbd5e1}pre,code{background:#f8fafc;color:#111}}\n")
                .append("</style>\n</head>\n<body>\n")
                .append("<header><h1>").append(TOOL_NAME).append(" v").append(TOOL_VERSION)
                .append(" — Security Report</h1><div class=\"meta\">Project: <strong>").append(proj)
                .append("</strong> | Generated (UTC): ").append(escapeHtml(ISO_UTC.format(Instant.now())))
                .append(" | Total Records: ").append(sorted.size()).append("</div></header>\n<main>\n");

        html.append("<section class=\"cards\">");
        for (String level : List.of("Critical", "High", "Medium", "Low", "Info", "CLEAN")) {
            html.append("<div class=\"card\"><div class=\"num\">").append(counts.getOrDefault(level, 0))
                    .append("</div><div><span class=\"badge b-").append(level.toLowerCase(Locale.ROOT)).append("\">")
                    .append(escapeHtml(level)).append("</span></div></div>");
        }
        html.append("</section>\n");

        if (sorted.isEmpty()) {
            html.append("<p>Tidak ada temuan untuk diekspor.</p>");
        } else {
            int idx = 1;
            for (FindingRecord r : sorted) {
                VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
                String badgeClass = "b-" + r.risk().toLowerCase(Locale.ROOT);
                String conf = r.confidence() >= 0 ? r.confidence() + "%" : "N/A";
                html.append("<article class=\"finding\">")
                        .append("<h3>").append(idx++).append(". <span class=\"badge ").append(badgeClass).append("\">")
                        .append(escapeHtml(r.risk())).append("</span> ")
                        .append(escapeHtml(r.vuln())).append("</h3>")
                        .append("<div class=\"meta\"><code>").append(escapeHtml(rule.ruleId())).append("</code> | ")
                        .append(escapeHtml(rule.cweId())).append(" | ").append(escapeHtml(rule.owaspRef()))
                        .append(" | Conf: ").append(escapeHtml(conf))
                        .append(" | Status: ").append(escapeHtml(r.status().displayName()))
                        .append(" | ").append(escapeHtml(r.formattedFullTimestamp())).append("</div>")
                        .append("<p><strong>Endpoint:</strong> <code>")
                        .append(escapeHtml(r.method() + " " + r.url())).append("</code></p>")
                        .append("<p><strong>Evidence:</strong><br>").append(escapeHtml(r.evidence().isBlank() ? "-" : r.evidence())).append("</p>")
                        .append("<p><strong>Remediation:</strong><br>").append(escapeHtml(r.remediation().isBlank() ? "-" : r.remediation())).append("</p>")
                        .append("<p><strong>Safe Verification:</strong><br>").append(escapeHtml(r.verification().isBlank() ? "-" : r.verification())).append("</p>");
                if (!r.sanitizedRequest().isBlank()) {
                    html.append("<details><summary>Sanitized HTTP Request</summary><pre>")
                            .append(escapeHtml(r.sanitizedRequest())).append("</pre></details>");
                }
                html.append("</article>\n");
            }
        }
        html.append("</main>\n</body>\n</html>\n");
        return html.toString();
    }

    public static String toCsv(List<FindingRecord> records) {
        List<FindingRecord> sorted = sortBySeverityDesc(records);
        StringBuilder csv = new StringBuilder(2048);
        csv.append("Timestamp,Method,Host,URL,Risk,Confidence,RuleID,CWE,OWASP,Vulnerability,Status,FromCache,Evidence,Remediation\n");
        for (FindingRecord r : sorted) {
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            csv.append(escapeCsv(r.formattedFullTimestamp())).append(',')
                    .append(escapeCsv(r.method())).append(',')
                    .append(escapeCsv(r.host())).append(',')
                    .append(escapeCsv(r.url())).append(',')
                    .append(escapeCsv(r.risk())).append(',')
                    .append(escapeCsv(r.confidence() >= 0 ? String.valueOf(r.confidence()) : "")).append(',')
                    .append(escapeCsv(rule.ruleId())).append(',')
                    .append(escapeCsv(rule.cweId())).append(',')
                    .append(escapeCsv(rule.owaspRef())).append(',')
                    .append(escapeCsv(r.vuln())).append(',')
                    .append(escapeCsv(r.status().displayName())).append(',')
                    .append(escapeCsv(r.fromCache() ? "HIT" : "LIVE")).append(',')
                    .append(escapeCsv(r.evidence())).append(',')
                    .append(escapeCsv(r.remediation())).append('\n');
        }
        return csv.toString();
    }

    public static String toJson(List<FindingRecord> records, String projectName) {
        List<FindingRecord> sorted = sortBySeverityDesc(records);
        String proj = (projectName == null || projectName.isBlank()) ? "Authorized Assessment" : projectName.trim();
        Map<String, Integer> counts = countRisks(sorted);

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\n");
        sb.append("  \"tool\": \"").append(TOOL_NAME).append("\",\n");
        sb.append("  \"version\": \"").append(TOOL_VERSION).append("\",\n");
        sb.append("  \"project\": \"").append(Sanitizer.jsonEscape(proj)).append("\",\n");
        sb.append("  \"generatedAt\": \"").append(ISO_UTC.format(Instant.now())).append("\",\n");
        sb.append("  \"summary\": {");
        sb.append("\"total\": ").append(sorted.size())
                .append(", \"critical\": ").append(counts.getOrDefault("Critical", 0))
                .append(", \"high\": ").append(counts.getOrDefault("High", 0))
                .append(", \"medium\": ").append(counts.getOrDefault("Medium", 0))
                .append(", \"low\": ").append(counts.getOrDefault("Low", 0))
                .append(", \"info\": ").append(counts.getOrDefault("Info", 0))
                .append(", \"clean\": ").append(counts.getOrDefault("CLEAN", 0))
                .append("},\n");
        sb.append("  \"findings\": [\n");
        for (int i = 0; i < sorted.size(); i++) {
            FindingRecord r = sorted.get(i);
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            sb.append("    {")
                    .append("\"id\": \"").append(Sanitizer.jsonEscape(r.id())).append("\", ")
                    .append("\"timestamp\": \"").append(Sanitizer.jsonEscape(r.formattedFullTimestamp())).append("\", ")
                    .append("\"method\": \"").append(Sanitizer.jsonEscape(r.method())).append("\", ")
                    .append("\"url\": \"").append(Sanitizer.jsonEscape(r.url())).append("\", ")
                    .append("\"risk\": \"").append(Sanitizer.jsonEscape(r.risk())).append("\", ")
                    .append("\"confidence\": ").append(r.confidence()).append(", ")
                    .append("\"ruleId\": \"").append(Sanitizer.jsonEscape(rule.ruleId())).append("\", ")
                    .append("\"cwe\": \"").append(Sanitizer.jsonEscape(rule.cweId())).append("\", ")
                    .append("\"owasp\": \"").append(Sanitizer.jsonEscape(rule.owaspRef())).append("\", ")
                    .append("\"vuln\": \"").append(Sanitizer.jsonEscape(r.vuln())).append("\", ")
                    .append("\"status\": \"").append(Sanitizer.jsonEscape(r.status().name())).append("\", ")
                    .append("\"fromCache\": ").append(r.fromCache()).append(", ")
                    .append("\"evidence\": \"").append(Sanitizer.jsonEscape(r.evidence())).append("\", ")
                    .append("\"remediation\": \"").append(Sanitizer.jsonEscape(r.remediation())).append("\", ")
                    .append("\"verification\": \"").append(Sanitizer.jsonEscape(r.verification())).append("\"")
                    .append("}").append(i + 1 < sorted.size() ? "," : "").append('\n');
        }
        sb.append("  ]\n}\n");
        return sb.toString();
    }

    /**
     * Generates a SARIF 2.1.0 document ready for GitHub Code Scanning / CI-CD security pipelines.
     * Excludes CLEAN entries and emits VulnCatalog rules[] + SHA-256 partialFingerprints.
     */
    public static String toSarif(List<FindingRecord> records, String projectName) {
        List<FindingRecord> findings = new ArrayList<>();
        for (FindingRecord r : sortBySeverityDesc(records)) {
            if (!r.isClean()) {
                findings.add(r);
            }
        }

        Map<String, VulnCatalog> usedRules = new LinkedHashMap<>();
        for (FindingRecord r : findings) {
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            usedRules.putIfAbsent(rule.ruleId(), rule);
        }

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\n");
        sb.append("  \"$schema\": \"").append(SARIF_SCHEMA).append("\",\n");
        sb.append("  \"version\": \"2.1.0\",\n");
        sb.append("  \"runs\": [\n");
        sb.append("    {\n");
        sb.append("      \"tool\": {\n");
        sb.append("        \"driver\": {\n");
        sb.append("          \"name\": \"").append(TOOL_NAME).append("\",\n");
        sb.append("          \"version\": \"").append(TOOL_VERSION).append("\",\n");
        sb.append("          \"informationUri\": \"https://portswigger.net/burp\",\n");
        sb.append("          \"rules\": [\n");

        List<VulnCatalog> ruleList = new ArrayList<>(usedRules.values());
        for (int i = 0; i < ruleList.size(); i++) {
            VulnCatalog rule = ruleList.get(i);
            sb.append("            {\n")
                    .append("              \"id\": \"").append(Sanitizer.jsonEscape(rule.ruleId())).append("\",\n")
                    .append("              \"name\": \"").append(Sanitizer.jsonEscape(rule.name())).append("\",\n")
                    .append("              \"shortDescription\": { \"text\": \"").append(Sanitizer.jsonEscape(rule.shortDescription())).append("\" },\n")
                    .append("              \"helpUri\": \"").append(Sanitizer.jsonEscape(rule.helpUri())).append("\",\n")
                    .append("              \"properties\": { \"tags\": [\"security\", \"")
                    .append(Sanitizer.jsonEscape(rule.cweId())).append("\", \"")
                    .append(Sanitizer.jsonEscape(rule.owaspRef())).append("\"] }\n")
                    .append("            }").append(i + 1 < ruleList.size() ? "," : "").append('\n');
        }

        sb.append("          ]\n");
        sb.append("        }\n");
        sb.append("      },\n");
        sb.append("      \"results\": [\n");

        for (int i = 0; i < findings.size(); i++) {
            FindingRecord r = findings.get(i);
            VulnCatalog rule = VulnCatalog.classify(r.vuln(), r.evidence());
            String level = sarifLevel(r.risk());
            String partialFp = RequestFingerprinter.sha256Hex(rule.ruleId() + "|" + r.url() + "|" + r.evidence());
            String message = r.vuln() + " — Evidence: " + (r.evidence().isBlank() ? "-" : r.evidence())
                    + " | Fix: " + (r.remediation().isBlank() ? "-" : r.remediation());

            sb.append("        {\n")
                    .append("          \"ruleId\": \"").append(Sanitizer.jsonEscape(rule.ruleId())).append("\",\n")
                    .append("          \"level\": \"").append(level).append("\",\n")
                    .append("          \"message\": { \"text\": \"").append(Sanitizer.jsonEscape(message)).append("\" },\n")
                    .append("          \"locations\": [\n")
                    .append("            {\n")
                    .append("              \"physicalLocation\": {\n")
                    .append("                \"artifactLocation\": { \"uri\": \"").append(Sanitizer.jsonEscape(r.url())).append("\" }\n")
                    .append("              }\n")
                    .append("            }\n")
                    .append("          ],\n")
                    .append("          \"partialFingerprints\": {\n")
                    .append("            \"primaryLocationLineHash\": \"").append(partialFp).append("\"\n")
                    .append("          },\n")
                    .append("          \"properties\": {\n")
                    .append("            \"risk\": \"").append(Sanitizer.jsonEscape(r.risk())).append("\",\n")
                    .append("            \"confidence\": ").append(r.confidence()).append(",\n")
                    .append("            \"status\": \"").append(Sanitizer.jsonEscape(r.status().name())).append("\",\n")
                    .append("            \"cwe\": \"").append(Sanitizer.jsonEscape(rule.cweId())).append("\",\n")
                    .append("            \"owasp\": \"").append(Sanitizer.jsonEscape(rule.owaspRef())).append("\"\n")
                    .append("          }\n")
                    .append("        }").append(i + 1 < findings.size() ? "," : "").append('\n');
        }

        sb.append("      ]\n");
        sb.append("    }\n");
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String sarifLevel(String risk) {
        return switch (risk == null ? "" : risk.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            default -> "note";
        };
    }

    private static int severityRank(String risk) {
        return switch (risk == null ? "" : risk.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 0;
            case "HIGH" -> 1;
            case "MEDIUM" -> 2;
            case "LOW" -> 3;
            case "INFO" -> 4;
            default -> 5;
        };
    }

    private static List<FindingRecord> sortBySeverityDesc(List<FindingRecord> records) {
        if (records == null || records.isEmpty()) {
            return List.of();
        }
        List<FindingRecord> copy = new ArrayList<>(records);
        copy.sort(Comparator.comparingInt((FindingRecord r) -> severityRank(r.risk()))
                .thenComparing(Comparator.comparingLong(FindingRecord::timestampMillis).reversed()));
        return copy;
    }

    private static Map<String, Integer> countRisks(List<FindingRecord> records) {
        Map<String, Integer> map = new LinkedHashMap<>();
        for (FindingRecord r : records) {
            map.merge(r.risk(), 1, Integer::sum);
        }
        return map;
    }
}
