package burp.core;

import burp.model.VulnCatalog;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ParameterRiskAnalyzer (Feature #7 — Defensive Parameter Risk Profiler & Safe Validation Guide):
 * Runs locally in ~0ms (zero AI tokens, works offline) to classify HTTP parameters across
 * PATH, QUERY, FORM, and JSON body by name semantics and value TYPETAG, mapping each indicator
 * to VulnCatalog (CWE + OWASP WSTG/ASVS) with concrete defensive coding & safe verification guidance.
 *
 * Raw parameter values are NEVER included in findings or AI hints.
 */
public final class ParameterRiskAnalyzer {
    public static final int MAX_HINTS_CHARS = 2_000;

    private static final Pattern JSON_KV_RE = Pattern.compile(
            "\"([^\"\\\\]+)\"\\s*:\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|(-?\\d+(?:\\.\\d+)?|true|false|null))"
    );
    private static final Pattern NUMERIC_SEG_RE = Pattern.compile("^\\d+$");
    private static final Pattern UUID_SEG_RE = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );

    private static final Set<String> ID_NAMES = Set.of(
            "id", "uid", "pid", "oid", "user_id", "userid", "account_id", "accountid",
            "order_id", "orderid", "invoice_id", "invoiceid", "doc_id", "docid",
            "item_id", "itemid", "member_id", "profile_id", "customer_id", "tenant_id"
    );
    private static final Set<String> TEXT_SEARCH_NAMES = Set.of(
            "q", "query", "search", "keyword", "term", "comment", "message", "msg",
            "name", "title", "bio", "description", "desc", "note", "notes", "content", "html", "body", "feedback"
    );
    private static final Set<String> REDIRECT_NAMES = Set.of(
            "redirect", "redirect_uri", "redirect_url", "next", "return", "return_url",
            "return_to", "goto", "dest", "destination", "continue", "back"
    );
    private static final Set<String> SSRF_URL_NAMES = Set.of(
            "url", "uri", "callback", "callback_url", "webhook", "webhook_url",
            "fetch", "proxy", "image_url", "avatar_url", "feed", "endpoint", "target_url", "link"
    );
    private static final Set<String> PATH_FILE_NAMES = Set.of(
            "file", "filename", "filepath", "path", "dir", "folder", "template",
            "page", "doc", "document", "download", "export", "report", "view", "include"
    );
    private static final Set<String> PRIVILEGE_LOGIC_NAMES = Set.of(
            "role", "roles", "is_admin", "isadmin", "admin", "privilege", "permission",
            "permissions", "price", "amount", "discount", "balance", "credit", "status", "verified"
    );

    public enum Location {
        PATH, QUERY, FORM, JSON
    }

    public record ParameterFinding(
            String parameterName,
            Location location,
            String typeTag,
            VulnCatalog rule,
            String rationale,
            String defensiveFix,
            String safeVerification
    ) {
    }

    private ParameterRiskAnalyzer() {
    }

    public static List<ParameterFinding> analyzeRawHttpRequest(String rawHttpRequest) {
        if (rawHttpRequest == null || rawHttpRequest.isBlank()) {
            return List.of();
        }
        int sepIdx = rawHttpRequest.indexOf("\r\n\r\n");
        int sepLen = 4;
        if (sepIdx < 0) {
            sepIdx = rawHttpRequest.indexOf("\n\n");
            sepLen = 2;
        }
        String head = sepIdx >= 0 ? rawHttpRequest.substring(0, sepIdx) : rawHttpRequest;
        String body = sepIdx >= 0 ? rawHttpRequest.substring(sepIdx + sepLen) : "";

        String[] lines = head.split("\\r?\\n");
        String target = "/";
        if (lines.length > 0) {
            String[] parts = lines[0].trim().split("\\s+");
            if (parts.length >= 2) {
                target = parts[1];
            }
        }

        String path = target;
        String query = "";
        int qIdx = target.indexOf('?');
        if (qIdx >= 0) {
            path = target.substring(0, qIdx);
            query = target.substring(qIdx + 1);
        }

        String contentType = PayloadGuard.extractContentTypeFromRawHttp(head);
        List<ParameterFinding> findings = new ArrayList<>();
        Set<String> seenKeys = new LinkedHashSet<>();

        analyzePathSegments(path, findings, seenKeys);
        analyzeKeyValuePairs(query, Location.QUERY, findings, seenKeys);

        if (!body.isBlank()) {
            if (contentType.contains("application/x-www-form-urlencoded")) {
                analyzeKeyValuePairs(body.trim(), Location.FORM, findings, seenKeys);
            } else if (contentType.contains("json") || body.trim().startsWith("{")) {
                analyzeJsonBody(body, findings, seenKeys);
            }
        }
        return List.copyOf(findings);
    }

    public static String formatCompactHintsForAi(List<ParameterFinding> findings) {
        if (findings == null || findings.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (ParameterFinding f : findings) {
            String shortRationale = f.rationale().length() > 96
                    ? f.rationale().substring(0, 96) + "..."
                    : f.rationale();
            String line = String.format(
                    "- [%s] param='%s' (type=%s) -> %s (%s / %s): %s%n",
                    f.location(), f.parameterName(), f.typeTag(),
                    f.rule().ruleId(), f.rule().cweId(), f.rule().owaspRef(), shortRationale
            );
            if (sb.length() + line.length() > MAX_HINTS_CHARS) {
                break;
            }
            sb.append(line);
        }
        return sb.toString().trim();
    }

    public static String formatDetailedReport(String requestLabel, List<ParameterFinding> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== PARAMETER RISK PROFILE & SAFE VALIDATION GUIDE (LOCAL 0ms) ===\n")
                .append("Target: ").append(requestLabel == null ? "-" : requestLabel).append('\n')
                .append("Total Indikator Parameter: ").append(findings == null ? 0 : findings.size()).append("\n\n");

        if (findings == null || findings.isEmpty()) {
            sb.append("Tidak ditemukan parameter berisiko tinggi pada path/query/body request ini.\n")
                    .append("Tetap pastikan validasi input allowlist & header keamanan server aktif.");
            return sb.toString();
        }

        int i = 1;
        for (ParameterFinding f : findings) {
            sb.append(i++).append(". Parameter `").append(f.parameterName()).append("` [")
                    .append(f.location()).append(" | type=").append(f.typeTag()).append("]\n")
                    .append("   - Catalog     : ").append(f.rule().ruleId())
                    .append(" | ").append(f.rule().cweId())
                    .append(" | ").append(f.rule().owaspRef()).append('\n')
                    .append("   - Risiko      : ").append(f.rationale()).append('\n')
                    .append("   - Perbaikan   : ").append(f.defensiveFix()).append('\n')
                    .append("   - Verifikasi  : ").append(f.safeVerification()).append("\n\n");
        }
        return sb.toString();
    }

    private static void analyzePathSegments(String path, List<ParameterFinding> out, Set<String> seen) {
        if (path == null || path.isBlank()) {
            return;
        }
        String[] segments = path.split("/");
        for (int i = 0; i < segments.length; i++) {
            String seg = segments[i];
            if (seg.isEmpty()) {
                continue;
            }
            boolean isNum = NUMERIC_SEG_RE.matcher(seg).matches();
            boolean isUuid = UUID_SEG_RE.matcher(seg).matches();
            if (isNum || isUuid) {
                String resource = (i > 0 && !segments[i - 1].isEmpty()) ? segments[i - 1] : "resource";
                String name = resource + "/{" + (isNum ? "id:num" : "id:uuid") + "}";
                addUnique(out, seen, new ParameterFinding(
                        name,
                        Location.PATH,
                        isNum ? "NUM" : "UUID",
                        VulnCatalog.IDOR,
                        "Identifier objek langsung di URL path (" + (isNum ? "sequential numeric" : "UUID") + ") berisiko BOLA/IDOR jika otorisasi kepemilikan tidak dicek.",
                        "Validasi kepemilikan objek di server (ownerId == authenticatedUserId) sebelum membaca/mengubah data; gunakan RBAC/ABAC terpusat.",
                        "Uji dengan 2 akun authorized di lingkungan lab: pastikan akses silang mengembalikan HTTP 403/404 dan tambahkan unit test authorization."
                ));
            }
        }
    }

    private static void analyzeKeyValuePairs(String rawPairs, Location loc, List<ParameterFinding> out, Set<String> seen) {
        if (rawPairs == null || rawPairs.isBlank()) {
            return;
        }
        for (String pair : rawPairs.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq >= 0 ? urlDecodeSafe(pair.substring(0, eq)).trim() : urlDecodeSafe(pair).trim();
            String val = eq >= 0 ? urlDecodeSafe(pair.substring(eq + 1)) : "";
            if (!name.isEmpty()) {
                classifyParameter(name, val, loc, out, seen);
            }
        }
    }

    private static void analyzeJsonBody(String jsonBody, List<ParameterFinding> out, Set<String> seen) {
        Matcher m = JSON_KV_RE.matcher(jsonBody);
        while (m.find()) {
            String key = m.group(1);
            String val = m.group(2) != null ? m.group(2) : (m.group(3) != null ? m.group(3) : "");
            if (key != null && !key.isBlank()) {
                classifyParameter(key.trim(), val, Location.JSON, out, seen);
            }
        }
    }

    private static void classifyParameter(
            String name,
            String value,
            Location location,
            List<ParameterFinding> out,
            Set<String> seen
    ) {
        String lower = name.toLowerCase(Locale.ROOT);
        String typeTag = RequestFingerprinter.classifyType(value);

        // 1. Open Redirect
        if (REDIRECT_NAMES.contains(lower)) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.OPEN_REDIRECT,
                    "Parameter redirect dapat disalahgunakan untuk Open Redirect bila menerima domain eksternal tak tervalidasi.",
                    "Batasi tujuan redirect hanya ke relative path lokal (dimulai '/' tunggal) atau strict host allowlist.",
                    "Verifikasi di unit test bahwa URL eksternal ditolak dan diarahkan ke default route aman."
            ));
        }

        // 2. SSRF (berdasarkan nama atau value bertipe URL)
        if (SSRF_URL_NAMES.contains(lower) || ("URL".equals(typeTag) && !REDIRECT_NAMES.contains(lower))) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.SSRF,
                    "Parameter berisi URL/callback berisiko SSRF jika server melakukan outbound HTTP request berdasarkan input ini.",
                    "Terapkan allowlist domain/skema (https), blokir IP privat/loopback/metadata (127.0.0.0/8, 169.254.169.254, 10.0.0.0/8), dan nonaktifkan arbitrary redirect.",
                    "Review kode HTTP client outbound dan tambahkan unit test yang memastikan IP internal/metadata diblokir."
            ));
        }

        // 3. Path Traversal / File Access
        if (PATH_FILE_NAMES.contains(lower) || "PATH".equals(typeTag)) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.PATH_TRAVERSAL,
                    "Parameter nama file/path berisiko Path Traversal jika digabung langsung dengan operasi filesystem.",
                    "Gunakan ID file ter-mapping (allowlist di DB) atau validasi canonical path (target.normalize().startsWith(baseDir)) dan tolak karakter '..' / separator.",
                    "Tambahkan unit test validasi path untuk memastikan akses di luar direktori dasar selalu ditolak."
            ));
        }

        // 4. IDOR & SQLi pada Numeric / Object IDs
        boolean isIdName = ID_NAMES.contains(lower) || lower.endsWith("_id") || lower.endsWith("id");
        if (isIdName && ("NUM".equals(typeTag) || "UUID".equals(typeTag) || ID_NAMES.contains(lower))) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.IDOR,
                    "Identifier objek (" + typeTag + ") berisiko BOLA/IDOR jika endpoint tidak memverifikasi kepemilikan resource.",
                    "Periksa otorisasi kepemilikan di layer service/query (WHERE id = ? AND owner_id = ?) untuk setiap operasi baca/ubah.",
                    "Verifikasi dengan 2 akun uji authorized bahwa akses resource milik akun lain mengembalikan HTTP 403/404."
            ));
            if ("NUM".equals(typeTag)) {
                addUnique(out, seen, new ParameterFinding(
                        name, location, typeTag, VulnCatalog.SQLI,
                        "Parameter ID numerik sering masuk klausa WHERE/ORDER BY; rentan SQLi jika memakai string concatenation.",
                        "Parse ketat ke integer/long dan gunakan PreparedStatement / parameterized query tanpa interpolasi string.",
                        "Audit query DAO/repository terkait untuk memastikan 100% bind parameter digunakan."
                ));
            }
        }

        // 5. XSS / Output Encoding pada parameter teks/search
        if (TEXT_SEARCH_NAMES.contains(lower)) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.XSS,
                    "Parameter teks/pencarian sering direfleksikan atau disimpan ke HTML/DOM; berisiko XSS tanpa encoding kontekstual.",
                    "Gunakan context-aware output encoding (auto-escaping template engine), sanitasi HTML dengan allowlist bila rich-text, serta header CSP ketat.",
                    "Cek response HTML/JSON & tambahkan unit test memastikan karakter <, >, \", ' ter-encode dengan benar."
            ));
        }

        // 6. Mass Assignment / Privilege / Price Integrity
        if (PRIVILEGE_LOGIC_NAMES.contains(lower)) {
            addUnique(out, seen, new ParameterFinding(
                    name, location, typeTag, VulnCatalog.IDOR,
                    "Field sensitif bisnis/hak akses ('" + name + "') diterima dari klien — berisiko Mass Assignment atau manipulasi business logic.",
                    "Gunakan DTO input eksplisit (allowlist field), abaikan field role/price dari klien, dan hitung nilai/otorisasi sepenuhnya di server.",
                    "Tambahkan integration test memastikan pengiriman field privilege/price dari klien diabaikan atau ditolak (HTTP 400/403)."
            ));
        }
    }

    private static void addUnique(List<ParameterFinding> out, Set<String> seen, ParameterFinding finding) {
        String key = finding.location() + "|" + finding.parameterName().toLowerCase(Locale.ROOT) + "|" + finding.rule().ruleId();
        if (seen.add(key)) {
            out.add(finding);
        }
    }

    private static String urlDecodeSafe(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return s;
        }
    }
}
