package burp.core;

import burp.report.ReportExporter;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive API Surface, OpenAPI/Swagger & GraphQL Inventory Extractor (Feature #12 — BurpAI Pro v2.1.1).
 *
 * <p>Pure passive analysis of observed HTTP exchanges and JavaScript/JSON responses:
 * never sends outbound requests and never generates offensive attack/fuzzing wordlists.
 * Records only structural asset metadata (endpoints, parameter names, OpenAPI specs, and
 * passively observed GraphQL schemas) — raw secret values are NEVER stored.</p>
 */
public final class ApiSurfaceExtractor {
    public static final int DEFAULT_MAX_ENTRIES = 3_000;
    public static final int MAX_BODY_SCAN_CHARS = 65_536;
    private static final int MAX_OPENAPI_PATHS_PER_SPEC = 200;
    private static final int MAX_JS_ROUTES_PER_FILE = 120;
    private static final int MAX_PARAMS_PER_EXCHANGE = 60;

    private static final DateTimeFormatter ISO_UTC =
            DateTimeFormatter.ISO_INSTANT.withZone(ZoneOffset.UTC);

    private static final Set<String> STATIC_ASSET_EXTS = Set.of(
            ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webp", ".map", ".pdf"
    );

    private static final Pattern JS_API_ROUTE_RE = Pattern.compile(
            "['\"`](/(?:api|v[1-9]\\d*|graphql|gql|auth|oauth|oauth2|admin|internal|rest|rpc|swagger|openapi|health|metrics|webhook|webhooks)(?:/[a-zA-Z0-9_.:${}-]+)*/?)['\"`]"
    );
    private static final Pattern JSON_KEY_RE = Pattern.compile("\"([a-zA-Z0-9_.-]{1,64})\"\\s*:");
    private static final Pattern OPENAPI_JSON_RE = Pattern.compile("\"(openapi|swagger)\"\\s*:\\s*\"([0-9]+\\.[0-9]+[^\"]*)\"");
    private static final Pattern OPENAPI_YAML_RE = Pattern.compile("(?m)^(openapi|swagger)\\s*:\\s*[\"']?([0-9]+\\.[0-9]+[^\"'\\r\\n]*)[\"']?");
    private static final Pattern OPENAPI_PATH_JSON_RE = Pattern.compile("\"(/[a-zA-Z0-9_./:{}-]{1,160})\"\\s*:\\s*\\{");
    private static final Pattern OPENAPI_PATH_YAML_RE = Pattern.compile("(?m)^\\s{2}(/[a-zA-Z0-9_./:{}-]{1,160})\\s*:\\s*$");
    private static final Pattern GRAPHQL_OP_NAME_RE = Pattern.compile("\"operationName\"\\s*:\\s*\"([a-zA-Z0-9_]{1,80})\"");
    private static final Pattern GRAPHQL_SCHEMA_TYPE_RE = Pattern.compile("\"kind\"\\s*:\\s*\"(OBJECT|INPUT_OBJECT|MUTATION|QUERY)\"[^\\{\\}]*?\"name\"\\s*:\\s*\"([a-zA-Z0-9_]{1,64})\"|\"name\"\\s*:\\s*\"([a-zA-Z0-9_]{1,64})\"[^\\{\\}]*?\"kind\"\\s*:\\s*\"(OBJECT|INPUT_OBJECT)\"");

    public enum EntryKind {
        HTTP_ENDPOINT("HTTP Endpoint"),
        JS_ROUTE("JS Route"),
        OPENAPI_SPEC("OpenAPI / Swagger Spec"),
        OPENAPI_PATH("OpenAPI Declared Path"),
        GRAPHQL_ENDPOINT("GraphQL Endpoint"),
        GRAPHQL_INTROSPECTION("GraphQL Introspection"),
        PARAMETER("Parameter Name");

        private final String displayName;

        EntryKind(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    public enum ExportFormat {
        MARKDOWN("Markdown Inventory (.md)", "md"),
        CSV("CSV Spreadsheet (.csv)", "csv"),
        JSON("JSON Inventory (.json)", "json");

        private final String displayName;
        private final String extension;

        ExportFormat(String displayName, String extension) {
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

    public record SurfaceEntry(
            String key,
            String host,
            EntryKind kind,
            String method,
            String pathOrName,
            String source,
            String detail,
            long firstSeenMillis,
            long lastSeenMillis,
            int seenCount
    ) {
        SurfaceEntry increment(long nowMillis, String extraDetail) {
            String mergedDetail = (detail == null || detail.isBlank()) ? safe(extraDetail) : detail;
            return new SurfaceEntry(
                    key, host, kind, method, pathOrName, source, mergedDetail,
                    firstSeenMillis, nowMillis, seenCount + 1
            );
        }
    }

    public record InventoryStats(
            int totalEntries,
            int distinctHosts,
            int httpEndpoints,
            int jsRoutes,
            int openApiItems,
            int graphQlItems,
            int parameterNames
    ) {
        public String formatSummary() {
            return String.format(
                    "Total: %d | Hosts: %d | HTTP: %d | JS: %d | OpenAPI: %d | GraphQL: %d | Params: %d",
                    totalEntries, distinctHosts, httpEndpoints, jsRoutes, openApiItems, graphQlItems, parameterNames
            );
        }
    }

    private final int maxEntries;
    private final Map<String, SurfaceEntry> entries;
    private final CopyOnWriteArrayList<Runnable> listeners = new CopyOnWriteArrayList<>();

    public ApiSurfaceExtractor() {
        this(DEFAULT_MAX_ENTRIES);
    }

    public ApiSurfaceExtractor(int maxEntries) {
        this.maxEntries = Math.max(32, maxEntries);
        int initCap = Math.min(256, this.maxEntries);
        this.entries = new LinkedHashMap<>(initCap, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, SurfaceEntry> eldest) {
                return size() > ApiSurfaceExtractor.this.maxEntries;
            }
        };
    }

    public void addChangeListener(Runnable listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    private void notifyListeners() {
        for (Runnable r : listeners) {
            try {
                r.run();
            } catch (Exception ignored) {
            }
        }
    }

    /**
     * Passively ingests a single HTTP request/response pair and extracts structural API inventory items.
     *
     * @return number of newly added or updated inventory entries
     */
    public int ingestHttpExchange(
            String host,
            String method,
            String rawUrl,
            String rawRequest,
            String rawResponse
    ) {
        String normHost = safeLower(host);
        if (normHost.isEmpty()) {
            normHost = extractHostFromUrl(rawUrl);
        }
        if (normHost.isEmpty()) {
            normHost = "unknown-host";
        }

        String normMethod = (method == null || method.isBlank()) ? "GET" : method.trim().toUpperCase(Locale.ROOT);
        String rawPath = extractPathFromUrl(rawUrl);
        String query = extractQueryFromUrl(rawUrl);
        String normPath = RequestFingerprinter.normalizePath(rawPath);

        if (isStaticAssetPath(rawPath)) {
            return 0;
        }

        long now = System.currentTimeMillis();
        int touched = 0;

        // 1. Observed HTTP endpoint (skip pure .js static files as API endpoints, still scan body below)
        boolean isJsFile = rawPath.toLowerCase(Locale.ROOT).endsWith(".js")
                || rawPath.toLowerCase(Locale.ROOT).endsWith(".mjs");
        if (!isJsFile) {
            touched += upsert(normHost, EntryKind.HTTP_ENDPOINT, normMethod, normPath, "Proxy/Repeater",
                    "Observed live endpoint", now);
        }

        // 2. Query & Body parameter NAMES only (never store values/secrets)
        Set<String> paramNames = new LinkedHashSet<>();
        extractQueryParamNames(query, paramNames);
        String reqBody = extractBody(rawRequest);
        String reqContentType = PayloadGuard.extractContentTypeFromRawHttp(rawRequest);
        if (reqContentType.contains("json") || reqBody.trim().startsWith("{")) {
            extractJsonKeys(reqBody, paramNames);
        } else if (reqContentType.contains("x-www-form-urlencoded")) {
            extractQueryParamNames(reqBody, paramNames);
        }

        int paramCount = 0;
        for (String param : paramNames) {
            if (paramCount++ >= MAX_PARAMS_PER_EXCHANGE) {
                break;
            }
            touched += upsert(normHost, EntryKind.PARAMETER, normMethod, param, normPath,
                    "Observed parameter name on " + normMethod + " " + normPath, now);
        }

        // 3. Passive GraphQL request detection
        String lowerPath = normPath.toLowerCase(Locale.ROOT);
        boolean isGraphQlReq = lowerPath.contains("graphql")
                || (reqBody.contains("\"query\"") && (reqBody.contains("operationName") || reqBody.contains("__schema") || reqBody.contains("mutation")));
        if (isGraphQlReq) {
            Matcher opMatcher = GRAPHQL_OP_NAME_RE.matcher(reqBody);
            String opName = opMatcher.find() ? opMatcher.group(1) : "";
            String target = opName.isEmpty() ? normPath : (normPath + " [" + opName + "]");
            touched += upsert(normHost, EntryKind.GRAPHQL_ENDPOINT, normMethod, target, normPath,
                    "GraphQL API endpoint observed passively", now);
        }

        // 4. Inspect Response body (OpenAPI/Swagger, GraphQL Introspection, JS routes)
        if (rawResponse != null && !rawResponse.isBlank()) {
            String respCt = PayloadGuard.extractContentTypeFromRawHttp(rawResponse);
            if (!PayloadGuard.isBinaryContentType(respCt)) {
                String respBody = extractBody(rawResponse);
                if (!respBody.isBlank()) {
                    String scanBody = respBody.length() > MAX_BODY_SCAN_CHARS
                            ? respBody.substring(0, MAX_BODY_SCAN_CHARS)
                            : respBody;

                    touched += detectOpenApiSpec(normHost, normPath, respCt, scanBody, now);
                    touched += detectGraphQlIntrospection(normHost, normPath, scanBody, now);

                    boolean looksJsOrHtml = isJsFile
                            || respCt.contains("javascript")
                            || respCt.contains("ecmascript")
                            || respCt.contains("html");
                    if (looksJsOrHtml) {
                        touched += extractJsRoutes(normHost, normPath, scanBody, now);
                    }
                }
            }
        }

        if (touched > 0) {
            notifyListeners();
        }
        return touched;
    }

    private int detectOpenApiSpec(String host, String sourcePath, String contentType, String body, long now) {
        String trimmed = body.trim();
        boolean hasPaths = body.contains("\"paths\"") || body.contains("\npaths:") || trimmed.startsWith("paths:");
        if (!hasPaths) {
            return 0;
        }

        String specKind = null;
        String specVersion = null;
        boolean isJson = trimmed.startsWith("{") || contentType.contains("json");

        Matcher mJson = OPENAPI_JSON_RE.matcher(body);
        if (mJson.find()) {
            specKind = mJson.group(1).toUpperCase(Locale.ROOT);
            specVersion = mJson.group(2).trim();
        } else {
            Matcher mYaml = OPENAPI_YAML_RE.matcher(body);
            if (mYaml.find()) {
                specKind = mYaml.group(1).toUpperCase(Locale.ROOT);
                specVersion = mYaml.group(2).trim();
                isJson = false;
            }
        }
        if (specKind == null) {
            return 0;
        }

        int count = 0;
        count += upsert(
                host,
                EntryKind.OPENAPI_SPEC,
                "GET",
                sourcePath,
                sourcePath,
                "Exposed " + specKind + " " + specVersion + " specification detected passively — review whether public docs should be restricted.",
                now
        );

        int pathsIdx = isJson ? body.indexOf("\"paths\"") : body.indexOf("paths:");
        String pathsSlice = pathsIdx >= 0 ? body.substring(pathsIdx) : body;
        Pattern pathPattern = isJson ? OPENAPI_PATH_JSON_RE : OPENAPI_PATH_YAML_RE;
        Matcher pm = pathPattern.matcher(pathsSlice);

        int extracted = 0;
        while (pm.find() && extracted < MAX_OPENAPI_PATHS_PER_SPEC) {
            String declared = pm.group(1).trim();
            if (declared.length() <= 1 || declared.startsWith("//")) {
                continue;
            }
            extracted++;
            count += upsert(
                    host,
                    EntryKind.OPENAPI_PATH,
                    "SPEC",
                    declared,
                    sourcePath,
                    "Declared inside " + specKind + " " + specVersion + " (" + sourcePath + ")",
                    now
            );
        }
        return count;
    }

    private int detectGraphQlIntrospection(String host, String sourcePath, String body, long now) {
        if (!body.contains("\"__schema\"") || (!body.contains("\"queryType\"") && !body.contains("\"types\""))) {
            return 0;
        }
        Set<String> customTypes = new LinkedHashSet<>();
        Matcher tm = GRAPHQL_SCHEMA_TYPE_RE.matcher(body);
        while (tm.find() && customTypes.size() < 25) {
            String typeName = tm.group(2) != null ? tm.group(2) : tm.group(3);
            if (typeName != null && !typeName.startsWith("__")) {
                customTypes.add(typeName);
            }
        }
        String typeSummary = customTypes.isEmpty()
                ? "Schema introspection payload observed"
                : "Types observed (" + customTypes.size() + "): " + String.join(", ", customTypes);
        return upsert(
                host,
                EntryKind.GRAPHQL_INTROSPECTION,
                "POST",
                sourcePath,
                sourcePath,
                "Passive GraphQL Introspection enabled! " + typeSummary + ". Recommendation: disable introspection in production.",
                now
        );
    }

    private int extractJsRoutes(String host, String sourcePath, String body, long now) {
        Matcher m = JS_API_ROUTE_RE.matcher(body);
        int added = 0;
        Set<String> seenInFile = new HashSet<>();
        while (m.find() && seenInFile.size() < MAX_JS_ROUTES_PER_FILE) {
            String rawRoute = m.group(1);
            if (rawRoute == null || rawRoute.length() < 3 || isStaticAssetPath(rawRoute)) {
                continue;
            }
            String normRoute = RequestFingerprinter.normalizePath(rawRoute);
            if (seenInFile.add(normRoute)) {
                added += upsert(
                        host,
                        EntryKind.JS_ROUTE,
                        "JS",
                        normRoute,
                        sourcePath,
                        "Referenced in client asset " + sourcePath,
                        now
                );
            }
        }
        return added;
    }

    private int upsert(
            String host,
            EntryKind kind,
            String method,
            String pathOrName,
            String source,
            String detail,
            long nowMillis
    ) {
        String cleanPath = safe(pathOrName);
        if (cleanPath.isEmpty()) {
            return 0;
        }
        String key = host + "|" + kind.name() + "|" + method + "|" + cleanPath;
        synchronized (entries) {
            SurfaceEntry existing = entries.get(key);
            if (existing != null) {
                entries.put(key, existing.increment(nowMillis, detail));
            } else {
                entries.put(key, new SurfaceEntry(
                        key, host, kind, method, cleanPath, safe(source), safe(detail), nowMillis, nowMillis, 1
                ));
            }
        }
        return 1;
    }

    public List<SurfaceEntry> snapshot() {
        synchronized (entries) {
            List<SurfaceEntry> copy = new ArrayList<>(entries.values());
            copy.sort(Comparator
                    .comparing(SurfaceEntry::host)
                    .thenComparing(e -> e.kind().ordinal())
                    .thenComparing(SurfaceEntry::pathOrName));
            return List.copyOf(copy);
        }
    }

    public InventoryStats getStats() {
        synchronized (entries) {
            Set<String> hosts = new HashSet<>();
            int http = 0;
            int js = 0;
            int openApi = 0;
            int gql = 0;
            int params = 0;
            for (SurfaceEntry e : entries.values()) {
                hosts.add(e.host());
                switch (e.kind()) {
                    case HTTP_ENDPOINT -> http++;
                    case JS_ROUTE -> js++;
                    case OPENAPI_SPEC, OPENAPI_PATH -> openApi++;
                    case GRAPHQL_ENDPOINT, GRAPHQL_INTROSPECTION -> gql++;
                    case PARAMETER -> params++;
                }
            }
            return new InventoryStats(entries.size(), hosts.size(), http, js, openApi, gql, params);
        }
    }

    public int size() {
        synchronized (entries) {
            return entries.size();
        }
    }

    public void clear() {
        synchronized (entries) {
            entries.clear();
        }
        notifyListeners();
    }

    // ---------- Exporters (Markdown / CSV with Formula Guard / JSON) ----------

    public static void exportToFile(
            ExportFormat format,
            List<SurfaceEntry> items,
            String projectName,
            Path targetFile
    ) throws IOException {
        String rendered = render(format, items, projectName);
        Path parent = targetFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(targetFile, rendered, StandardCharsets.UTF_8);
    }

    public static String render(ExportFormat format, List<SurfaceEntry> items, String projectName) {
        return switch (format) {
            case MARKDOWN -> exportMarkdown(items, projectName);
            case CSV -> exportCsv(items);
            case JSON -> exportJson(items, projectName);
        };
    }

    public static String exportMarkdown(List<SurfaceEntry> items, String projectName) {
        List<SurfaceEntry> list = items == null ? List.of() : items;
        StringBuilder sb = new StringBuilder(2048);
        sb.append("# BurpAI Pro — Passive API Surface Inventory\n\n");
        sb.append("- **Project:** ").append(safeOrDash(projectName)).append('\n');
        sb.append("- **Generated (UTC):** ").append(ISO_UTC.format(Instant.now())).append('\n');
        sb.append("- **Total Entries:** ").append(list.size()).append("\n\n");
        sb.append("| Host | Kind | Method | Path / Parameter | Hits | Source | Detail |\n");
        sb.append("|---|---|---|---|---:|---|---|\n");
        for (SurfaceEntry e : list) {
            sb.append("| ").append(mdCell(e.host()))
                    .append(" | ").append(mdCell(e.kind().displayName()))
                    .append(" | ").append(mdCell(e.method()))
                    .append(" | `").append(mdCell(e.pathOrName())).append('`')
                    .append(" | ").append(e.seenCount())
                    .append(" | ").append(mdCell(e.source()))
                    .append(" | ").append(mdCell(e.detail()))
                    .append(" |\n");
        }
        return sb.toString();
    }

    public static String exportCsv(List<SurfaceEntry> items) {
        List<SurfaceEntry> list = items == null ? List.of() : items;
        StringBuilder sb = new StringBuilder(2048);
        sb.append("Host,Kind,Method,PathOrParameter,Hits,Source,Detail\n");
        for (SurfaceEntry e : list) {
            sb.append(ReportExporter.escapeCsv(e.host())).append(',')
                    .append(ReportExporter.escapeCsv(e.kind().name())).append(',')
                    .append(ReportExporter.escapeCsv(e.method())).append(',')
                    .append(ReportExporter.escapeCsv(e.pathOrName())).append(',')
                    .append(e.seenCount()).append(',')
                    .append(ReportExporter.escapeCsv(e.source())).append(',')
                    .append(ReportExporter.escapeCsv(e.detail())).append('\n');
        }
        return sb.toString();
    }

    public static String exportJson(List<SurfaceEntry> items, String projectName) {
        List<SurfaceEntry> list = items == null ? List.of() : items;
        StringBuilder sb = new StringBuilder(2048);
        sb.append("{\n");
        sb.append("  \"tool\": \"BurpAI Pro\",\n");
        sb.append("  \"project\": \"").append(Sanitizer.jsonEscape(safeOrDash(projectName))).append("\",\n");
        sb.append("  \"generatedAtUtc\": \"").append(ISO_UTC.format(Instant.now())).append("\",\n");
        sb.append("  \"totalEntries\": ").append(list.size()).append(",\n");
        sb.append("  \"entries\": [\n");
        for (int i = 0; i < list.size(); i++) {
            SurfaceEntry e = list.get(i);
            sb.append("    {")
                    .append("\"host\":\"").append(Sanitizer.jsonEscape(e.host())).append("\",")
                    .append("\"kind\":\"").append(Sanitizer.jsonEscape(e.kind().name())).append("\",")
                    .append("\"method\":\"").append(Sanitizer.jsonEscape(e.method())).append("\",")
                    .append("\"pathOrName\":\"").append(Sanitizer.jsonEscape(e.pathOrName())).append("\",")
                    .append("\"seenCount\":").append(e.seenCount()).append(',')
                    .append("\"source\":\"").append(Sanitizer.jsonEscape(e.source())).append("\",")
                    .append("\"detail\":\"").append(Sanitizer.jsonEscape(e.detail())).append("\"")
                    .append("}");
            if (i + 1 < list.size()) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    // ---------- Helpers ----------

    private static void extractQueryParamNames(String query, Set<String> out) {
        if (query == null || query.isBlank()) {
            return;
        }
        String[] pairs = query.split("&");
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String rawName = eq >= 0 ? pair.substring(0, eq) : pair;
            String decoded = urlDecodeQuiet(rawName).trim();
            if (!decoded.isEmpty() && decoded.length() <= 64) {
                out.add(decoded);
            }
        }
    }

    private static void extractJsonKeys(String body, Set<String> out) {
        if (body == null || body.isBlank()) {
            return;
        }
        String slice = body.length() > 8192 ? body.substring(0, 8192) : body;
        Matcher m = JSON_KEY_RE.matcher(slice);
        while (m.find() && out.size() < MAX_PARAMS_PER_EXCHANGE) {
            out.add(m.group(1));
        }
    }

    private static String extractBody(String rawHttp) {
        if (rawHttp == null || rawHttp.isEmpty()) {
            return "";
        }
        int crlf = rawHttp.indexOf("\r\n\r\n");
        if (crlf >= 0) {
            return rawHttp.substring(crlf + 4);
        }
        int lf = rawHttp.indexOf("\n\n");
        if (lf >= 0) {
            return rawHttp.substring(lf + 2);
        }
        return "";
    }

    private static String extractHostFromUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        try {
            URI uri = URI.create(rawUrl.trim());
            if (uri.getHost() != null) {
                return uri.getHost().toLowerCase(Locale.ROOT);
            }
        } catch (IllegalArgumentException ignored) {
        }
        return "";
    }

    private static String extractPathFromUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "/";
        }
        String trimmed = rawUrl.trim();
        int hash = trimmed.indexOf('#');
        if (hash >= 0) {
            trimmed = trimmed.substring(0, hash);
        }
        int q = trimmed.indexOf('?');
        String noQuery = q >= 0 ? trimmed.substring(0, q) : trimmed;
        try {
            URI uri = URI.create(noQuery);
            if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
                return uri.getRawPath();
            }
        } catch (IllegalArgumentException ignored) {
        }
        int schemeIdx = noQuery.indexOf("://");
        if (schemeIdx > 0) {
            int slash = noQuery.indexOf('/', schemeIdx + 3);
            return slash >= 0 ? noQuery.substring(slash) : "/";
        }
        return noQuery.startsWith("/") ? noQuery : "/" + noQuery;
    }

    private static String extractQueryFromUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        int q = rawUrl.indexOf('?');
        if (q < 0) {
            return "";
        }
        int hash = rawUrl.indexOf('#', q);
        return hash >= 0 ? rawUrl.substring(q + 1, hash) : rawUrl.substring(q + 1);
    }

    private static boolean isStaticAssetPath(String path) {
        if (path == null || path.isEmpty()) {
            return false;
        }
        String lower = path.toLowerCase(Locale.ROOT);
        for (String ext : STATIC_ASSET_EXTS) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private static String urlDecodeQuiet(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return s;
        }
    }

    private static String mdCell(String s) {
        return safe(s).replace("|", "\\|").replace("\r", " ").replace("\n", " ");
    }

    private static String safe(String s) {
        return s == null ? "" : s.trim();
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    private static String safeOrDash(String s) {
        return (s == null || s.isBlank()) ? "-" : s.trim();
    }
}
