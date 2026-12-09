package burp.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ApiSurfaceExtractorTest {

    @Test
    void extractsNormalizedEndpointsAndParameterNamesWithoutStoringSecretValues() {
        ApiSurfaceExtractor extractor = new ApiSurfaceExtractor();

        String rawReq = "POST /api/v1/users/12345?role=admin&include=orders HTTP/1.1\r\n"
                + "Host: app.lab\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"email\":\"hilal@lab.local\",\"password\":\"SuperSecretPass999!\",\"orgId\":42}";
        String rawResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";

        int touched = extractor.ingestHttpExchange(
                "app.lab", "POST", "https://app.lab/api/v1/users/12345?role=admin&include=orders", rawReq, rawResp
        );
        assertTrue(touched > 0);

        List<ApiSurfaceExtractor.SurfaceEntry> items = extractor.snapshot();
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.HTTP_ENDPOINT
                        && e.pathOrName().equals("/api/v1/users/{n}")
                        && e.method().equals("POST")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.PARAMETER && e.pathOrName().equals("role")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.PARAMETER && e.pathOrName().equals("password")
        ));

        // Raw secret value MUST NEVER appear in any extracted field or export
        String json = ApiSurfaceExtractor.exportJson(items, "Lab");
        assertFalse(json.contains("SuperSecretPass999!"));
    }

    @Test
    void extractsRelativeApiRoutesFromJavaScriptResponse() {
        ApiSurfaceExtractor extractor = new ApiSurfaceExtractor();

        String jsResp = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
                + "const a = fetch('/api/v2/invoices/777');\n"
                + "axios.post(\"/admin/audit-logs\");\n"
                + "const img = '/api/static/logo.png';";

        extractor.ingestHttpExchange("app.lab", "GET", "https://app.lab/static/app.js", "", jsResp);

        List<ApiSurfaceExtractor.SurfaceEntry> items = extractor.snapshot();
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.JS_ROUTE && e.pathOrName().equals("/api/v2/invoices/{n}")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.JS_ROUTE && e.pathOrName().equals("/admin/audit-logs")
        ));
        assertFalse(items.stream().anyMatch(e -> e.pathOrName().endsWith(".png")));
    }

    @Test
    void detectsOpenApiSpecAndExtractsDeclaredPaths() {
        ApiSurfaceExtractor extractor = new ApiSurfaceExtractor();

        String openApiResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Demo\"},"
                + "\"paths\":{\"/api/v1/orders\":{\"get\":{}},\"/api/v1/internal/health\":{\"get\":{}}}}";

        extractor.ingestHttpExchange("api.lab", "GET", "https://api.lab/openapi.json", "", openApiResp);

        List<ApiSurfaceExtractor.SurfaceEntry> items = extractor.snapshot();
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.OPENAPI_SPEC && e.pathOrName().equals("/openapi.json")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.OPENAPI_PATH && e.pathOrName().equals("/api/v1/orders")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.OPENAPI_PATH && e.pathOrName().equals("/api/v1/internal/health")
        ));
    }

    @Test
    void detectsGraphQlEndpointsAndPassiveIntrospectionSchema() {
        ApiSurfaceExtractor extractor = new ApiSurfaceExtractor();

        String gqlReq = "POST /graphql HTTP/1.1\r\nHost: gql.lab\r\nContent-Type: application/json\r\n\r\n"
                + "{\"operationName\":\"IntrospectionQuery\",\"query\":\"{ __schema { queryType { name } } }\"}";
        String gqlResp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"},"
                + "\"types\":[{\"kind\":\"OBJECT\",\"name\":\"User\"},{\"kind\":\"OBJECT\",\"name\":\"__Schema\"}]}}}";

        extractor.ingestHttpExchange("gql.lab", "POST", "https://gql.lab/graphql", gqlReq, gqlResp);

        List<ApiSurfaceExtractor.SurfaceEntry> items = extractor.snapshot();
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.GRAPHQL_ENDPOINT
                        && e.pathOrName().contains("/graphql")
                        && e.pathOrName().contains("IntrospectionQuery")
        ));
        assertTrue(items.stream().anyMatch(e ->
                e.kind() == ApiSurfaceExtractor.EntryKind.GRAPHQL_INTROSPECTION
                        && e.detail().contains("User")
                        && !e.detail().contains("__Schema")
        ));
    }

    @Test
    void enforcesBoundedCapacityAndCsvFormulaInjectionGuard() {
        ApiSurfaceExtractor extractor = new ApiSurfaceExtractor(40);
        for (int i = 0; i < 80; i++) {
            extractor.ingestHttpExchange("cap.lab", "GET", "https://cap.lab/api/item" + i, "", "");
        }
        assertEquals(40, extractor.size());

        // Test CSV formula guard on malicious URL-encoded parameter name (=cmd|'calc'!A0)
        extractor.ingestHttpExchange("cap.lab", "GET", "https://cap.lab/search?%3Dcmd|'calc'!A0=1", "", "");
        String csv = ApiSurfaceExtractor.exportCsv(extractor.snapshot());
        assertFalse(csv.contains("\"=cmd"), "CSV cell must neutralize leading '=' formula injection");
        assertTrue(csv.contains("\"'=cmd"));

        String md = ApiSurfaceExtractor.exportMarkdown(extractor.snapshot(), "Demo Project");
        assertTrue(md.contains("# BurpAI Pro — Passive API Surface Inventory"));
        assertTrue(md.contains("Demo Project"));
    }
}
