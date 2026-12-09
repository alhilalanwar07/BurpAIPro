package burp.client;

import burp.config.BurpAiConfig;
import burp.core.Sanitizer;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Sanitizer, BurpAiConfig, and AiHttpClient (Java 21 + NVIDIA NIM).
 */
class SanitizerAndClientTest {

    @Test
    void sanitizeHttpTextMasksSecretsAndPreservesCrlf() {
        String raw = "POST /login HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\r\n"
                + "Cookie: PHPSESSID=secretSessionValue99\r\n"
                + "\r\n"
                + "{\"username\":\"hilal\",\"password\":\"TopSecret123!\",\"token\":\"tok_987654321\"}\n"
                + "user=hilal&api_key=ak_hidden_88";

        String masked = Sanitizer.sanitizeHttpText(raw);

        assertTrue(masked.contains("\r\nAuthorization: Bea***J9[MASKED]\r\n"));
        assertTrue(masked.contains("\r\nCookie: PHP***99[MASKED]\r\n"));
        assertFalse(masked.contains("TopSecret123!"));
        assertFalse(masked.contains("tok_987654321"));
        assertFalse(masked.contains("ak_hidden_88"));
        assertTrue(masked.contains("\"username\":\"hilal\""));
    }

    @Test
    void jsonEscapeAndExtractWorkCorrectly() {
        String escaped = Sanitizer.jsonEscape("line1\n\"quoted\"\t\\slash");
        assertEquals("line1\\n\\\"quoted\\\"\\t\\\\slash", escaped);

        String json = "{\"status\":\"ok\",\"risk\":\"Medium\",\"confidence\":85,\"latency_ms\":412,"
                + "\"vuln\":\"Missing Security Headers\",\"result\":\"Line 1\\nLine 2 \\\"quoted\\\"\"}";

        assertEquals("ok", Sanitizer.extractJsonString(json, "status"));
        assertEquals("Medium", Sanitizer.extractJsonString(json, "risk"));
        assertEquals(85L, Sanitizer.extractJsonLong(json, "confidence"));
        assertEquals(412L, Sanitizer.extractJsonLong(json, "latency_ms"));
        assertEquals("Line 1\nLine 2 \"quoted\"", Sanitizer.extractJsonString(json, "result"));
    }

    @Test
    void configNormalizesUrlsAndSupportsNvidiaNim() {
        BurpAiConfig cfg = new BurpAiConfig();
        assertEquals(BurpAiConfig.MODE_NVIDIA, cfg.getMode());
        assertEquals(BurpAiConfig.DEFAULT_NVIDIA_MODEL, cfg.getModel());
        assertFalse(cfg.isNvidiaThinkingEnabled());

        cfg.setServerUrl("127.0.0.1:5000///");
        assertEquals("http://127.0.0.1:5000", cfg.getServerUrl());

        cfg.setMode("openai_compatible");
        assertEquals(BurpAiConfig.MODE_COMPAT, cfg.getMode());

        cfg.setMode("nvidia_nim");
        cfg.setNvidiaThinkingEnabled(true);
        assertEquals(BurpAiConfig.MODE_NVIDIA, cfg.getMode());
        assertTrue(cfg.isNvidiaThinkingEnabled());
    }

    @Test
    void aiHttpClientRetriesOnceOn503AndSendsNvidiaThinkingFlagsCorrectly() throws Exception {
        AtomicInteger attempts = new AtomicInteger(0);
        AtomicReference<String> lastAnalyzeBody = new AtomicReference<>("");
        AtomicReference<String> lastAutoScanBody = new AtomicReference<>("");
        AtomicReference<String> receivedKey = new AtomicReference<>("");
        AtomicReference<String> receivedServerToken = new AtomicReference<>("");
        AtomicReference<String> receivedCorrelation = new AtomicReference<>("");

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/analyze", exchange -> {
            int count = attempts.incrementAndGet();
            receivedKey.set(exchange.getRequestHeaders().getFirst("X-API-Key"));
            receivedServerToken.set(exchange.getRequestHeaders().getFirst("X-BurpAI-Token"));
            receivedCorrelation.set(exchange.getRequestHeaders().getFirst("X-BurpAI-Correlation"));
            lastAnalyzeBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));

            byte[] respBytes;
            int status;
            if (count == 1) {
                status = 503;
                respBytes = "{\"status\":\"error\",\"error\":\"Temporary overload\"}".getBytes(StandardCharsets.UTF_8);
            } else {
                status = 200;
                respBytes = ("{\"status\":\"ok\",\"risk\":\"Medium\",\"confidence\":88,"
                        + "\"vuln\":\"Missing Security Headers\",\"latency_ms\":125,"
                        + "\"analysis\":{\"risk\":\"Medium\",\"confidence\":88,"
                        + "\"vuln\":\"Missing Security Headers\",\"evidence\":\"No CSP header\","
                        + "\"remediation\":\"Add strict CSP\",\"verification\":\"Check headers\"},"
                        + "\"reasoning\":\"Checked response headers\","
                        + "\"result\":\"- RISK: Medium\\n- CONFIDENCE: 88%\"}")
                        .getBytes(StandardCharsets.UTF_8);
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, respBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(respBytes);
            }
        });
        server.createContext("/autoscan", exchange -> {
            lastAutoScanBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] respBytes = "{\"status\":\"ok\",\"risk\":\"CLEAN\",\"confidence\":95,\"vuln\":\"None\",\"result\":\"- RISK: CLEAN\"}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, respBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(respBytes);
            }
        });
        server.start();

        try (AiHttpClient client = new AiHttpClient()) {
            BurpAiConfig cfg = new BurpAiConfig();
            cfg.setServerUrl("http://127.0.0.1:" + server.getAddress().getPort());
            cfg.setMode(BurpAiConfig.MODE_NVIDIA);
            cfg.setModel(BurpAiConfig.DEFAULT_NVIDIA_MODEL);
            cfg.setNvidiaThinkingEnabled(true);
            cfg.setServerToken("local-server-token-abc");
            cfg.setApiKey("nvapi-test-key-9999");

            AiHttpClient.AiResult res = client.sendAnalysis(
                    cfg,
                    "/analyze",
                    "Passive audit",
                    "GET / HTTP/1.1\r\nAuthorization: Bearer super_secret_jwt_12345\r\n\r\n",
                    "abcdef12"
            );

            assertEquals(2, attempts.get());
            assertTrue(res.success());
            assertEquals("Medium", res.risk());
            assertEquals(88, res.confidence());
            assertEquals("Missing Security Headers", res.vuln());
            assertEquals("No CSP header", res.evidence());
            assertEquals("Add strict CSP", res.remediation());
            assertEquals("Check headers", res.verification());
            assertEquals("Checked response headers", res.reasoning());
            assertFalse(res.isClean());
            assertEquals("nvapi-test-key-9999", receivedKey.get());
            assertEquals("local-server-token-abc", receivedServerToken.get());
            assertNotNull(receivedCorrelation.get());
            assertTrue(lastAnalyzeBody.get().contains("\"schema_version\":2"));
            assertTrue(lastAnalyzeBody.get().contains("\"enable_thinking\":true"));
            assertTrue(lastAnalyzeBody.get().contains("https://integrate.api.nvidia.com/v1"));
            assertFalse(lastAnalyzeBody.get().contains("super_secret_jwt_12345"));

            AiHttpClient.AiResult autoRes = client.sendAnalysis(cfg, "/autoscan", "Quick scan", "GET /ping HTTP/1.1");
            assertTrue(autoRes.success());
            assertTrue(autoRes.isClean());
            assertTrue(lastAutoScanBody.get().contains("\"enable_thinking\":false"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aiHttpClientHandlesOfflineServerWithoutCrashing() {
        try (AiHttpClient client = new AiHttpClient()) {
            BurpAiConfig cfg = new BurpAiConfig();
            cfg.setServerUrl("http://127.0.0.1:1");
            AiHttpClient.AiResult res = client.sendAnalysis(cfg, "/analyze", "Test", "GET / HTTP/1.1");
            assertFalse(res.success());
            assertFalse(res.errorMessage().isBlank());
        }
    }
}
