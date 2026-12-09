package burp.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for RequestFingerprinter (§1.1 v2.1.1).
 */
class RequestFingerprinterTest {

    @Test
    void differentAuthIdentitiesProduceDifferentHashesToPreserveBolaIdor() {
        String reqAdmin = "GET /api/orders/1001 HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Authorization: Bearer admin_secret_jwt_token_1111\r\n"
                + "Cookie: session=admin_sid_value_aaa\r\n\r\n";

        String reqUser = "GET /api/orders/1001 HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Authorization: Bearer user_secret_jwt_token_2222\r\n"
                + "Cookie: session=user_sid_value_bbb\r\n\r\n";

        RequestFingerprinter.FingerprintResult fpAdmin =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "nvidia/nemotron-3-ultra-550b-a55b", reqAdmin);
        RequestFingerprinter.FingerprintResult fpUser =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "nvidia/nemotron-3-ultra-550b-a55b", reqUser);

        assertNotEquals(fpAdmin.authIdentity(), fpUser.authIdentity());
        assertNotEquals(fpAdmin.sha256Hex(), fpUser.sha256Hex());
        assertNotEquals(fpAdmin.debounceKey(), fpUser.debounceKey());

        // Nilai token/cookie mentah tidak boleh pernah muncul di output
        assertFalse(fpAdmin.sha256Hex().contains("admin_secret"));
        assertFalse(fpAdmin.authIdentity().contains("admin_sid"));
        assertFalse(fpAdmin.debounceKey().contains("admin_secret"));
    }

    @Test
    void volatileHeadersAndAnalyticsCookiesProduceSameHash() {
        String req1 = "GET /api/orders/12345?id=99 HTTP/1.1\r\n"
                + "Host: LAB.LOCAL\r\n"
                + "Date: Wed, 09 Dec 2026 10:00:00 GMT\r\n"
                + "X-Request-ID: req-1111\r\n"
                + "User-Agent: Mozilla/5.0 Chrome/130\r\n"
                + "Cookie: sid=same_session_123; _ga=GA1.2.111111; _fbp=fb.1.111\r\n\r\n";

        String req2 = "GET /api/orders/98765?id=42 HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Date: Wed, 09 Dec 2026 10:05:00 GMT\r\n"
                + "X-Request-ID: req-9999\r\n"
                + "User-Agent: Firefox/132\r\n"
                + "Cookie: _gid=GA1.2.999999; sid=same_session_123; _ga=GA1.2.888888\r\n\r\n";

        RequestFingerprinter.FingerprintResult fp1 =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "gpt-5-mini", req1);
        RequestFingerprinter.FingerprintResult fp2 =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "gpt-5-mini", req2);

        assertEquals("/api/orders/{n}", fp1.normalizedPath());
        assertEquals(fp1.authIdentity(), fp2.authIdentity());
        assertEquals(fp1.sha256Hex(), fp2.sha256Hex());
    }

    @Test
    void differentValueTypesOrLengthBucketsProduceDifferentHashes() {
        String shortStr = "GET /search?q=abc HTTP/1.1\r\nHost: lab.local\r\n\r\n";
        String longStr = "GET /search?q=abcdefghijklmnop HTTP/1.1\r\nHost: lab.local\r\n\r\n";
        String numericQ = "GET /search?q=123 HTTP/1.1\r\nHost: lab.local\r\n\r\n";

        RequestFingerprinter.FingerprintResult fpShort =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "qwen3", shortStr);
        RequestFingerprinter.FingerprintResult fpLong =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "qwen3", longStr);
        RequestFingerprinter.FingerprintResult fpNum =
                RequestFingerprinter.fromRawHttpRequest("ANALYZE", "qwen3", numericQ);

        assertNotEquals(fpShort.sha256Hex(), fpLong.sha256Hex(), "LENBUCKET 1-8 vs 9-32 harus beda hash");
        assertNotEquals(fpShort.sha256Hex(), fpNum.sha256Hex(), "TYPETAG STR vs NUM harus beda hash");
        // Namun debounceKey tetap sama agar typing burst di /search digabung
        assertEquals(fpShort.debounceKey(), fpLong.debounceKey());
    }

    @Test
    void normalizesUuidAndLongHexSegmentsAndClassifiesTypes() {
        assertEquals(
                "/users/{u}/tokens/{h}/items/{n}",
                RequestFingerprinter.normalizePath(
                        "/users/550e8400-e29b-41d4-a716-446655440000/tokens/deadbeef0123456789abcdef/items/42"
                )
        );
        assertEquals("NUM", RequestFingerprinter.classifyType("42"));
        assertEquals("UUID", RequestFingerprinter.classifyType("550e8400-e29b-41d4-a716-446655440000"));
        assertEquals("EMAIL", RequestFingerprinter.classifyType("hilal@example.com"));
        assertEquals("JWT", RequestFingerprinter.classifyType("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789"));
        assertEquals("URL", RequestFingerprinter.classifyType("https://example.com/callback"));
        assertEquals("PATH", RequestFingerprinter.classifyType("../../etc/passwd"));
        assertEquals("EMPTY", RequestFingerprinter.classifyType(""));
    }
}
