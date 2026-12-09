package burp.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for PayloadGuard (§1.3 v2.1.1).
 */
class PayloadGuardTest {

    @Test
    void truncatesRequestAtExact64KBWithMarker() {
        String largeBody = "A".repeat(PayloadGuard.MAX_REQUEST_BYTES + 1024);
        String raw = "POST /upload HTTP/1.1\r\nHost: lab.local\r\nContent-Type: application/json\r\n\r\n" + largeBody;

        PayloadGuard.GuardResult res = PayloadGuard.guardRequest(raw);
        assertFalse(res.skipped());
        assertTrue(res.truncated());
        assertTrue(res.text().endsWith("[…truncated at 65536 bytes…]"));
    }

    @Test
    void truncatesResponseAtExact256KBWithMarker() {
        String largeResp = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
                + "B".repeat(PayloadGuard.MAX_RESPONSE_BYTES + 500);

        PayloadGuard.GuardResult res = PayloadGuard.guardResponse(largeResp);
        assertFalse(res.skipped());
        assertTrue(res.truncated());
        assertTrue(res.text().endsWith("[…truncated at 262144 bytes…]"));
    }

    @Test
    void skipsBinaryContentTypes() {
        String[] binaries = {
                "image/png",
                "image/jpeg; charset=binary",
                "application/octet-stream",
                "application/zip",
                "font/woff2",
                "video/mp4",
                "audio/mpeg"
        };
        for (String ct : binaries) {
            String raw = "HTTP/1.1 200 OK\r\nContent-Type: " + ct + "\r\n\r\nBINARYDATA";
            PayloadGuard.GuardResult res = PayloadGuard.guardResponse(raw);
            assertTrue(res.skipped(), "Seharusnya skip binary Content-Type: " + ct);
        }
    }

    @Test
    void allowsTextAndJsonPayloadsUnderLimit() {
        String raw = "POST /api/login HTTP/1.1\r\nHost: lab.local\r\nContent-Type: application/json\r\n\r\n{\"user\":\"hilal\"}";
        PayloadGuard.GuardResult res = PayloadGuard.guardRequest(raw);
        assertFalse(res.skipped());
        assertFalse(res.truncated());
        assertEquals(raw, res.text());
    }
}
