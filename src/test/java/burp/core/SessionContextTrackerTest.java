package burp.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #6: SessionContextTracker
 * (2-turn ring buffer per host, host isolation, 8 KB cap, Set-Cookie flag summary, secret masking, LRU host eviction).
 */
class SessionContextTrackerTest {

    @Test
    void keepsOnlyLastTwoTurnsPerHostAndIsolatesHosts() {
        SessionContextTracker tracker = new SessionContextTracker(2, 10);

        tracker.recordTurn("app.local", "GET", "https://app.local/login", 200, "GET /login HTTP/1.1", "HTTP/1.1 200 OK");
        tracker.recordTurn("app.local", "POST", "https://app.local/login", 302, "POST /login HTTP/1.1", "HTTP/1.1 302 Found");
        tracker.recordTurn("app.local", "GET", "https://app.local/dashboard", 200, "GET /dashboard HTTP/1.1", "HTTP/1.1 200 OK");
        tracker.recordTurn("other.local", "GET", "https://other.local/ping", 200, "GET /ping HTTP/1.1", "HTTP/1.1 200 OK");

        List<SessionContextTracker.ContextTurn> appTurns = tracker.getRecentTurns("APP.LOCAL");
        assertEquals(2, appTurns.size());
        assertEquals("POST", appTurns.get(0).method());
        assertEquals("https://app.local/login", appTurns.get(0).url());
        assertEquals("GET", appTurns.get(1).method());
        assertEquals("https://app.local/dashboard", appTurns.get(1).url());

        List<SessionContextTracker.ContextTurn> otherTurns = tracker.getRecentTurns("other.local");
        assertEquals(1, otherTurns.size());
        assertEquals("https://other.local/ping", otherTurns.get(0).url());
    }

    @Test
    void summarizesSetCookieToFlagsWithoutLeakingRawValuesAndMasksSecrets() {
        SessionContextTracker tracker = new SessionContextTracker();

        String req = "POST /login HTTP/1.1\r\n"
                + "Host: lab.local\r\n"
                + "Authorization: Bearer super_secret_token_999\r\n\r\n"
                + "{\"username\":\"hilal\",\"password\":\"MySecretPass123!\"}";

        String resp = "HTTP/1.1 302 Found\r\n"
                + "Set-Cookie: session_id=eyJhbGciOiJIUzI1NiJ9_RAW_SECRET; HttpOnly; SameSite=Lax; Path=/\r\n"
                + "Set-Cookie: prefs=dark_mode_raw_val; Max-Age=0\r\n"
                + "Location: /dashboard\r\n\r\n";

        tracker.recordTurn("lab.local", "POST", "https://lab.local/login", 302, req, resp);
        SessionContextTracker.ContextTurn turn = tracker.getRecentTurns("lab.local").get(0);

        // Secrets tidak boleh bocor
        assertFalse(turn.requestSummary().contains("super_secret_token_999"));
        assertFalse(turn.requestSummary().contains("MySecretPass123!"));
        assertFalse(turn.responseSummary().contains("eyJhbGciOiJIUzI1NiJ9_RAW_SECRET"));
        assertFalse(turn.responseSummary().contains("dark_mode_raw_val"));

        // Ringkasan flag Set-Cookie harus informatif untuk analisis sesi
        assertEquals(2, turn.setCookieFlags().size());
        assertTrue(turn.setCookieFlags().get(0).contains("session_id=[REDACTED]"));
        assertTrue(turn.setCookieFlags().get(0).contains("HttpOnly"));
        assertTrue(turn.setCookieFlags().get(0).contains("SameSite=Lax"));
        assertTrue(turn.setCookieFlags().get(0).contains("missing: Secure"));
        assertTrue(turn.setCookieFlags().get(1).contains("Max-Age=0 [EXPIRED]"));
        assertTrue(turn.responseSummary().contains("session_id=[REDACTED]"));
    }

    @Test
    void enforces8KBPerTurnCapAndMaxHostsEviction() {
        SessionContextTracker tracker = new SessionContextTracker(2, 3);

        String bigReq = "POST /a HTTP/1.1\r\n\r\n" + "R".repeat(SessionContextTracker.MAX_REQUEST_SNIPPET_CHARS + 500);
        String bigResp = "HTTP/1.1 200 OK\r\n\r\n" + "S".repeat(SessionContextTracker.MAX_RESPONSE_SNIPPET_CHARS + 500);

        tracker.recordTurn("h1.local", "POST", "https://h1.local/a", 200, bigReq, bigResp);
        SessionContextTracker.ContextTurn t = tracker.getRecentTurns("h1.local").get(0);
        assertTrue(t.requestSummary().contains("[…context capped at 4096 chars…]"));
        assertTrue(t.responseSummary().contains("[…context capped at 4096 chars…]"));

        tracker.recordTurn("h2.local", "GET", "https://h2.local", 200, "GET /", "OK");
        tracker.recordTurn("h3.local", "GET", "https://h3.local", 200, "GET /", "OK");
        tracker.recordTurn("h4.local", "GET", "https://h4.local", 200, "GET /", "OK");

        assertEquals(3, tracker.trackedHostCount());
        assertTrue(tracker.getRecentTurns("h1.local").isEmpty(), "Host tertua harus ter-evict saat melebihi maxHosts");
    }
}
