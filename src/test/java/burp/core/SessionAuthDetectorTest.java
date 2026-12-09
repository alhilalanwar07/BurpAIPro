package burp.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class SessionAuthDetectorTest {

    @Test
    void detects401BearerChallengeAndCleartextBasicAuthWithAsvsControls() {
        String bearer401 = "HTTP/1.1 401 Unauthorized\r\n"
                + "WWW-Authenticate: Bearer realm=\"api\", error=\"invalid_token\"\r\n\r\n"
                + "{\"error\":\"token expired\"}";

        List<SessionAuthDetector.AuthDiagnostic> bearerFindings = SessionAuthDetector.inspectRawResponse(
                "api.lab", "GET", "https://api.lab/v1/profile", 401, bearer401
        );
        assertEquals(1, bearerFindings.size());
        SessionAuthDetector.AuthDiagnostic d = bearerFindings.get(0);
        assertEquals(SessionAuthDetector.SignalType.HTTP_401_UNAUTHORIZED, d.type());
        assertEquals("Info", d.risk());
        assertTrue(d.asvsControls().contains("ASVS V3.5.3"));
        assertTrue(d.evidence().contains("Bearer"));
        assertTrue(d.burpSessionGuidance().contains("Session Handling Rules"));

        // Cleartext HTTP + Basic Auth MUST escalate to High + ASVS V2.1.1 / V9.1.1
        String basic401 = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Admin\"\r\n\r\n";
        List<SessionAuthDetector.AuthDiagnostic> basicFindings = SessionAuthDetector.inspectRawResponse(
                "legacy.lab", "GET", "http://legacy.lab/admin", 401, basic401
        );
        assertEquals(1, basicFindings.size());
        assertEquals("High", basicFindings.get(0).risk());
        assertTrue(basicFindings.get(0).asvsControls().contains("ASVS V2.1.1"));
        assertTrue(basicFindings.get(0).asvsControls().contains("ASVS V9.1.1"));
    }

    @Test
    void detectsLoginRedirectAndIgnoresNormalNonLoginRedirects() {
        String loginRedirect = "HTTP/1.1 302 Found\r\nLocation: /auth/login?next=/dashboard\r\n\r\n";
        List<SessionAuthDetector.AuthDiagnostic> loginFindings = SessionAuthDetector.inspectRawResponse(
                "app.lab", "GET", "https://app.lab/dashboard", 302, loginRedirect
        );
        assertEquals(1, loginFindings.size());
        assertEquals(SessionAuthDetector.SignalType.REDIRECT_TO_LOGIN, loginFindings.get(0).type());
        assertTrue(loginFindings.get(0).asvsControls().contains("ASVS V3.3.1"));
        assertTrue(loginFindings.get(0).burpSessionGuidance().contains("Check session is valid"));

        String normalRedirect = "HTTP/1.1 302 Found\r\nLocation: /v2/overview\r\n\r\n";
        assertTrue(SessionAuthDetector.inspectRawResponse(
                "app.lab", "GET", "https://app.lab/overview", 302, normalRedirect
        ).isEmpty());
    }

    @Test
    void detectsExpiredSessionCookieWithoutFalseWeakFlagOrSecretLeak() {
        String logoutResp = "HTTP/1.1 200 OK\r\n"
                + "Set-Cookie: sessionid=deleted; Max-Age=0; Path=/\r\n"
                + "Set-Cookie: auth_token=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/\r\n\r\n";

        List<SessionAuthDetector.AuthDiagnostic> findings = SessionAuthDetector.inspectRawResponse(
                "app.lab", "POST", "https://app.lab/logout", 200, logoutResp
        );
        assertEquals(1, findings.size());
        assertEquals(SessionAuthDetector.SignalType.SESSION_COOKIE_EXPIRED, findings.get(0).type());
        assertTrue(findings.get(0).asvsControls().contains("ASVS V3.3.1"));
        assertTrue(findings.get(0).evidence().contains("sessionid"));
        assertTrue(findings.get(0).evidence().contains("auth_token"));
    }

    @Test
    void detectsWeakSessionCookieFlagsWithExplicitAsvsControlsAndRespectsCsrfCookieException() {
        String weakResp = "HTTP/1.1 200 OK\r\n"
                + "Set-Cookie: JSESSIONID=supersecretvalue98765; Path=/\r\n\r\n";

        List<SessionAuthDetector.AuthDiagnostic> findings = SessionAuthDetector.inspectRawResponse(
                "app.lab", "POST", "https://app.lab/login", 200, weakResp
        );
        assertEquals(1, findings.size());
        SessionAuthDetector.AuthDiagnostic d = findings.get(0);
        assertEquals(SessionAuthDetector.SignalType.WEAK_SESSION_COOKIE_FLAGS, d.type());
        assertEquals("Medium", d.risk());
        assertTrue(d.asvsControls().contains("ASVS V3.4.1"));
        assertTrue(d.asvsControls().contains("ASVS V3.4.2"));
        assertTrue(d.asvsControls().contains("ASVS V3.4.3"));
        assertFalse(d.evidence().contains("supersecretvalue98765"), "Raw session cookie value must never leak");

        // XSRF-TOKEN cookie intentionally omits HttpOnly so JS frameworks can read it
        String xsrfResp = "HTTP/1.1 200 OK\r\n"
                + "Set-Cookie: XSRF-TOKEN=csrfval123; Secure; SameSite=Lax; Path=/\r\n\r\n";
        assertTrue(SessionAuthDetector.inspectRawResponse(
                "app.lab", "GET", "https://app.lab/", 200, xsrfResp
        ).isEmpty(), "XSRF-TOKEN with Secure & SameSite should not false-positive on missing HttpOnly");
    }

    @Test
    void detects403CsrfDenialAndEnforcesCooldownDeduplication() {
        String csrf403 = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n"
                + "{\"error\":\"Invalid CSRF token\"}";

        List<SessionAuthDetector.AuthDiagnostic> findings = SessionAuthDetector.inspectRawResponse(
                "app.lab", "POST", "https://app.lab/api/profile", 403, csrf403
        );
        assertEquals(1, findings.size());
        assertTrue(findings.get(0).asvsControls().contains("ASVS V4.2.2"));

        AtomicLong nowMs = new AtomicLong(1_700_000_000_000L);
        Clock mutableClock = new Clock() {
            @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return Instant.ofEpochMilli(nowMs.get()); }
        };

        SessionAuthDetector detector = new SessionAuthDetector(100, 60_000L, mutableClock);
        assertTrue(detector.shouldRecord(findings.get(0)));
        assertFalse(detector.shouldRecord(findings.get(0)), "Duplicate within cooldown must be suppressed");

        nowMs.addAndGet(65_000L);
        assertTrue(detector.shouldRecord(findings.get(0)), "Should re-alert once cooldown expires");
    }
}
