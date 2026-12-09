package burp.model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Automated JUnit 5 tests for Feature #4: FindingRecord & FindingStore
 * (secret masking, byte caps, optional JSONL persistence, 30-day retention, triage, purge).
 */
class FindingStoreTest {

    private static final class FixedMutableClock extends Clock {
        private final AtomicLong millis;

        FixedMutableClock(long startMillis) {
            this.millis = new AtomicLong(startMillis);
        }

        void advanceDays(long days) {
            millis.addAndGet(TimeUnit.DAYS.toMillis(days));
        }

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(millis.get()); }
        @Override public long millis() { return millis.get(); }
    }

    @Test
    void findingRecordMasksSecretsAndEnforcesByteCaps() {
        String hugeReq = "POST /login HTTP/1.1\r\n"
                + "Authorization: Bearer super_secret_jwt_99999\r\n"
                + "Cookie: sid=my_secret_cookie_8888\r\n\r\n"
                + "{\"password\":\"TopSecretPass!\"}\n"
                + "X".repeat(FindingRecord.MAX_REQUEST_CHARS + 500);

        FindingRecord rec = FindingRecord.create(
                1_700_000_000_000L,
                "post",
                "lab.local",
                "https://lab.local/login",
                "/login",
                "high",
                88,
                "Weak Session Handling",
                "Missing Secure flag on Cookie",
                "Add Secure; HttpOnly; SameSite=Lax",
                "Verify Set-Cookie in Burp",
                "Step 1: checked headers",
                "- RISK: High",
                hugeReq,
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=resp_secret_cookie_777\r\n\r\nOK",
                true,
                "NVIDIA_NIM",
                "nvidia/nemotron-3-ultra-550b-a55b",
                420L,
                "abcdef123456"
        );

        assertEquals("POST", rec.method());
        assertEquals("High", rec.risk());
        assertEquals(FindingRecord.Status.NEW, rec.status());
        assertTrue(rec.fromCache());
        assertFalse(rec.sanitizedRequest().contains("super_secret_jwt_99999"));
        assertFalse(rec.sanitizedRequest().contains("my_secret_cookie_8888"));
        assertFalse(rec.sanitizedRequest().contains("TopSecretPass!"));
        assertFalse(rec.sanitizedResponse().contains("resp_secret_cookie_777"));
        assertTrue(rec.sanitizedRequest().contains("[…record capped at 16384 chars…]"));
    }

    @Test
    void jsonLineRoundTripPreservesFieldsIncludingEscapes() {
        FindingRecord original = FindingRecord.create(
                1_700_000_123_000L,
                "GET",
                "lab.local",
                "https://lab.local/api/orders/101",
                "/api/orders/{n}",
                "Medium",
                81,
                "Missing Security Headers",
                "Header \"Content-Security-Policy\" tidak ada\nBaris 2",
                "Tambahkan header CSP ketat",
                "Cek response di Burp",
                "Thinking line 1\nThinking line 2",
                "- RISK: Medium",
                "GET /api/orders/101 HTTP/1.1",
                "HTTP/1.1 200 OK",
                false,
                "NVIDIA_NIM",
                "nvidia/nemotron-3-ultra-550b-a55b",
                215L,
                "112233445566"
        ).withStatus(FindingRecord.Status.REVIEWED);

        String line = original.toJsonLine();
        FindingRecord restored = FindingRecord.fromJsonLine(line);

        assertNotNull(restored);
        assertEquals(original.id(), restored.id());
        assertEquals(original.timestampMillis(), restored.timestampMillis());
        assertEquals("Medium", restored.risk());
        assertEquals(81, restored.confidence());
        assertEquals(FindingRecord.Status.REVIEWED, restored.status());
        assertEquals(original.evidence(), restored.evidence());
        assertEquals(original.reasoningTrace(), restored.reasoningTrace());
        assertTrue(restored.restored());
    }

    @Test
    void persistenceDefaultOffNeverTouchesDisk(@TempDir Path tempDir) {
        Path file = tempDir.resolve("findings.jsonl");
        FindingStore store = new FindingStore();
        store.configurePersistence(false, file);

        store.add(sampleFinding(1_700_000_000_000L, "High", "IDOR Indicator"));
        assertEquals(1, store.size());
        assertFalse(Files.exists(file), "Default persistFindings=false tidak boleh membuat file di disk");
    }

    @Test
    void persistenceSavesUpdatesPrunes30DaysAndPurges(@TempDir Path tempDir) {
        long baseTime = 1_750_000_000_000L;
        FixedMutableClock clock = new FixedMutableClock(baseTime);
        Path file = tempDir.resolve("proj-findings.jsonl");

        FindingStore store = new FindingStore(100, clock);
        store.configurePersistence(true, file);

        FindingRecord oldFinding = sampleFinding(baseTime, "Low", "Old Header Issue");
        store.add(oldFinding);
        assertTrue(store.hasUnexportedFindings());
        store.markExported();
        assertFalse(store.hasUnexportedFindings());

        // Maju 35 hari -> tambah temuan baru
        clock.advanceDays(35);
        FindingRecord recentFinding = sampleFinding(clock.millis(), "High", "Recent Auth Issue");
        store.add(recentFinding);
        assertTrue(store.updateStatus(recentFinding.id(), FindingRecord.Status.FIXED));
        assertTrue(Files.exists(file));

        // Simulasikan restart Burp: load ke instance FindingStore baru
        FindingStore reloaded = new FindingStore(100, clock);
        reloaded.configurePersistence(true, file);
        int count = reloaded.loadFromDiskIfEnabled();

        assertEquals(1, count, "Record > 30 hari harus otomatis dihapus oleh retensi");
        List<FindingRecord> items = reloaded.snapshot();
        assertEquals(recentFinding.id(), items.get(0).id());
        assertEquals(FindingRecord.Status.FIXED, items.get(0).status());
        assertTrue(items.get(0).restored());

        // Purge harus mengosongkan memori & menghapus file JSONL
        int purged = reloaded.purgeAll();
        assertEquals(1, purged);
        assertEquals(0, reloaded.size());
        assertFalse(Files.exists(file));
    }

    private static FindingRecord sampleFinding(long ts, String risk, String vuln) {
        return FindingRecord.create(
                ts, "GET", "lab.local", "https://lab.local/test", "/test",
                risk, 80, vuln, "evidence", "fix", "verify", "", "",
                "GET /test HTTP/1.1", "HTTP/1.1 200 OK", false,
                "NVIDIA_NIM", "nvidia/nemotron-3-ultra-550b-a55b", 120L, "aabbccddeeff"
        );
    }
}
