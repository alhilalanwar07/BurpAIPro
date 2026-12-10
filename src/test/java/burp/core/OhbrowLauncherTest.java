package burp.core;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OhbrowLauncherTest {

    @Test
    void buildsSafeBurpCommandArgumentsWithoutShellInjection() {
        Path fakeExe = Path.of("C:", "tools", "ohbrow.exe");
        List<String> cmd = OhbrowLauncher.buildCommand(
                fakeExe,
                "127.0.0.1:8080/",
                "burp_lab",
                "desktop",
                "http://127.0.0.1:8088"
        );

        assertEquals(5, cmd.size());
        assertTrue(cmd.get(0).endsWith("ohbrow.exe"));
        assertEquals("--burp=http://127.0.0.1:8080", cmd.get(1));
        assertEquals("--profile=burp_lab", cmd.get(2));
        assertEquals("--device=desktop", cmd.get(3));
        assertEquals("http://127.0.0.1:8088", cmd.get(4));

        List<String> strictCmd = OhbrowLauncher.buildCommand(
                fakeExe,
                "http://127.0.0.1:8080",
                "burp_lab",
                "desktop",
                "https://target.authorized.lab",
                true
        );
        assertEquals("--burp-strict=http://127.0.0.1:8080", strictCmd.get(1));
        assertEquals("https://target.authorized.lab", strictCmd.get(4));
    }

    @Test
    void rejectsUnsafeCharactersAndNonHttpStartUrls() {
        assertEquals(OhbrowLauncher.DEFAULT_BURP_PROXY,
                OhbrowLauncher.normalizeProxyUrl("http://127.0.0.1:8080; calc.exe"));
        assertEquals(OhbrowLauncher.DEFAULT_START_URL,
                OhbrowLauncher.normalizeStartUrl("file:///C:/Windows/win.ini"));
        assertEquals(OhbrowLauncher.DEFAULT_START_URL,
                OhbrowLauncher.normalizeStartUrl("javascript:alert(1)"));
        assertEquals("https://ginandjuice.shop",
                OhbrowLauncher.normalizeStartUrl("https://ginandjuice.shop"));
        assertEquals("android", OhbrowLauncher.normalizeDevice("android"));
        assertEquals("iphone", OhbrowLauncher.normalizeDevice("ios"));
        assertEquals("desktop", OhbrowLauncher.normalizeDevice("unknown"));
    }

    @Test
    void resolvesExplicitConfiguredExecutablePath(@TempDir Path tempDir) throws IOException {
        Path dummyExe = tempDir.resolve("ohbrow.exe");
        Files.writeString(dummyExe, "stub");

        Path resolved = OhbrowLauncher.resolveExecutable(dummyExe.toString());
        assertNotNull(resolved);
        assertEquals(dummyExe.toAbsolutePath().normalize(), resolved);
    }
}
