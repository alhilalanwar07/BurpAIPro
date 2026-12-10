package burp.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Pure-Java Safe Launcher for ohbrow Custom CEF Security Browser (BurpAI Pro v2.1.1).
 *
 * <p>Auto-discovers {@code ohbrow.exe}, validates proxy/target URLs strictly against
 * command injection (always uses {@link ProcessBuilder} argument arrays, never shell strings),
 * and launches ohbrow with {@code --burp=<proxy>} (which enables MITM SSL mode, isolated
 * {@code burp_lab} profile, DoH=off, and {@code <-loopback>;ohbrow.internal} bypass_list).</p>
 */
public final class OhbrowLauncher {
    public static final String DEFAULT_BURP_PROXY = "http://127.0.0.1:8080";
    public static final String DEFAULT_START_URL = "http://127.0.0.1:8088";
    public static final String DEFAULT_PROFILE = "burp_lab";
    public static final String DEFAULT_DEVICE = "desktop";

    public record LaunchOutcome(
            boolean started,
            String message,
            Path resolvedExecutable,
            List<String> command
    ) {
    }

    private OhbrowLauncher() {
    }

    /**
     * Resolves {@code ohbrow.exe} from explicit user path first, then standard workspace/install locations.
     */
    public static Path resolveExecutable(String configuredPath) {
        if (configuredPath != null && !configuredPath.isBlank()) {
            Path custom = Path.of(configuredPath.trim());
            if (Files.isRegularFile(custom)) {
                return custom.toAbsolutePath().normalize();
            }
        }

        List<Path> candidates = new ArrayList<>();
        // 1. Submodule build inside current working directory
        candidates.add(Path.of("ohbrow", "build", "Release", "ohbrow.exe"));
        candidates.add(Path.of("ohbrow", "build", "Debug", "ohbrow.exe"));
        // 2. Sibling Laragon workspace build
        candidates.add(Path.of("C:", "laragon", "www", "practice_burpsuite_etc", "ohbrow", "build", "Release", "ohbrow.exe"));
        candidates.add(Path.of("C:", "laragon", "www", "ohbrow", "build", "Release", "ohbrow.exe"));
        // 3. Installed per-user location (%LOCALAPPDATA%\Programs\ohbrow\ohbrow.exe)
        String localAppData = System.getenv("LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            candidates.add(Path.of(localAppData, "Programs", "ohbrow", "ohbrow.exe"));
        }
        String userHome = System.getProperty("user.home", "");
        if (!userHome.isBlank()) {
            candidates.add(Path.of(userHome, "AppData", "Local", "Programs", "ohbrow", "ohbrow.exe"));
        }

        for (Path cand : candidates) {
            if (Files.isRegularFile(cand)) {
                return cand.toAbsolutePath().normalize();
            }
        }

        // 4. Fallback: PATH lookup
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            for (String dir : pathEnv.split(File.pathSeparator)) {
                if (dir.isBlank()) {
                    continue;
                }
                Path cand = Path.of(dir.trim(), "ohbrow.exe");
                if (Files.isRegularFile(cand)) {
                    return cand.toAbsolutePath().normalize();
                }
            }
        }
        return null;
    }

    public static String normalizeProxyUrl(String rawProxy) {
        if (rawProxy == null || rawProxy.isBlank()) {
            return DEFAULT_BURP_PROXY;
        }
        String trimmed = rawProxy.trim();
        if (containsUnsafeChars(trimmed)) {
            return DEFAULT_BURP_PROXY;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://") && !lower.startsWith("socks5://")) {
            trimmed = "http://" + trimmed;
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    public static String normalizeStartUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return DEFAULT_START_URL;
        }
        String trimmed = rawUrl.trim();
        if (containsUnsafeChars(trimmed)) {
            return DEFAULT_START_URL;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
            return DEFAULT_START_URL;
        }
        return trimmed;
    }

    public static String normalizeDevice(String rawDevice) {
        if (rawDevice == null || rawDevice.isBlank()) {
            return DEFAULT_DEVICE;
        }
        return switch (rawDevice.trim().toLowerCase(Locale.ROOT)) {
            case "android" -> "android";
            case "iphone", "ios" -> "iphone";
            default -> "desktop";
        };
    }

    /**
     * Builds the safe argument array for {@link ProcessBuilder} (no shell interpretation).
     */
    public static List<String> buildCommand(
            Path executable,
            String proxyUrl,
            String profileId,
            String deviceMode,
            String startUrl
    ) {
        return buildCommand(executable, proxyUrl, profileId, deviceMode, startUrl, false);
    }

    public static List<String> buildCommand(
            Path executable,
            String proxyUrl,
            String profileId,
            String deviceMode,
            String startUrl,
            boolean strictTls
    ) {
        String safeProxy = normalizeProxyUrl(proxyUrl);
        String safeProfile = sanitizeProfileId(profileId);
        String safeDevice = normalizeDevice(deviceMode);
        String safeUrl = normalizeStartUrl(startUrl);
        String burpFlag = strictTls ? "--burp-strict=" : "--burp=";

        List<String> cmd = new ArrayList<>(6);
        cmd.add(executable.toAbsolutePath().normalize().toString());
        cmd.add(burpFlag + safeProxy);
        cmd.add("--profile=" + safeProfile);
        cmd.add("--device=" + safeDevice);
        cmd.add(safeUrl);
        return List.copyOf(cmd);
    }

    public static LaunchOutcome launch(
            String configuredExePath,
            String proxyUrl,
            String deviceMode,
            String startUrl
    ) {
        return launch(configuredExePath, proxyUrl, deviceMode, startUrl, false);
    }

    public static LaunchOutcome launch(
            String configuredExePath,
            String proxyUrl,
            String deviceMode,
            String startUrl,
            boolean strictTls
    ) {
        Path exe = resolveExecutable(configuredExePath);
        if (exe == null) {
            return new LaunchOutcome(
                    false,
                    "ohbrow.exe tidak ditemukan. Set path ohbrow.exe di tab BurpAI Pro > Settings (atau build submodule ohbrow/).",
                    null,
                    List.of()
            );
        }

        List<String> cmd = buildCommand(exe, proxyUrl, DEFAULT_PROFILE, deviceMode, startUrl, strictTls);
        String modeLabel = strictTls ? "--burp-strict" : "--burp";
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            if (exe.getParent() != null) {
                pb.directory(exe.getParent().toFile());
            }
            pb.start();
            return new LaunchOutcome(
                    true,
                    "ohbrow diluncurkan dengan " + modeLabel + "=" + normalizeProxyUrl(proxyUrl)
                            + " (profile=" + DEFAULT_PROFILE + ", device=" + normalizeDevice(deviceMode) + ").",
                    exe,
                    cmd
            );
        } catch (IOException ex) {
            return new LaunchOutcome(
                    false,
                    "Gagal menjalankan ohbrow.exe: " + ex.getMessage(),
                    exe,
                    cmd
            );
        }
    }

    private static String sanitizeProfileId(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_PROFILE;
        }
        String cleaned = raw.trim().replaceAll("[^a-zA-Z0-9_-]", "_");
        return cleaned.isEmpty() ? DEFAULT_PROFILE : cleaned;
    }

    private static boolean containsUnsafeChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || c == '"' || c == '\'' || c == ';' || c == '&' || c == '|' || c == '`') {
                return true;
            }
        }
        return false;
    }
}
