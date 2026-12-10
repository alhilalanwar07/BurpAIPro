# BurpAI Pro v2.1.1

Professional **Burp Suite Extension** (Java 21 LTS + Montoya API `2026.7`) paired with an **Async FastAPI AI Server** (`localhost:5000`) for **defensive passive security auditing, OWASP ASVS V2/V3 session diagnostics, API surface discovery, remediation verification, and executive reporting**.

> **Responsible Use:** Designed strictly for authorized security assessments, bug bounty programs within scope, educational labs, and defensive hardening verification. No automated exploit/attack payload injection is included.

---

## Architecture

- **Java Extension (`src/main/java/burp/`):** Java 21 LTS (Virtual Threads, `AutoCloseable HttpClient`), **Burp Montoya API `2026.7`**, decoupled pure-Java core (`burp.core`, `burp.model`, `burp.report`) with **16 JUnit 5 test suites**.
- **Python AI Server (`python/`):** Async **FastAPI**, **`httpx`**, **`openai` (`AsyncOpenAI`)**, **Pydantic v2** Structured Outputs, with **28 pytest tests** covering prompt-injection defense, token auth, contract versioning, retries, circuit breaker, and JSON repair pass.

### Supported AI Providers
| Provider | Default Model | Highlights |
|---|---|---|
| **`NVIDIA_NIM`** *(Default)* | `nvidia/nemotron-3-ultra-550b-a55b` | Native `integrate.api.nvidia.com/v1` + toggleable **NVIDIA Thinking Mode (`enable_thinking`)** for manual analysis (auto-OFF in Auto-Scan) |
| **`OPENAI`** | `gpt-5-mini` | OpenAI Responses API (`responses.parse`) with strict Pydantic schemas |
| **`OLLAMA`** | `qwen3` | 100% local & private inference (`127.0.0.1:11434`) |
| **`OPENAI_COMPATIBLE`** | `google/gemini-2.5-flash` | OpenRouter, Google Gemini OpenAI endpoint, Groq, LM Studio, vLLM |

---

## Complete Feature Set (14/14 — Phases 1 to 3)

### Phase 1 — Core Optimal Engine
1. **Settings Tab & Multi-Provider Config:** Server URL, Provider/Model presets, RAM-only API Key override (`.env` recommended), `Test Connection`, `Copy Server Token`, `Pause AI`, and live Queue/Cache monitors.
2. **Queue, Rate Limiter & Debounce:** Max 3 concurrent AI requests (`Semaphore` acquired before dispatch), `PriorityBlockingQueue` (`MANUAL > AUTO_SCAN`), 500ms endpoint+role debounce, bounded queue (50).
3. **Role-Aware Smart Cache & PayloadGuard:** Lock-free approximate LRU + Single-Flight deduplication, 60-min default / 5-min volatile TTL, role-aware SHA-256 `AUTH_IDENTITY` (preserves BOLA/IDOR separation while ignoring analytics cookies), 64 KB req / 256 KB resp UTF-8-safe truncation + binary skip.
4. **History Panel & Optional Persistence:** Filterable/sortable findings table, triage workflow (`New`, `Reviewed`, `False Positive`, `Fixed`), 3-tab detail viewer, optional `~/.burpai-pro/projects/<id>-findings.jsonl` (default **OFF**, 30-day retention).
5. **VulnCatalog & Multi-Format Export:** Standardized CWE + OWASP WSTG/ASVS catalog (`15` rules) exporting to **Markdown**, **HTML5** (strict XSS escaping), **CSV** (spreadsheet formula injection guard), **JSON**, and **SARIF 2.1.0** (with SHA-256 `partialFingerprints`).

### Phase 2 — Smarter Defensive Analysis
6. **Context-Aware Passive Analyze:** Per-host ring buffer of the last 2 request/response turns (8 KB/turn) with `Set-Cookie` summarized strictly to security flags without raw values.
7. **Parameter Risk Profiler (Local 0ms + AI Hints):** Static CWE/OWASP risk profiling for `PATH`/`QUERY`/`FORM`/`JSON` parameters with defensive validation guidance.
8. **Open in Repeater:** Live request index with masked header diff preview and optional auth-header stripping.
9. **False Positive Filter & Confidence Calibration:** Confidence rubric (`0–100%`), configurable threshold (default `60%`) that downgrades low-confidence findings to `Info` and blocks noisy Burp Issues, with instant re-evaluation.

### Phase 3 — Pro Features
10. **Native Burp Passive Scanner (`Montoya 2026.7`):** `PassiveScanCheck` (`ScanCheckType.PER_REQUEST`) with `ruleId + normalizedBaseUrl` deduplication, strict HTML escaping, shared `AnalysisCache`, and automatic Community Edition fallback.
11. **Guided Remediation Re-Check:** Explicit confirmation modal (send button disabled until acknowledged) that replays the unmodified request asynchronously and compares **9 security header & cookie controls (Before vs After)** with 1-click **Mark Finding as Fixed**.
12. **Passive API Surface, OpenAPI & GraphQL Inventory:** New **`Inventory`** tab passively extracting normalized HTTP endpoints, JS client routes, parameter names (no secret values), OpenAPI/Swagger specs & declared paths, and passive GraphQL introspection responses + MD/CSV/JSON export.
13. **Session & Auth Diagnostics (OWASP ASVS V2/V3 — Local 0ms):** Instant passive detection of `401`, `403` (CSRF vs RBAC), login redirects, cookie invalidations, and weak session cookie flags (with smart `XSRF-TOKEN` exception), mapped to explicit ASVS V2/V3 control IDs + Burp Session Handling Rule / Macro guidance.
14. **Observability Dashboard:** New **`Dashboard`** tab with 6 live KPI cards, Python `/health` Circuit Breaker & Daily Token Budget status, Top Affected Hosts table, and 2 custom Java2D horizontal bar charts that adapt dynamically to Burp Dark & Light themes via `UIManager` inside `paintComponent`.

### Built-In Security Hardening
- **Localhost Token Auth & Strict CORS:** `X-BurpAI-Token` (32-byte random token auto-synced to `~/.burpai-pro/server.token`), bound to `127.0.0.1`, strict localhost CORS.
- **Prompt Injection Defense:** Per-request 16-hex nonce delimiters (`<<<HTTP_DATA:<nonce>>>>`) + explicit untrusted-data guard instruction.
- **Resilience:** `schema_version=2` contract enforcement (`426 Upgrade Required`), selective retry on `429/5xx/timeout` with jitter & `Retry-After`, Circuit Breaker (5 failures → 60s OPEN), Daily Token Budget, and 1x structured JSON repair pass.
- **Secret Masking:** `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, JWTs, and password fields are masked across logs, AI prompts, History snapshots, and reports.

---

## Quickstart

### 1. Run the Python AI Server
```powershell
pip install -r python/requirements.txt
copy python\.env.example python\.env
```
Edit `python/.env` and set your provider key (e.g. `NVIDIA_API_KEY` from [build.nvidia.com](https://build.nvidia.com), `OPENAI_API_KEY`, or set `BURPAI_MODE=OLLAMA` for local models), then start the server:
```powershell
uvicorn python.server:app --host 127.0.0.1 --port 5000
```

### 2. Build & Test the Java Extension (JDK 21 + Maven)
```powershell
# Windows:
.\build.bat

# Linux / macOS:
./build.sh
```
This runs all **16 JUnit 5 test suites** and produces **`BurpAI-Pro.jar`** (`target/BurpAI-Pro.jar`).

### 3. Run Python Tests
```powershell
pip install pytest pytest-asyncio
pytest -v python/
```

### 4. Load into Burp Suite (Community or Professional)
1. Open **Extensions > Installed > Add > Extension type: Java** → select `BurpAI-Pro.jar`.
2. Open the **`BurpAI Pro`** tab (**Dashboard | Settings | History | Inventory**).
3. In **Settings**, verify **Server URL** (`http://127.0.0.1:5000`), choose your provider/model, and click **`Test Connection`** (`CONNECTED`).
4. Right-click any request/response in **Proxy > HTTP history** or **Repeater** → **`BurpAI Pro`**, or browse authorized lab targets passively.

### 5. Local Testing Lab (`demo_lab`) & `ohbrow` Browser Integration
- **Run the Local Mock Demo Lab (`127.0.0.1:8088`):**
  ```powershell
  python -m uvicorn demo_lab.lab_server:app --host 127.0.0.1 --port 8088
  ```
  Provides safe in-memory endpoints covering all 14 features including 1-click **VULNERABLE ↔ HARDENED** toggle for testing **#11 Re-Check Fix**.
- **Launch `ohbrow` Browser Directly from BurpAI Pro (`ohbrow/` submodule):**
  - Click **`Launch ohbrow (Burp)`** on the **Dashboard** or **Settings** tab (auto-detects `ohbrow/build/Release/ohbrow.exe` or `%LOCALAPPDATA%\Programs\ohbrow\ohbrow.exe`).
  - Launches `ohbrow` with `--burp=http://127.0.0.1:8080 --profile=burp_lab --device=desktop` (auto-enables MITM SSL mode, disables DoH conflicts, isolates profile cookies, and sets `bypass_list="<-loopback>;ohbrow.internal"` so `127.0.0.1:8088` flows through Burp Proxy automatically).
  - If cloning fresh with submodules:
    ```powershell
    git clone --recurse-submodules https://github.com/alhilalanwar07/BurpAIPro.git
    ```

---

## License & Author
Developed for cybersecurity education and authorized testing workflows by **Hilal**.
