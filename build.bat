@echo off
setlocal

REM Auto-detect local JDK 21 & Maven installed in %USERPROFILE%\tools if not already in PATH
if not exist "%JAVA_HOME%\bin\javac.exe" (
    if exist "%USERPROFILE%\tools\jdk21\bin\javac.exe" (
        set "JAVA_HOME=%USERPROFILE%\tools\jdk21"
        set "PATH=%JAVA_HOME%\bin;%PATH%"
    )
)

set "MVN_CMD=mvn"
where mvn >nul 2>nul
if errorlevel 1 (
    if exist "%USERPROFILE%\tools\maven\bin\mvn.cmd" (
        set "MVN_CMD=%USERPROFILE%\tools\maven\bin\mvn.cmd"
    ) else (
        echo [ERROR] Apache Maven tidak ditemukan di PATH maupun %%USERPROFILE%%\tools\maven.
        echo         Install JDK 21 + Maven terlebih dahulu.
        exit /b 1
    )
)

echo [BurpAI Pro v2.1.1] Running unit tests and packaging JAR (Java 21 / Montoya 2026.7)...
call "%MVN_CMD%" clean package
if errorlevel 1 (
    echo [ERROR] Build gagal. BurpAI-Pro.jar tidak diperbarui.
    exit /b 1
)

copy /Y target\BurpAI-Pro.jar BurpAI-Pro.jar >nul
if errorlevel 1 (
    echo [ERROR] Gagal menyalin target\BurpAI-Pro.jar.
    exit /b 1
)

echo [OK] Build sukses: BurpAI-Pro.jar siap di-load ke Burp Suite!
endlocal
