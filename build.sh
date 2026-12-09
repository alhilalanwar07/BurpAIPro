#!/usr/bin/env bash
set -euo pipefail

if ! command -v mvn >/dev/null 2>&1; then
  echo "[ERROR] Apache Maven tidak ditemukan di PATH. Install JDK 21 + Maven terlebih dahulu."
  exit 1
fi

echo "[BurpAI Pro v2] Running unit tests and packaging JAR (Java 21 / Montoya 2026.7)..."
mvn clean package
cp -f target/BurpAI-Pro.jar BurpAI-Pro.jar
echo "[OK] Build sukses: BurpAI-Pro.jar siap di-load ke Burp Suite!"
