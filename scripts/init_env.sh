#!/usr/bin/env bash
#
# init_env.sh — [warstwa 1] Inicjowanie środowiska.
# ---------------------------------------------------------------------------
# Weryfikuje narzędzia, buduje podatny cel z AddressSanitizer i przygotowuje
# katalogi robocze. Skrypt jest idempotentny — można go uruchamiać wielokrotnie.
#
# Użycie:
#   ./scripts/init_env.sh
#
# Zmienne środowiskowe:
#   CC   - kompilator C (domyślnie gcc)
#
set -euo pipefail

# Katalog główny repozytorium = rodzic katalogu scripts/.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[init] Katalog projektu: $ROOT_DIR"

# --- 1. Weryfikacja wymaganych narzędzi ------------------------------------
require() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "[init][BŁĄD] Brak wymaganego narzędzia: $1" >&2
        exit 1
    fi
    echo "[init] OK: $1 ($(command -v "$1"))"
}

require "${CC:-gcc}"
require make
require python3

# --- 2. Sprawdzenie dostępności AddressSanitizer ---------------------------
CC_BIN="${CC:-gcc}"
echo "[init] Test kompilacji z AddressSanitizer..."
TMP_C="$(mktemp --suffix=.c)"
TMP_BIN="$(mktemp)"
echo 'int main(void){return 0;}' > "$TMP_C"
if "$CC_BIN" -fsanitize=address -o "$TMP_BIN" "$TMP_C" >/dev/null 2>&1; then
    echo "[init] OK: kompilator wspiera -fsanitize=address"
else
    echo "[init][BŁĄD] Kompilator nie wspiera AddressSanitizer." >&2
    rm -f "$TMP_C" "$TMP_BIN"
    exit 1
fi
rm -f "$TMP_C" "$TMP_BIN"

# --- 3. Budowanie celu -----------------------------------------------------
echo "[init] Budowanie podatnego celu..."
make -C target clean >/dev/null 2>&1 || true
make -C target

# --- 4. Przygotowanie katalogów wyjściowych --------------------------------
mkdir -p findings/crashes
echo "[init] Utworzono katalog wyników: findings/"

echo "[init] Środowisko gotowe. Uruchom kampanię: ./scripts/run_fuzz.sh"
