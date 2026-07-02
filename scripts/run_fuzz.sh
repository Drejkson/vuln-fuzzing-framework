#!/usr/bin/env bash
#
# run_fuzz.sh — [warstwa 2+3] Uruchomienie kampanii fuzzingowej.
# ---------------------------------------------------------------------------
# Cienki wrapper na fuzzer.py: ustala domyślne ścieżki, sprawdza czy cel jest
# zbudowany i przekazuje parametry do orkiestratora w Pythonie.
#
# Użycie:
#   ./scripts/run_fuzz.sh [LICZBA_ITERACJI] [--fail-on-crash]
#
# Przykłady:
#   ./scripts/run_fuzz.sh                 # domyślnie 5000 iteracji
#   ./scripts/run_fuzz.sh 20000           # dłuższa kampania
#   ./scripts/run_fuzz.sh 3000 --fail-on-crash   # tryb CI (kod wyjścia 1 na crash)
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGET="build/vulnerable_parser"
ITERATIONS="${1:-5000}"
shift || true
EXTRA_ARGS=("$@")

# Zbuduj cel, jeśli jeszcze nie istnieje.
if [[ ! -x "$TARGET" ]]; then
    echo "[run] Cel nie zbudowany — uruchamiam init_env.sh..."
    ./scripts/init_env.sh
fi

echo "[run] Uruchamiam kampanię: $ITERATIONS iteracji"
python3 fuzzer/fuzzer.py \
    --target "$TARGET" \
    --corpus fuzzer/corpus \
    --out findings \
    --iterations "$ITERATIONS" \
    --seed 1337 \
    "${EXTRA_ARGS[@]}"
