#!/usr/bin/env bash
#
# teardown.sh — Sprzątanie środowiska.
# ---------------------------------------------------------------------------
# Usuwa artefakty budowania oraz (opcjonalnie) wyniki kampanii.
#
# Użycie:
#   ./scripts/teardown.sh            # usuwa tylko artefakty budowania
#   ./scripts/teardown.sh --all      # usuwa też katalog findings/ z crashami
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[teardown] Usuwam artefakty budowania..."
make -C target clean >/dev/null 2>&1 || true
rm -rf build

if [[ "${1:-}" == "--all" ]]; then
    echo "[teardown] Usuwam wyniki kampanii (findings/)..."
    rm -rf findings
fi

echo "[teardown] Gotowe."
