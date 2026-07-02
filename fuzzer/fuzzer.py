#!/usr/bin/env python3
"""
fuzzer.py
---------------------------------------------------------------------------
Orkiestrator kampanii fuzzingowej (mutation-based).

Spina trzy warstwy frameworka:
  1. inicjowanie środowiska  — wczytanie korpusu ziaren, przygotowanie katalogów
  2. wykonanie binarne       — uruchomienie celu jako podprocesu z podaniem
                               zmutowanego wejścia na stdin
  3. walidacja odpowiedzi    — klasyfikacja wyniku przez validator.py i zapis
                               unikalnych crashy

Pętla główna:
  - wybiera przypadek bazowy z korpusu,
  - nakłada na niego mutacje (mutations.mutate),
  - uruchamia cel,
  - waliduje wynik; nowe unikalne crashe zapisuje do katalogu crashes/,
  - ciekawe wejścia (nowe crashe) dołącza z powrotem do korpusu.

Uruchomienie:
    python3 fuzzer.py --target ../build/vulnerable_parser \\
        --corpus corpus --out ../findings --iterations 5000

Zależności: wyłącznie biblioteka standardowa Pythona (3.8+).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import List

import mutations
from validator import RunResult, analyze


class FuzzCampaign:
    """Zarządza pojedynczą kampanią fuzzingową nad jednym celem."""

    def __init__(self, target: str, corpus_dir: Path, out_dir: Path,
                 timeout: float = 1.0, seed: int | None = None):
        self.target = target
        self.corpus_dir = corpus_dir
        self.out_dir = out_dir
        self.crashes_dir = out_dir / "crashes"
        self.timeout = timeout

        # Stan kampanii.
        self.corpus: List[bytes] = []
        self.seen_signatures: set[str] = set()
        self.total_execs = 0
        self.total_crashes = 0
        self.start_time = 0.0

        if seed is not None:
            random.seed(seed)

    # ---------------------------------------------------------------- setup
    def initialize(self) -> None:
        """[1] Inicjowanie środowiska: katalogi wyjściowe + wczytanie korpusu."""
        self.crashes_dir.mkdir(parents=True, exist_ok=True)

        if not Path(self.target).exists():
            raise FileNotFoundError(
                f"Nie znaleziono binarki celu: {self.target}. "
                f"Zbuduj cel (make -C target) przed uruchomieniem fuzzera."
            )

        for path in sorted(self.corpus_dir.glob("*")):
            if path.is_file():
                self.corpus.append(path.read_bytes())

        if not self.corpus:
            # Bez ziaren start od minimalnego, niepustego wejścia.
            self.corpus.append(b"ECHO hello\n")

        print(f"[init] Cel: {self.target}")
        print(f"[init] Wczytano {len(self.corpus)} przypadkow z korpusu")
        print(f"[init] Wyniki: {self.out_dir}")

    # ------------------------------------------------------------- execution
    def run_target(self, data: bytes) -> RunResult:
        """[2] Wykonanie binarne: uruchom cel, podaj `data` na stdin."""
        # ASAN: bez halt_on_error=0 — chcemy zatrzymać na pierwszym błędzie,
        # aby sygnał crasha był jednoznaczny.
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1")

        try:
            proc = subprocess.run(
                [self.target],
                input=data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout,
                env=env,
            )
            return RunResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired as e:
            return RunResult(
                returncode=0,
                stdout=e.stdout or b"",
                stderr=e.stderr or b"",
                timed_out=True,
            )

    # ------------------------------------------------------------- validation
    def handle_result(self, data: bytes, result: RunResult) -> bool:
        """[3] Walidacja odpowiedzi. Zwraca True, jeśli to nowy unikalny crash."""
        info = analyze(result)
        if not info.is_crash:
            return False

        self.total_crashes += 1

        # Deduplikacja po sygnaturze (typ błędu + górne ramki stosu).
        if info.signature in self.seen_signatures:
            return False

        self.seen_signatures.add(info.signature)

        # Zapis przypadku wywołującego crash + metadanych.
        crash_id = f"crash_{info.signature}"
        input_path = self.crashes_dir / f"{crash_id}.bin"
        meta_path = self.crashes_dir / f"{crash_id}.json"
        input_path.write_bytes(data)
        meta_path.write_text(json.dumps({
            "signature": info.signature,
            "crash_type": info.crash_type,
            "signal": info.signal_name,
            "top_frames": info.top_frames,
            "summary": info.summary(),
            "input_repr": data.decode("utf-8", errors="replace")[:200],
            "exec_index": self.total_execs,
        }, indent=2, ensure_ascii=False))

        # Dołącz ciekawe wejście z powrotem do korpusu (proste "coverage feedback").
        self.corpus.append(data)

        print(f"[CRASH] nowy unikalny: {info.summary()}  "
              f"(sygnatura {info.signature}, exec #{self.total_execs})")
        return True

    # ------------------------------------------------------------------ loop
    def run(self, iterations: int) -> dict:
        """Pętla główna kampanii: mutuj -> wykonaj -> waliduj."""
        self.start_time = time.time()
        print(f"[run] Start kampanii: {iterations} iteracji\n")

        for i in range(iterations):
            base = random.choice(self.corpus)
            data = mutations.mutate(base)
            result = self.run_target(data)
            self.total_execs += 1
            self.handle_result(data, result)

            if (i + 1) % 1000 == 0:
                self._progress()

        return self.report()

    def _progress(self) -> None:
        elapsed = max(1e-6, time.time() - self.start_time)
        eps = self.total_execs / elapsed
        print(f"[progress] execs={self.total_execs} "
              f"unikalne_crashe={len(self.seen_signatures)} "
              f"exec/s={eps:.0f}")

    # ---------------------------------------------------------------- report
    def report(self) -> dict:
        """Buduje i zapisuje raport końcowy JSON."""
        elapsed = time.time() - self.start_time
        summary = {
            "target": self.target,
            "total_execs": self.total_execs,
            "total_crashes_observed": self.total_crashes,
            "unique_crashes": len(self.seen_signatures),
            "signatures": sorted(self.seen_signatures),
            "elapsed_seconds": round(elapsed, 2),
            "execs_per_second": round(self.total_execs / max(1e-6, elapsed), 1),
            "final_corpus_size": len(self.corpus),
        }
        report_path = self.out_dir / "report.json"
        report_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False))

        print("\n" + "=" * 60)
        print("PODSUMOWANIE KAMPANII")
        print("=" * 60)
        print(f"  Wykonania (execs):        {summary['total_execs']}")
        print(f"  Zaobserwowane crashe:     {summary['total_crashes_observed']}")
        print(f"  Unikalne crashe:          {summary['unique_crashes']}")
        print(f"  Czas:                     {summary['elapsed_seconds']} s")
        print(f"  Przepustowosc:            {summary['execs_per_second']} exec/s")
        print(f"  Raport:                   {report_path}")
        print("=" * 60)
        return summary


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Mutation-based fuzzer dla podatnego celu (framework wykrywania podatnosci)."
    )
    p.add_argument("--target", required=True, help="Sciezka do binarki celu.")
    p.add_argument("--corpus", default="corpus", help="Katalog z ziarnami korpusu.")
    p.add_argument("--out", default="../findings", help="Katalog na wyniki (crashe, raport).")
    p.add_argument("--iterations", type=int, default=5000, help="Liczba iteracji fuzzingu.")
    p.add_argument("--timeout", type=float, default=1.0, help="Timeout pojedynczego uruchomienia (s).")
    p.add_argument("--seed", type=int, default=None, help="Ziarno RNG dla powtarzalnosci.")
    p.add_argument("--fail-on-crash", action="store_true",
                   help="Zwroc kod wyjscia 1, jesli wykryto jakikolwiek unikalny crash (tryb CI).")
    return p.parse_args(argv)


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    campaign = FuzzCampaign(
        target=args.target,
        corpus_dir=Path(args.corpus),
        out_dir=Path(args.out),
        timeout=args.timeout,
        seed=args.seed,
    )
    campaign.initialize()
    summary = campaign.run(args.iterations)

    if args.fail_on_crash and summary["unique_crashes"] > 0:
        print(f"\n[ci] Wykryto {summary['unique_crashes']} unikalnych crashy "
              f"-> kod wyjscia 1")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
