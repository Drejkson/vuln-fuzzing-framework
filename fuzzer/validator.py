"""
validator.py
---------------------------------------------------------------------------
Walidacja odpowiedzi celu — "crash oracle" frameworka.

Zadaniem walidatora jest zdecydowanie, czy pojedyncze uruchomienie celu
zakończyło się błędem bezpieczeństwa, oraz sklasyfikowanie tego błędu tak,
aby dało się deduplikować powtarzające się crashe.

Sygnały traktowane jako crash:
  - proces zakończony sygnałem (returncode < 0 w konwencji subprocess POSIX)
    np. SIGSEGV (-11), SIGABRT (-6), SIGBUS (-7), SIGFPE (-8)
  - obecność raportu AddressSanitizer w stderr ("ERROR: AddressSanitizer")
  - timeout (potencjalna pętla nieskończona / DoS)

Deduplikacja crashy odbywa się po skrócie (hash) charakterystyki błędu:
typ błędu wg ASan + kilka górnych ramek stosu. Dzięki temu setki wejść
wywołujących ten sam bug redukują się do jednego unikalnego znaleziska.
"""

from __future__ import annotations

import hashlib
import re
import signal
from dataclasses import dataclass, field
from typing import List, Optional

# Sygnały świadczące o naruszeniu bezpieczeństwa pamięci / przerwaniu.
CRASH_SIGNALS = {
    signal.SIGSEGV,
    signal.SIGABRT,
    signal.SIGBUS,
    signal.SIGFPE,
    signal.SIGILL,
}

# Wzorce do wyodrębnienia typu błędu i ramek stosu z raportu ASan.
_ASAN_ERROR_RE = re.compile(r"ERROR: AddressSanitizer: ([\w-]+)")
_ASAN_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)")


@dataclass
class RunResult:
    """Surowy wynik pojedynczego uruchomienia celu."""
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False


@dataclass
class CrashInfo:
    """Zwięzła charakterystyka wykrytego crasha."""
    is_crash: bool
    crash_type: str = "none"
    signal_name: str = ""
    top_frames: List[str] = field(default_factory=list)
    signature: str = ""

    def summary(self) -> str:
        parts = [self.crash_type]
        if self.signal_name:
            parts.append(self.signal_name)
        if self.top_frames:
            parts.append("->".join(self.top_frames[:2]))
        return " | ".join(parts)


def _signal_name(returncode: int) -> str:
    """Mapuje ujemny returncode subprocess na nazwę sygnału."""
    if returncode >= 0:
        return ""
    try:
        return signal.Signals(-returncode).name
    except ValueError:
        return f"SIG{-returncode}"


def _parse_asan(stderr_text: str) -> tuple[Optional[str], List[str]]:
    """Wyodrębnia typ błędu ASan oraz górne ramki stosu (nazwy funkcji)."""
    m = _ASAN_ERROR_RE.search(stderr_text)
    crash_type = m.group(1) if m else None
    frames = _ASAN_FRAME_RE.findall(stderr_text)
    return crash_type, frames


def analyze(result: RunResult) -> CrashInfo:
    """
    Analizuje wynik uruchomienia i zwraca CrashInfo z sygnaturą deduplikacji.
    """
    stderr_text = result.stderr.decode("utf-8", errors="replace")

    # 1) Timeout — potencjalna pętla nieskończona / zawieszenie.
    if result.timed_out:
        sig = hashlib.sha1(b"timeout").hexdigest()[:12]
        return CrashInfo(is_crash=True, crash_type="timeout", signature=sig)

    # 2) Raport AddressSanitizer w stderr.
    asan_type, frames = _parse_asan(stderr_text)
    if asan_type:
        # Sygnatura = typ błędu + 3 górne ramki (odporne na adresy runtime).
        key = asan_type + "|" + "|".join(frames[:3])
        sig = hashlib.sha1(key.encode()).hexdigest()[:12]
        return CrashInfo(
            is_crash=True,
            crash_type=f"asan:{asan_type}",
            top_frames=frames[:3],
            signature=sig,
        )

    # 3) Zakończenie sygnałem bez raportu ASan.
    if result.returncode < 0 and (-result.returncode) in {int(s) for s in CRASH_SIGNALS}:
        sname = _signal_name(result.returncode)
        sig = hashlib.sha1(("signal|" + sname).encode()).hexdigest()[:12]
        return CrashInfo(
            is_crash=True,
            crash_type="signal",
            signal_name=sname,
            signature=sig,
        )

    # 4) Brak crasha — normalne zakończenie.
    return CrashInfo(is_crash=False)
