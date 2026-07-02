"""
mutations.py
---------------------------------------------------------------------------
Strategie mutacji dla fuzzera mutation-based.

Każda strategia przyjmuje bajty wejściowe (jeden przypadek testowy z korpusu)
i zwraca zmutowaną kopię. Strategie są celowo proste i deterministyczne w
działaniu na poziomie pojedynczej operacji, ale losowo dobierane w pętli
fuzzera, co daje szeroki zasięg eksploracji przestrzeni wejść.

Zestaw strategii wzorowany jest na klasycznych mutacjach z AFL:
  - bit flip / byte flip
  - arytmetyka na bajtach (+/- małe wartości)
  - podstawianie "interesujących" wartości brzegowych
  - wstawianie / usuwanie / duplikacja bloków
  - wstrzykiwanie tokenów ze słownika (dictionary)

Moduł nie ma zależności zewnętrznych — tylko biblioteka standardowa.
"""

from __future__ import annotations

import random
from typing import Callable, List

# "Interesujące" wartości brzegowe — częste źródła błędów (0, 255, granice int).
INTERESTING_BYTES = [0x00, 0x01, 0x7F, 0x80, 0xFF]
INTERESTING_WORDS = [0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF]

# Domyślny słownik tokenów specyficznych dla protokołu celu.
# Wstrzykiwanie słów kluczowych znacząco przyspiesza dotarcie do handlerów
# ukrytych za dopasowaniem literałów (np. nazw komend).
DEFAULT_DICTIONARY: List[bytes] = [
    b"ECHO ", b"LEN ", b"AUTH ", b"SET ", b"HEX ", b"LOG ", b"QUIT",
    b"s3cr3t", b"=", b"%s", b"%n", b"%x%x%x%x",
    b"A" * 128, b"41" * 64,
]


def _rand_index(data: bytes) -> int:
    """Zwraca losowy prawidłowy indeks w danych (lub 0 dla pustych danych)."""
    if not data:
        return 0
    return random.randrange(len(data))


def flip_bit(data: bytes) -> bytes:
    """Odwraca pojedynczy losowy bit."""
    if not data:
        return data
    b = bytearray(data)
    i = _rand_index(b)
    b[i] ^= 1 << random.randrange(8)
    return bytes(b)


def flip_byte(data: bytes) -> bytes:
    """Zastępuje losowy bajt losową wartością."""
    if not data:
        return bytes([random.randrange(256)])
    b = bytearray(data)
    b[_rand_index(b)] = random.randrange(256)
    return bytes(b)


def arith_byte(data: bytes) -> bytes:
    """Dodaje/odejmuje małą wartość do losowego bajtu (arytmetyka mod 256)."""
    if not data:
        return data
    b = bytearray(data)
    i = _rand_index(b)
    delta = random.randint(-35, 35)
    b[i] = (b[i] + delta) & 0xFF
    return bytes(b)


def set_interesting(data: bytes) -> bytes:
    """Wstawia interesującą wartość brzegową (bajt lub słowo 16-bit)."""
    if not data:
        return bytes([random.choice(INTERESTING_BYTES)])
    b = bytearray(data)
    i = _rand_index(b)
    if random.random() < 0.5 or len(b) < 2:
        b[i] = random.choice(INTERESTING_BYTES)
    else:
        word = random.choice(INTERESTING_WORDS)
        j = min(i, len(b) - 2)
        b[j] = word & 0xFF
        b[j + 1] = (word >> 8) & 0xFF
    return bytes(b)


def insert_block(data: bytes) -> bytes:
    """Wstawia losowy blok bajtów (potencjalne przepełnienie długości)."""
    b = bytearray(data)
    i = _rand_index(b) if b else 0
    size = random.choice([1, 2, 4, 8, 16, 32, 64, 128])
    block = bytes(random.randrange(256) for _ in range(size))
    b[i:i] = block
    return bytes(b)


def delete_block(data: bytes) -> bytes:
    """Usuwa losowy blok bajtów (skracanie wejścia)."""
    if len(data) < 2:
        return data
    b = bytearray(data)
    i = _rand_index(b)
    size = random.randint(1, max(1, len(b) - i))
    del b[i:i + size]
    return bytes(b)


def duplicate_block(data: bytes) -> bytes:
    """Duplikuje istniejący blok — tani sposób na wygenerowanie długich wejść."""
    if not data:
        return data
    b = bytearray(data)
    i = _rand_index(b)
    size = random.randint(1, len(b) - i)
    block = b[i:i + size]
    times = random.choice([2, 4, 8, 16])
    b[i:i + size] = block * times
    return bytes(b)


def inject_dictionary(data: bytes, dictionary: List[bytes]) -> bytes:
    """Wstrzykuje losowy token ze słownika w losowe miejsce."""
    if not dictionary:
        return data
    b = bytearray(data)
    token = random.choice(dictionary)
    i = _rand_index(b) if b else 0
    b[i:i] = token
    return bytes(b)


# Rejestr strategii bez argumentów dodatkowych.
_SIMPLE_STRATEGIES: List[Callable[[bytes], bytes]] = [
    flip_bit,
    flip_byte,
    arith_byte,
    set_interesting,
    insert_block,
    delete_block,
    duplicate_block,
]


def mutate(data: bytes, dictionary: List[bytes] | None = None,
           max_stack: int = 4) -> bytes:
    """
    Nakłada od 1 do `max_stack` losowych mutacji na wejście ("stacked mutations").

    Łączenie kilku mutacji na raz zwiększa różnorodność generowanych wejść i
    jest standardową techniką w fuzzingu mutation-based.
    """
    if dictionary is None:
        dictionary = DEFAULT_DICTIONARY

    out = data
    for _ in range(random.randint(1, max_stack)):
        if random.random() < 0.2:
            out = inject_dictionary(out, dictionary)
        else:
            strategy = random.choice(_SIMPLE_STRATEGIES)
            out = strategy(out)
    return out
