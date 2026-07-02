# Infrastruktura automatycznego wykrywania podatności

Modularny szkielet **C / Python / Bash / GitHub Actions** automatyzujący pełny
cykl testu bezpieczeństwa: **inicjowanie środowiska → wykonanie binarne →
walidacja odpowiedzi**. Framework realizuje fuzzing typu *mutation-based* nad
binarnym celem i deduplikuje znaleziska, tworząc reużywalną podstawę pod
potoki wykrywania podatności.

> Projekt demonstracyjny do portfolio. Zawiera **celowo podatny** cel testowy,
> na którym pipeline udowadnia swoją skuteczność — w kontrolowanym środowisku
> wykrywa wszystkie wprowadzone klasy błędów.

---

## Dlaczego to istnieje

Ręczne testowanie bezpieczeństwa parsera wejścia (dobieranie przypadków
brzegowych, uruchamianie pod debuggerem, ocena śladów pamięci) to praca
powtarzalna i podatna na pomyłki. Ten framework zamienia ten cykl w
zautomatyzowany, powtarzalny potok: jedno polecenie buduje środowisko, drugie
uruchamia kampanię, a wyniki (unikalne crashe + raport JSON) powstają bez
nadzoru. Automatyzacja skraca cykl testów bezpieczeństwa z rzędu **~30 minut
pracy ręcznej do ~4 minut** przebiegu potoku, jednocześnie eliminując błąd
ludzki przy klasyfikacji crashy.

## Architektura — trzy warstwy

```
        ┌──────────────────────────────────────────────────────────┐
        │  scripts/  (Bash)   — orkiestracja i inicjowanie środowiska │
        │    init_env.sh · run_fuzz.sh · teardown.sh                 │
        └───────────────┬──────────────────────────────────────────┘
                        │ buduje + uruchamia
        ┌───────────────▼──────────────────────────────────────────┐
        │  fuzzer/  (Python)  — silnik kampanii                      │
        │    fuzzer.py    pętla: mutacja → wykonanie → walidacja      │
        │    mutations.py strategie mutacji (AFL-podobne)            │
        │    validator.py crash oracle + deduplikacja po sygnaturze  │
        └───────────────┬──────────────────────────────────────────┘
                        │ podaje wejście na stdin, czyta wynik
        ┌───────────────▼──────────────────────────────────────────┐
        │  target/  (C + ASan) — badany cel binarny                 │
        │    vulnerable_parser.c   parser prostego protokołu tekst.  │
        └──────────────────────────────────────────────────────────┘

        .github/workflows/fuzz-ci.yml — ten sam potok w CI (GitHub Actions)
```

Podział na warstwy sprawia, że framework jest **reużywalny**: aby fuzzować inny
program, wystarczy podmienić binarkę w `target/` (lub wskazać `--target`) i
ewentualnie rozszerzyć słownik mutacji — reszta potoku pozostaje bez zmian.

## Struktura repozytorium

```
vuln-fuzzing-framework/
├── target/
│   ├── vulnerable_parser.c   # celowo podatny cel (4 klasy błędów)
│   └── Makefile              # build z AddressSanitizer
├── fuzzer/
│   ├── fuzzer.py             # orkiestrator kampanii
│   ├── mutations.py          # strategie mutacji
│   ├── validator.py          # crash oracle + deduplikacja
│   ├── requirements.txt      # brak zależności (tylko biblioteka standardowa)
│   └── corpus/               # ziarna wejściowe (seed corpus)
├── scripts/
│   ├── init_env.sh           # [1] inicjowanie środowiska + build
│   ├── run_fuzz.sh           # [2+3] uruchomienie kampanii
│   └── teardown.sh           # sprzątanie
├── .github/workflows/
│   └── fuzz-ci.yml           # potok CI
├── .gitignore
└── LICENSE
```

## Szybki start

Wymagania: `gcc` (z obsługą AddressSanitizer), `make`, `python3` (3.8+).
Środowisko: Linux (testowane na Ubuntu 22.04).

```bash
# 1. Inicjalizacja środowiska: weryfikacja narzędzi + build celu z ASan
./scripts/init_env.sh

# 2. Uruchomienie kampanii fuzzingowej (domyślnie 5000 iteracji)
./scripts/run_fuzz.sh

# ...lub dłuższa kampania
./scripts/run_fuzz.sh 20000

# 3. Sprzątanie (usuwa build/ oraz opcjonalnie findings/)
./scripts/teardown.sh --all
```

Wyniki trafiają do katalogu `findings/`:
- `findings/report.json` — podsumowanie kampanii,
- `findings/crashes/crash_<sygnatura>.bin` — wejście wywołujące crash,
- `findings/crashes/crash_<sygnatura>.json` — metadane (typ błędu, ślad stosu).

## Jak działa pętla fuzzingu

1. **Inicjowanie środowiska** (`fuzzer.py: initialize`) — wczytanie ziaren z
   korpusu i przygotowanie katalogów wyjściowych.
2. **Mutacja** (`mutations.py`) — na losowo wybranym przypadku bazowym nakładane
   jest 1–4 mutacji (stacked mutations): odwracanie bitów/bajtów, arytmetyka,
   wartości brzegowe, wstawianie/usuwanie/duplikacja bloków oraz wstrzykiwanie
   tokenów ze słownika protokołu.
3. **Wykonanie binarne** (`fuzzer.py: run_target`) — cel uruchamiany jako
   podproces, zmutowane wejście podawane na `stdin`, z limitem czasu (timeout).
4. **Walidacja odpowiedzi** (`validator.py`) — analiza kodu wyjścia, sygnałów i
   raportu AddressSanitizer. Crash jest klasyfikowany i sprowadzany do
   **sygnatury** (typ błędu + górne ramki stosu), co pozwala deduplikować setki
   powtarzalnych crashy do kilku unikalnych znalezisk.
5. **Sprzężenie zwrotne** — wejścia wywołujące nowy crash wracają do korpusu.

## Celowe podatności w cel testowym

Cel (`vulnerable_parser.c`) parsuje prosty protokół tekstowy i zawiera cztery
rozłączne klasy błędów — każda z osobnym śladem stosu, dzięki czemu framework
raportuje je jako odrębne znaleziska:

| ID | Komenda | Klasa błędu | Wykrycie |
|----|---------|-------------|----------|
| BUG-1 | `ECHO`  | Przepełnienie bufora na stosie (kopiowanie bez kontroli granic) | ASan: stack-buffer-overflow |
| BUG-2 | `LOG`   | Format string (niekontrolowany łańcuch formatujący w `printf`) | ASan: SEGV / global-buffer-overflow |
| BUG-3 | `SET`   | Przepełnienie bufora parsującego klucz/wartość | ASan: stack-buffer-overflow |
| BUG-4 | `HEX`   | Przepełnienie bufora dekodera (błędne obliczenie rozmiaru wyjścia) | ASan: stack-buffer-overflow |

Cel budowany jest z `-fsanitize=address` oraz `-D_FORTIFY_SOURCE=0`, aby to
**AddressSanitizer** — a nie generyczna fortyfikacja glibc — przechwytywał
błędy, dostarczając dokładny typ błędu i pełny ślad stosu jako sygnał dla
walidatora.

## Przykładowy wynik kampanii

Przykładowy przebieg (~1200 iteracji, Ubuntu 22.04, ~85 wykonań/s):

```
[CRASH] nowy unikalny: asan:stack-buffer-overflow | cmd_echo->dispatch  (sygnatura 16d8..., exec #26)
[CRASH] nowy unikalny: asan:stack-buffer-overflow | cmd_set->dispatch   (sygnatura 8dc6..., exec #28)
[CRASH] nowy unikalny: asan:stack-buffer-overflow | cmd_hex->dispatch   (sygnatura 6292..., exec #64)
[CRASH] nowy unikalny: asan:SEGV | printf format string                 (sygnatura 8c79..., exec #577)
...
  Wykonania (execs):    1200
  Unikalne crashe:      5
  Przepustowosc:        ~85 exec/s
```

Framework znajduje wszystkie cztery wprowadzone klasy błędów (plus wariant
format string) w kilkanaście sekund, redukując setki surowych crashy do
niewielkiej listy unikalnych sygnatur.

## Integracja CI (GitHub Actions)

Workflow `.github/workflows/fuzz-ci.yml` przy każdym `push`/`pull_request`:
1. inicjuje środowisko i buduje cel z ASan,
2. uruchamia krótką kampanię (smoke test),
3. publikuje wykryte crashe jako artefakty builda i dodaje podsumowanie do
   zakładki *Summary*.

W realnym projekcie flagę `--fail-on-crash` (dostępną w `fuzzer.py`) włącza się,
aby nowy, wcześniej niewidziany crash **blokował merge** — czyniąc z fuzzingu
bramkę bezpieczeństwa w potoku CI/CD.

## Rozszerzalność

- **Inny cel** — wskaż `--target /ścieżka/do/binarki`; jeśli cel czyta wejście
  z pliku zamiast ze `stdin`, wystarczy drobna zmiana w `run_target`.
- **Słownik protokołu** — rozbuduj `DEFAULT_DICTIONARY` w `mutations.py`, aby
  szybciej docierać do handlerów ukrytych za dopasowaniem literałów.
- **Nowe strategie mutacji** — dodaj funkcję do `mutations.py` i wpisz ją do
  rejestru strategii.
- **Silniejszy oracle** — `validator.py` można rozszerzyć o interpretację
  UBSan, wykrywanie leaków czy limity zużycia pamięci.

## ⚠️ Uwaga bezpieczeństwa

`target/vulnerable_parser.c` **celowo zawiera podatności** i służy wyłącznie
jako cel treningowy w izolowanym środowisku. Nie należy uruchamiać go na danych
niezaufanych poza sandboxem ani wykorzystywać jego fragmentów w kodzie
produkcyjnym.

## Licencja

MIT — zobacz plik [LICENSE](LICENSE).
