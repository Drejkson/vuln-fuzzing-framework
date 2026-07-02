# Architektura frameworka

Dokument opisuje wewnętrzny przepływ danych i decyzje projektowe. Uzupełnia
`README.md` o szczegóły techniczne przydatne przy rozbudowie potoku.

## Model przetwarzania

Framework realizuje klasyczną pętlę fuzzingu *mutation-based* z trzema
odpowiedzialnościami rozdzielonymi między warstwy:

```
   korpus ziaren
        │
        ▼
  ┌───────────┐   wybór bazy    ┌──────────────┐   zmutowane wejście
  │  corpus   │ ──────────────► │  mutations   │ ───────────────────┐
  └───────────┘                 └──────────────┘                    │
        ▲                                                            ▼
        │ nowe ciekawe wejście                              ┌────────────────┐
        │                                                   │  cel binarny   │
        │                                                   │  (subprocess)  │
  ┌───────────┐   sygnatura + zapis     ┌──────────────┐    └────────┬───────┘
  │ findings/ │ ◄────────────────────── │  validator   │ ◄───────────┘
  └───────────┘                         └──────────────┘   stdout/stderr/kod
```

## Odpowiedzialności modułów

### `target/vulnerable_parser.c`
Cel badany. Parser prostego protokołu tekstowego (komenda + argument na linię),
czytający ze `stdin`. Zawiera cztery rozłączne klasy błędów pamięci, każda
osiągalna inną komendą, dzięki czemu generują odrębne ślady stosu.

### `target/Makefile`
Buduje cel z `-fsanitize=address`. Kluczowe flagi:
- `-D_FORTIFY_SOURCE=0` — wyłącza fortyfikację glibc, aby błędy pamięci
  przechwytywał ASan (dokładny typ + ślad), a nie generyczny `abort()`.
- `-fno-builtin -fno-tree-loop-distribute-patterns` — zapobiega zamianie
  ręcznych pętli kopiujących na wewnętrzne `strcpy/memcpy` (które również są
  fortyfikowane), gwarantując, że zapisy poza granice trafiają do instrumentacji
  ASan.
- `-O1 -g -fno-omit-frame-pointer` — czytelne ślady stosu.

### `fuzzer/mutations.py`
Bezstanowe strategie mutacji operujące na `bytes`:
`flip_bit`, `flip_byte`, `arith_byte`, `set_interesting`, `insert_block`,
`delete_block`, `duplicate_block` oraz `inject_dictionary`. Funkcja `mutate`
nakłada 1–4 mutacji naraz (*stacked mutations*). Słownik `DEFAULT_DICTIONARY`
zawiera tokeny protokołu (nazwy komend, znaki formatujące, długie ciągi), co
skraca drogę do handlerów ukrytych za dopasowaniem literałów.

### `fuzzer/validator.py`
Crash oracle. `analyze(RunResult) -> CrashInfo` rozpoznaje crash na podstawie:
1. timeoutu (potencjalna pętla nieskończona / DoS),
2. raportu AddressSanitizer w `stderr` (`ERROR: AddressSanitizer: <typ>`),
3. zakończenia sygnałem (SIGSEGV/SIGABRT/SIGBUS/SIGFPE/SIGILL).

Każdy crash otrzymuje **sygnaturę** = skrót z typu błędu i trzech górnych ramek
stosu. Sygnatura jest odporna na losowe adresy runtime (ASLR), więc setki
wejść trafiających ten sam błąd redukują się do jednej pozycji.

### `fuzzer/fuzzer.py`
Orkiestrator (`FuzzCampaign`). Spina warstwy: `initialize` (środowisko),
`run_target` (wykonanie binarne), `handle_result` (walidacja + zapis unikalnych
crashy), `run` (pętla) i `report` (raport JSON). Wejścia wywołujące nowy crash
wracają do korpusu — proste sprzężenie zwrotne poszerzające bazę mutacji.

### `scripts/*.sh`
Warstwa orkiestracji. `init_env.sh` weryfikuje narzędzia i buduje cel;
`run_fuzz.sh` uruchamia kampanię z sensownymi domyślnymi ścieżkami;
`teardown.sh` sprząta artefakty. Skrypty są idempotentne.

## Deduplikacja crashy — dlaczego po ramkach stosu

Adresy w raporcie ASan zmieniają się między uruchomieniami (ASLR), więc nie
nadają się na klucz deduplikacji. Nazwy funkcji z górnych ramek stosu są
stabilne i dobrze rozróżniają różne błędy (`cmd_echo` vs `cmd_hex` vs
`cmd_set`), dlatego sygnatura budowana jest z `typ_błędu + 3 górne ramki`.

## Decyzje projektowe

- **Brak zależności zewnętrznych** w Pythonie — potok uruchamia się w dowolnym
  CI bez `pip install`, co upraszcza reprodukowalność.
- **stdin jako kanał wejścia** — najprostszy, uniwersalny interfejs fuzzingowy;
  łatwo zamienić na plik/argument dla innego celu.
- **AddressSanitizer jako oracle** — daje deterministyczne, opisowe crashe bez
  budowania własnej instrumentacji pamięci.
- **Rozdział warstw** — cel, silnik i orkiestracja są niezależne, co czyni
  framework reużywalnym dla dowolnej binarki.

## Kierunki rozbudowy

- Fuzzing sterowany pokryciem (coverage-guided) przez integrację z
  `libFuzzer`/AFL++ i zbieranie sygnałów pokrycia.
- Minimalizacja przypadków testowych (test-case reduction) dla crashy.
- Równoległe kampanie (wiele procesów roboczych) dla wyższej przepustowości.
- Rozszerzenie oracle o UndefinedBehaviorSanitizer i limity pamięci.
