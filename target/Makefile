# Makefile — budowanie podatnego celu testowego
# ---------------------------------------------------------------------------
# Cele:
#   make            -> build z AddressSanitizer (domyślny, do fuzzingu)
#   make plain      -> build bez sanitizera (szybszy, do ręcznych testów)
#   make clean      -> usunięcie artefaktów
#
# AddressSanitizer (ASan) zamienia dostęp poza granice pamięci w natychmiastowy
# crash z czytelnym raportem — to podstawowy oracle wykrywania błędów dla fuzzera.

CC      ?= gcc
BIN_DIR ?= ../build
TARGET  := $(BIN_DIR)/vulnerable_parser

# Flagi wspólne. -g dla symboli, -O1 dla sensownych śladów stosu pod ASan.
# _FORTIFY_SOURCE wyłączone oraz -fno-builtin / -fno-tree-loop-distribute-patterns,
# aby ręczne pętle kopiujące nie były zamieniane na fortyfikowane strcpy/memcpy —
# dzięki temu zapisy poza granice trafiają do AddressSanitizer (pełny ślad stosu),
# a nie do generycznego abortu glibc ("buffer overflow detected").
COMMON_FLAGS := -g -O1 -Wall -Wextra -Wno-format-security \
	-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
	-fno-builtin -fno-tree-loop-distribute-patterns

# ASan + zachowanie ramek stosu.
ASAN_FLAGS := -fsanitize=address -fno-omit-frame-pointer

.PHONY: all plain clean

all: $(TARGET)

$(TARGET): vulnerable_parser.c | $(BIN_DIR)
	$(CC) $(COMMON_FLAGS) $(ASAN_FLAGS) -o $@ $<
	@echo "[build] Zbudowano cel z ASan: $(TARGET)"

plain: vulnerable_parser.c | $(BIN_DIR)
	$(CC) $(COMMON_FLAGS) -o $(TARGET) $<
	@echo "[build] Zbudowano cel bez sanitizera: $(TARGET)"

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -rf $(BIN_DIR)
	@echo "[clean] Usunięto artefakty budowania"
