/*
 * vulnerable_parser.c
 * -------------------------------------------------------------------------
 * Celowo podatny cel testowy dla frameworka fuzzingowego.
 *
 * Program czyta ze standardowego wejscia (stdin) prosty protokol tekstowy
 * zlozony z komend w formacie:
 *
 *     KOMENDA argument\n
 *
 * Obslugiwane komendy:
 *     ECHO <tekst>     - kopiuje tekst do bufora i wypisuje go z powrotem
 *     LEN  <tekst>     - wypisuje dlugosc tekstu
 *     AUTH <token>     - porownuje token z zakodowanym na sztywno sekretem
 *     SET  <k>=<v>     - zapisuje pare klucz=wartosc do tablicy o stalym rozmiarze
 *     HEX  <bajty>     - dekoduje ciag heksadecymalny do bufora binarnego
 *     LOG  <tekst>     - loguje tekst (podatnosc format string)
 *     QUIT             - konczy dzialanie
 *
 * UWAGA BEZPIECZENSTWA:
 * Ten plik ZAWIERA CELOWE PODATNOSCI. Sluzy wylacznie jako cel dla fuzzera
 * w kontrolowanym srodowisku. Nie uzywac fragmentow tego kodu w produkcji.
 *
 * Wprowadzone klasy bledow (do wykrycia przez fuzzer + AddressSanitizer):
 *   [BUG-1] Przepelnienie bufora na stosie w komendzie ECHO (brak kontroli granic)
 *   [BUG-2] Podatnosc typu format string w komendzie LOG
 *   [BUG-3] Off-by-one / zapis poza tablica globalna w parserze SET
 *   [BUG-4] Przepelnienie bufora na stosie w dekoderze HEX (bledne obliczenie rozmiaru)
 *
 * Kompilacja (patrz Makefile) odbywa sie z -fsanitize=address oraz
 * -D_FORTIFY_SOURCE=0, dzieki czemu to AddressSanitizer (a nie fortyfikacja
 * glibc) przechwytuje dostep poza granice pamieci — z pelnym sladem stosu.
 * -------------------------------------------------------------------------
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* Sekret dla komendy AUTH — celowo trywialny, aby fuzzer/slownik mogl go trafic. */
static const char *SECRET_TOKEN = "s3cr3t";

/* Maksymalna liczba par klucz=wartosc w tablicy konfiguracji. */
#define MAX_KV 8

struct kv_entry {
    char key[16];
    char value[16];
};

static struct kv_entry g_config[MAX_KV];
static int g_config_count = 0;

/* [BUG-1] Przepelnienie bufora na stosie w ECHO: kopiowanie bez kontroli granic. */
static void cmd_echo(const char *arg)
{
    char local[64];
    size_t i = 0;
    while (arg[i] != '\0') {       /* PODATNOSC: brak sprawdzenia i < sizeof(local) */
        local[i] = arg[i];
        i++;
    }
    local[i] = '\0';
    printf("ECHO: %s\n", local);
}

/* Bezpieczna komenda referencyjna (brak bledu). */
static void cmd_len(const char *arg)
{
    printf("LEN: %zu\n", strlen(arg));
}

/* Porownanie tokenu. Bezpieczne, ale daje fuzzerowi cel logiczny. */
static void cmd_auth(const char *arg)
{
    if (strcmp(arg, SECRET_TOKEN) == 0)
        printf("AUTH: OK\n");
    else
        printf("AUTH: DENIED\n");
}

/* [BUG-3] Przepelnienie bufora na stosie w parserze SET.
 *   Klucz i wartosc kopiowane sa do lokalnych buforow o rozmiarze 16 bajtow
 *   bez kontroli granic. Klucz lub wartosc dluzsze niz 15 bajtow powoduja
 *   stack-buffer-overflow ze sladem w cmd_set. */
static void cmd_set(const char *arg)
{
    const char *eq = strchr(arg, '=');
    if (!eq) {
        printf("SET: blad skladni (oczekiwano klucz=wartosc)\n");
        return;
    }

    char kbuf[16];
    char vbuf[16];
    const char *val = eq + 1;

    /* PODATNOSC: kopiowanie klucza bez limitu do kbuf[16]. */
    size_t k = 0;
    while (arg + k < eq) {
        kbuf[k] = arg[k];
        k++;
    }
    kbuf[k] = '\0';

    /* PODATNOSC: kopiowanie wartosci bez limitu do vbuf[16]. */
    size_t v = 0;
    while (val[v] != '\0') {
        vbuf[v] = val[v];
        v++;
    }
    vbuf[v] = '\0';

    if (g_config_count < MAX_KV) {
        struct kv_entry *e = &g_config[g_config_count];
        memcpy(e->key, kbuf, sizeof(e->key));
        memcpy(e->value, vbuf, sizeof(e->value));
        g_config_count++;
        printf("SET: zapisano (%d wpisow)\n", g_config_count);
    } else {
        printf("SET: pelna konfiguracja\n");
    }
}

/* [BUG-4] Przepelnienie bufora na stosie w dekoderze hex. */
static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void cmd_hex(const char *arg)
{
    uint8_t out[32];               /* staly bufor 32 bajty */
    size_t len = strlen(arg);
    size_t nbytes = len / 2;       /* PODATNOSC: brak sprawdzenia nbytes > 32 */

    for (size_t i = 0; i < nbytes; i++) {
        int hi = hexval(arg[2 * i]);
        int lo = hexval(arg[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            printf("HEX: nieprawidlowy znak\n");
            return;
        }
        out[i] = (uint8_t)((hi << 4) | lo);   /* zapis poza granice dla dlugiego wejscia */
    }

    volatile uint8_t checksum = 0;
    for (size_t i = 0; i < nbytes; i++)
        checksum ^= out[i];
    printf("HEX: zdekodowano %zu bajtow (suma=%02x)\n", nbytes, checksum);
}

/* [BUG-2] Format string: argument uzytkownika jako lancuch formatujacy. */
static void cmd_log(const char *arg)
{
    printf("LOG: ");
    printf(arg);                   /* PODATNOSC: niekontrolowany format string */
    printf("\n");
}

/* Rozpoznaje komende i przekazuje argument do handlera. Zwraca 1 dla QUIT. */
static int dispatch(char *line)
{
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        line[--n] = '\0';

    if (n == 0)
        return 0;

    char *sp = strchr(line, ' ');
    const char *arg = "";
    if (sp) {
        *sp = '\0';
        arg = sp + 1;
    }

    if (strcmp(line, "ECHO") == 0)      cmd_echo(arg);
    else if (strcmp(line, "LEN")  == 0) cmd_len(arg);
    else if (strcmp(line, "AUTH") == 0) cmd_auth(arg);
    else if (strcmp(line, "SET")  == 0) cmd_set(arg);
    else if (strcmp(line, "HEX")  == 0) cmd_hex(arg);
    else if (strcmp(line, "LOG")  == 0) cmd_log(arg);
    else if (strcmp(line, "QUIT") == 0) return 1;
    else printf("ERR: nieznana komenda '%s'\n", line);

    return 0;
}

int main(void)
{
    char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        if (dispatch(line))
            break;
    }
    return 0;
}
