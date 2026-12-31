# Audyt Dragonfly – raport maszyny 3

- **Maszyna:** 3
- **Fork:** `wilkolbrzym/dragonfly` (oficjalne `dragonflydb/dragonfly` nie jest dotykane)
- **Okno audytu:** 2026-12-31 19:38–20:40 UTC (60 min; 19:45 UTC start 7 równoległych agentów)
- **Zakres (uzgodniony w issue #1):**
  - `src/facade/**` (dragonfly_connection, parsery RESP/Memcached, TLS, HTTP, listener/socket, reply builder, ok_main)
  - `src/common/**`
  - `src/server/main_service*`, `server_family*`, `http_api*`, `metrics*`, `config_registry*`,
    `command_registry*`, `slowlog*`, `stats*`, `error*`, `dfly_main*`, `version_monitor*`
- **Metoda:** 7 agentów czytających kod równolegle (podział: connection layer, parsery RESP/Memcached,
  listener/TLS/transport, main_service/command_registry, server_family/admin, config/metrics/http_api/dfly_main,
  common/cmd_arg_parser). Wszystkie zgłoszone niżej pozycje zostały zweryfikowane przez lekturę kodu
  (file:line). Z powodu braku gotowego builda w środowisku i 60-minutowego okna **nie uruchomiono**
  binarki ani testów; dla każdego finding-u podano konkretny sposób weryfikacji (test/komendę).

> Uwaga o kompletności: agenci pracowali niezależnie i część nie zdążyła zwrócić wyniku przed deadline'em.
  Raport zawiera wyłącznie findingi sprawdzone w kodzie; brak wyniku danego agenta nie oznacza, że
  jego obszar jest czysty.

## Podsumowanie

- **P0:** brak potwierdzonych.
- **P1:** 5 pozycji (HTTP `/api` auth/ACL + dostęp do komend administracyjnych; deadlock `CONFIG SET`
  pod globalnym mutexem; runtime downgrade TLS przez `CONFIG SET tls false`; OOB read w `ParseLen`;
  segmentacyjny desync parsera RESP/inline).
- **P2:** 8 pozycji (w tym 3 z aneksu A – parsery RESP/Memcached).
- **P3 / optymalizacje:** 8 pozycji (w tym 3 z aneksu A + lista optymalizacji parserów).

---

## P1 – krytyczne / wysokie ryzyko

### P1-1. HTTP `/api`: brak uwierzytelniania przy pustym `requirepass`, ignorowanie ACL, brak allowlisty komend administracyjnych

- **Pliki:**
  - `src/server/main_service.cc:3160-3173` (`Service::ConfigureHttpHandlers`)
  - `src/server/http_api.cc:198-203` (`IsSupportedOverHttp`)
  - `src/server/http_api.cc:224-259` (`HttpAPI` dispatch)
- **Root cause:**
  1. `should_skip_auth = (is_privileged && !RequirePrivilegedAuth()) || GetPassword().empty();`
     Gdy `--requirepass` jest pusty (konfiguracja ACL-only albo domyślna bez hasła), funktor
     `SetAuthFunctor` nie jest w ogóle instalowany — endpoint `/api` jest wtedy całkowicie
     nieuwierzytelniony, niezależnie od użytkowników ACL.
  2. Gdy auth jest zainstalowany, porównuje wyłącznie `username == "default"` i `password == pass`
     z `requirepass`; użytkownicy ACL nigdy nie są sprawdzani.
  3. `IsSupportedOverHttp` odrzuca tylko komendy blocking/subscribe/MONITOR/`DFLY`/`CLIENT TRACKING`.
     `CONFIG`, `DEBUG`, `SHUTDOWN`, `FLUSHALL`, `REPLICAOF`, `SAVE`, `CLIENT KILL` itd. przechodzą
     przez `/api` i są wykonywane w kontekście syntetycznego `ConnectionContext`.
- **Trigger / impact:** z `--expose_http_api` i konfiguracją bez `requirepass` (np. ACL-only)
  klient HTTP może wykonać `POST /api` z `["CONFIG","SET","tls","false"]`, `["SHUTDOWN"]`,
  `["FLUSHALL"]` bez poświadczeń. Jest to obejście ACL i zdalny dostęp do komend administracyjnych.
  Dodatkowo porównanie hasła `password == pass` nie jest stałoczasowe (teoretyczny timing side-channel).
- **Minimalny fix:**
  - Instaluj auth na `/api` niezależnie od `requirepass` i weryfikuj przez rejestr ACL
    (`user_registry`), nie przez porównanie do `requirepass`.
  - Wprowadź jawną allowlistę komend dla HTTP (`IsSupportedOverHttp` → allowlist), wykluczając
    komendy `ADMIN`/`DANGEROUS` (`CONFIG`, `DEBUG`, `SHUTDOWN`, `FLUSHALL`, `REPLICAOF`, `CLIENT`, ...).
  - Porównanie haseł rób przez `util::ConstantTimeStringEqual` (lub odpowiednik).
- **Weryfikacja:**
  - Nowy pytest `tests/dragonfly/http_conf_test.py` / rozszerzenie `http_api_test`: start
    z `--expose_http_api` i użytkownikiem ACL bez `requirepass`; `POST /api ["CONFIG","GET","tls"]`
    musi zwrócić 401, a `["PING"]` z poprawnym ACL-userem 200.
  - Sprawdzić, że `["CONFIG","SET","tls","false"]` przez `/api` jest odrzucane.

### P1-2. Deadlock `CONFIG SET`: callbacki wywoływane pod globalnym mutexem rejestru konfiguracji

- **Pliki:**
  - `src/server/config_registry.cc:41-67` (`ConfigRegistry::Set` trzyma `util::fb2::LockGuard lk(mu_)`
    przez `cb(*flag)`)
  - callbacki: `src/server/server_family.cc:1753-1765` (`SetMaxClients` — `proactor->Await`),
    `1782-1795` (`SetSlowLogMaxLen` — `AwaitFiberOnAll`), `1904-1909` (`snapshot_cron` —
    `JoinSnapshotSchedule`), `1799-1823` (TLS — `Await` na każdym listenerze)
- **Root cause:** `ConfigRegistry::Set` wykonuje callback pod `mu_`. Callbacki te wykonują blokujące
  operacje międzyprocesorowe (`Await`, `AwaitFiberOnAll`, `JoinSnapshotSchedule`). Jeśli inny
  proactor czeka w `ConfigRegistry::Set` na `mu_`, pierwszy callback czeka na ten proactor →
  cykliczna zależność i zawieszenie serwera. `Await` na własnym proactorze jest również
  niebezpieczne.
- **Trigger / impact:** dwa równoległe `CONFIG SET maxclients ...` (lub `slowlog_max_len`,
  `slowlog_log_slower_than`, `tls`, `snapshot_cron`) z różnych wątków/proactorów mogą zawiesić
  obsługę CONFIG i zablokować serwer. Wymaga uprawnień `+config` (lub braku auth), więc P1 DoS.
- **Minimalny fix:** nie wywołuj callbacka pod `mu_` — znajdź wpis i waliduj flagę pod lockiem,
  skopiuj callback, zwolnij lock, wywołaj callback z serializacją per-flag (np. osobny mutex/queue).
  Unikaj blokujących `Await` w callbackach konfiguracyjnych (deleguj do proaktora asynchronicznie).
- **Weryfikacja:** test z dwoma połączeniami na różnych wątkach wykonującymi równolegle
  `CONFIG SET maxclients` / `CONFIG SET slowlog_max_len`; oba muszą zwrócić w timeout, brak
  zawieszenia (uruchomić też pod TSAN).

### P1-3. `CONFIG SET tls false` — zdalny downgrade TLS w czasie działania

- **Pliki:** `src/server/server_family.cc:1799-1823` (rejestracja mutowalnego `tls`),
  `src/server/config_registry.cc:41-67`
- **Root cause:** flaga `tls` jest zarejestrowana jako mutowalna; `CONFIG SET tls false` buduje
  `ctx = nullptr` i wywołuje `ApplyTlsCtx(nullptr)` na wszystkich listenerach. Serwer kontynuuje
  pracę bez TLS, bez restartu i ponownego uwierzytelnienia.
- **Trigger / impact:** użytkownik z uprawnieniem `+config` (lub bez auth w konfiguracji domyślnej)
  może jednym poleceniem wyłączyć szyfrowanie wszystkich listenerów → transmisja hasła i danych
  w plaintext, downgrade bezpieczeństwa.
- **Minimalny fix:** zabronić wyłączania TLS w runtime (flaga tylko startupowa) lub wymagać
  świadomego, osobnego mechanizmu (np. `--tls` restart) i logować zmianę.
- **Weryfikacja:** przy `--tls=true` wysłać `CONFIG SET tls false`; sprawdzić, że jest odrzucane
  (lub że połączenie plaintext nie działa po próbie). Test w `server_family_test.py`.

---

## P2 – średnie ryzyko / błędy

### P2-1. `CONFIG REWRITE` wymusza `chmod 0644` na pliku konfiguracyjnym (wyciek sekretów lokanym użytkownikom)

- **Pliki:** `src/server/server_family.cc:967-991` (`fchmod(fd, 0644)` w linii 985)
- **Root cause:** `mkstemp` tworzy plik prywatny, ale kod jawnie ustawia `0644`. Oryginalny
  flagfile mógł mieć `0600` i zawierać `--requirepass`, ścieżki do kluczy TLS itd.
- **Trigger / impact:** operator zmienia config; nowy plik staje się czytelny dla wszystkich
  lokalnych użytkowników. Local information disclosure.
- **Fix:** zachować tryb oryginalnego pliku (`stat/fstat` przed `mkstemp`) lub pozostać przy
  `0600` z `mkstemp`.
- **Weryfikacja:** `chmod 600 flagfile`; `CONFIG REWRITE`; `stat -c %a flagfile` musi być `600`.

### P2-2. `FLUSHDB`/`FLUSHALL` ignorują nieznane argumenty i wykonują synchroniczny flush

- **Pliki:** `src/server/server_family.cc:2768-2777` (`ServerFamily::FlushDb`)
- **Root cause:** `HasAtLeast(2)` odrzuca ≥2 argumenty, `parser.Check("SYNC")` dopasowuje tylko
  dokładnie `SYNC`, ale brak `parser.Finalize()`. Pojedynczy nieznany token jest ignorowany,
  a `Drakarys(...)` i tak wykonuje flush.
- **Trigger / impact:** `FLUSHALL ASYNC` lub literówka `FLUSHALL NOW` zwracają `OK` i wykonują
  synchroniczny, blokujący flush zamiast błędu składni; klient oczekujący `ASYNC` dostaje
  okno blokady serwera. Destructive-command semantics violation.
- **Fix:** po `parser.Check("SYNC")` wywołać `parser.Finalize()` i zwrócić `kSyntaxErr` przy
  pozostałych argumentach.
- **Weryfikacja:** test jednostkowy w `server_family_test.cc` dla `FLUSHDB ASYNC` i `FLUSHDB BOGUS`
  (błąd składni, klucze nietknięte).

### P2-3. `CLIENT PAUSE`: przepełnienie timeoutu i wyścig przy shutdownie

- **Pliki:** `src/server/server_family.cc:4290-4315`, `src/server/server_family.cc:1984`,
  `src/server/server_family.h:407-411`
- **Root cause:**
  - `timeout * 1ms` dla `uint64_t` bez walidacji może się przemnożyć/przekręcić; deadline
    `steady_clock::now() + timeout_ms` bywa błędny.
  - `Pause()` uruchamia fiber pauzy, a dopiero później wywołujący ustawia
    `is_c_pause_in_progress_` i zwiększa `active_pauses_`. `Shutdown()` czeka na
    `active_pauses_ == 0` i może zobaczyć zero w oknie między `Pause()` a `fetch_add(1)`,
    zniszczyć `ServerState`, podczas gdy odłączony fiber pauzy nadal działa (UAF/crash).
    Fiber może też zaobserwować jeszcze nieustawioną flagę i zakończyć pauzę od razu.
- **Trigger / impact:** `CLIENT PAUSE 18446744073709551615` (błędny deadline); równoległe
  `CLIENT PAUSE` + `SHUTDOWN` (UAF/hang).
- **Fix:** walidacja/clamp timeoutu przed konwersją; ustawiać `is_c_pause_in_progress_` i
  zwiększać `active_pauses_` wewnątrz `Pause()` przed startem fiberu (RAII cleanup guard).
- **Weryfikacja:** test `CLIENT PAUSE <UINT64_MAX>`; stress `CLIENT PAUSE 1000` równolegle
  z `SHUTDOWN` pod ASAN/TSAN.

### P2-4. `INFO` czyta `peak_stats_` poza mutexem (data race / UB)

- **Pliki:** `src/server/server_family.cc:3371-3384`
- **Root cause:** `result.peak_stats = peak_stats_;` znajduje się w bloku pod
  `peak_stats_mu_` (linia 3380), a następnie jest powtórzone bezpośrednio po zwolnieniu
  blokady (linia 3383). Równoległe `INFO` na różnych wątkach ściga się z zapisem w
  `GetMetrics`.
- **Impact:** data race/UB, niespójne wartości peak stats, błąd TSAN.
- **Fix:** usunąć zdublowaną linię 3383.
- **Weryfikacja:** równoległe `INFO ALL` pod TSAN.

### P2-5. `INFO SERVER` dereferencjonuje `flagfile` bez sprawdzenia null

- **Pliki:** `src/server/server_family.cc:3478-3479` (`FormatInfoMetrics`)
- **Root cause:** `absl::FindCommandLineFlag("flagfile")` jest sprawdzane na null w
  `RewriteConfigFile` (`server_family.cc:862-865`), ale nie w `FormatInfoMetrics`;
  `flagfile_flag->CurrentValue()` jest wołane bezwarunkowo.
- **Trigger / impact:** w buildzie/konfiguracji bez zarejestrowanej flagi `flagfile` `INFO`
  powoduje null-deref i crash. (W standardowych buildach flaga zwykle istnieje — ryzyko
  zależne od builda; stąd P2.)
- **Fix:** sprawdzić `if (flagfile_flag) append(...)` w przeciwnym razie pusty string.
- **Weryfikacja:** test `FormatInfoMetrics` bez zarejestrowanej flagi `flagfile`.

---

## P3 / optymalizacje

1. **`GetNonPriviligedListeners` rezerwuje niewłaściwy wektor (shadowing)**
   – `src/server/server_family.cc:2417-2425`: lokalne `std::vector<facade::Listener*> listeners`
   przykrywa składową `listeners_`, a `listeners.reserve(listeners.size())` rezerwuje 0.
   Impact: zbędne realokacje na ścieżce OOM/`CLIENT PAUSE`. Fix: `reserve(listeners_.size())`.

2. **`SLOWLOG GET [count]` kopiuje i sortuje cały slowlog wszystkich shardów**
   – `src/server/server_family.cc:1603-1642`: kopiuje pełne bufory ring, scala i sortuje
   wszystkie wpisy, po czym bierze tylko `count`. Dla `SLOWLOG GET 10` to O(N log N) i
   niepotrzebne alokacje (amplifikacja DoS przy dużym `slowlog_max_len`). Fix: bounded heap
   rozmiaru `N` lub partial sort; nie kopiuj buforów, gdy nie trzeba (`-1`).

3. **HTTP Flexbuffer parsowany przez `c_str()` bez długości**
   – `src/server/http_api.cc:211-217`: `parser.ParseFlexBuffer(body.c_str(), nullptr, &fbb)`
   obcina parsowanie na osadzonym NUL; `vec[i].AsString().c_str()` gubi długość argumentu.
   Fix: przekazać `body.data()`/`body.size()` i budować argumenty z `string_view`.

4. **Brak `parser.Finalize()`/walidacji nadmiarowych argumentów w kilku handlerach administracyjnych**
   – zweryfikowano dla `FlushDb` (P2-2); warto przejrzeć pozostałe handlery w
   `server_family.cc` pod tym samym kątem (np. `CLIENT PAUSE`, `CONFIG`, `SLOWLOG`), aby
   nie ignorowały cicho literówek.

5. **Porównanie hasła HTTP nie jest stałoczasowe** (`password == pass` w
   `main_service.cc:3168`) — patrz P1-1; na ścieżce sieciowej użyć porównania stałoczasowego.

---

## Aneks A – parsery RESP / Memcached (wyniki agenta 2, dostarczone po zamknięciu części głównej)

### P1-4. OOB read i możliwa długość `SIZE_MAX` w `RespSrvParser::ParseLen`

- **Plik:** `src/facade/resp_srv_parser.cc:182-210` (odczyt `pos[-1]` w linii 205, obliczenie
  długości w linii 210)
- **Root cause:** `ParseLen` zakłada, że bajt przed znalezionym `\n` istnieje. Gdy parser wchodzi
  w stan `ARRAY_LEN_S`/`PARSE_ARG_S` z `small_len_ == 0`, a kolejna porcja bufora zaczyna się od
  `\n`, `memchr` zwraca `pos == s`, więc `pos[-1]` czyta bajt spoza dostarczonego zakresu.
  Normalnie zwraca to `BAD_ARRAYLEN`; jeśli bajt przed buforem to `'\r'`, warunek przechodzi,
  a `size_t(pos - 1 - s)` zawija się do `SIZE_MAX` i `absl::SimpleAtoi` dostaje ogromny
  `string_view` → odczyt poza buforem/crash.
- **Trigger:** pofragmentowane wejście `"*"` + `"\n"` lub `"$"` + `"\n"` (pierwszy bajt
  konsumowany w pierwszym `Parse`, drugi wywołanie zaczyna się od `\n`).
- **Fix:** wymagać co najmniej dwóch bajtów w linii: `if (pos == s || pos[-1] != '\r') return
  {BAD_ARRAYLEN, consumed};`.
- **Weryfikacja:** test w `src/facade/resp_srv_parser_test.cc` dla `"*\n"` i `"$\n"` dzielonych
  między wywołania `Parse`, pod ASAN.

### P1-5. Segmentacja wejścia zmienia framing RESP/inline (protocol differential / smuggling)

- **Plik:** `src/facade/resp_srv_parser.cc:152-163` (i konsument `:25-39`)
- **Root cause:** `ParseInline` dla bufora kończącego się samymi białymi znakami bez argumentów
  ustawia `state_ = CMD_COMPLETE_S`, mimo że nie widziano `\n`. Następne wywołanie w stanie
  `CMD_COMPLETE_S` ponownie wykrywa protokół z `str[0]`. Strumień `" *1\r\n$4\r\nPING\r\n"`:
  w jednym buforze to inline `["*1","$4","PING"]`, a podzielony po pierwszej spacji drugi kawałek
  zaczyna się od `*` i jest parsowany jako multibulk `["PING"]`.
- **Trigger / impact:** zależny od segmentacji TCP parser desync; proxy/WAF-y składające lub
  inspekcjonujące linie inaczej mogą zostać obejście → command smuggling / różna interpretacja
  poleceń.
- **Fix:** nie ustawiać `CMD_COMPLETE_S` dla samego whitespace bez `\n`; zostać w `INLINE_S`
  i akumulować do `\n`.
- **Weryfikacja:** test w `resp_srv_parser_test.cc` porównujący parse one-shot vs split dla
  powyższego strumienia (identyczne argumenty albo identyczny błąd).

### P2-6. Eager rezerwacja tablicy w `ConsumeArrayLen` – amplifikacja pamięci

- **Pliki:** `src/facade/resp_srv_parser.cc:224-245` (linia 244),
  `src/common/backed_args.h:38-41,95-106`
- **Root cause:** `args->Reserve(len, 0)` rezerwuje `len` slotów `offsets_` od razu po nagłówku
  `*N`, zanim przyjdą argumenty; `len` może wynosić do `max_arr_len_` (domyślnie 65536).
  `clear()` nie zwalnia pojemności, a `MaybeShrink()` zmniejsza `offsets_` tylko gdy `storage_`
  jest duże.
- **Trigger:** `*65536\r\n` (9 bajtów) → ~256 KiB `offsets_` na połączenie, utrzymywane przez
  cały czas życia połączenia; przy wielu połączeniach zdalna amplifikacja pamięci. Przy podniesionym
  `--max_multi_bulk_len` jeden nagłówek może zażądać wielogigabajtowej rezerwacji.
- **Fix:** rezerwować mały ograniczony initial (np. `min<uint64_t>(len, 1024)`) i dogrywać
  przyrostowo, lub ograniczyć rezerwację limitem pamięci.
- **Weryfikacja:** test `HugeArrayNoEagerAlloc` w `resp_srv_parser_test.cc` (`*65536\r\n`,
  `args_.HeapMemory() < 64 KiB`).

### P2-7. Memcached: niezakończona linia buforuje ~16 MiB na połączenie, pojemność nie jest zwalniana

- **Pliki:** `src/facade/memcache_parser.cc:364-375,404`, `src/facade/memcache_parser.h:126-133`
- **Root cause:** limit częściowej linii to `max_args_ * (kMaxKeyLen + 1)`; przy domyślnym
  `max_multi_bulk_len = 65536` daje ~16.4 MiB na połączenie. `tmp_buf_.append(str)` rośnie do
  tego rozmiaru, a `clear()`/`Reset()` tylko zerują rozmiar, zachowując pojemność.
- **Trigger:** połączenie wysyła `"get "` + znaki bez `\n` tuż pod limitem; parser zwraca
  `INPUT_PENDING` i trzyma ~16 MiB bezterminowo; wiele połączeń → wyczerpanie pamięci.
- **Fix:** znacznie mniejszy limit długości linii (lub bezpośredni limit `tmp_buf_`) oraz
  zwalnianie/zmniejszanie `tmp_buf_` po przekroczeniu progu.
- **Weryfikacja:** test w `memcache_parser_test.cc` z bardzo długą niezakończoną linią; oczekiwany
  `LINE_TOO_LONG` przy ograniczonym rozmiarze i ograniczone `UsedMemory()` po reset.

### P2-8. Przepełnienie `value_len + 2` (uint32) w parserze Memcache przy `--max_bulk_len=UINT32_MAX`

- **Pliki:** `src/facade/memcache_parser.cc:427-433,439-447`, `src/facade/memcache_parser.h:145`
- **Root cause:** `val_len_to_read_` jest `uint32_t`, a oba store'y przypisują `value_len + 2`
  bez sprawdzenia przepełnienia; `value_len` (uint32) może wynosić do `max_value_len_`
  (`min(max_bulk_len, UINT32_MAX)`). Przy `--max_bulk_len=4294967295` i `value_len=4294967294`
  `val_len_to_read_` zawija się do 0 (lub 4294967295 → 1).
- **Trigger (wymaga niestandardowego `--max_bulk_len=4294967295`):** `set k 0 0 4294967294\r\n`
  + dane; parser uznaje nagłówek za kompletny bez wartości i parsuje dalsze bajty jako kolejne
  komendy → desync/smuggling i błędne wartości.
- **Fix:** `uint64_t` dla `val_len_to_read_` lub odrzucenie `value_len > UINT32_MAX - 2`.
- **Weryfikacja:** test jednostkowy `MemcacheParser(UINT32_MAX, ...)` z nagłówkiem powyżej;
  oczekiwany `BAD_INT`/`PARSE_ERROR`.

### P3 (aneks A)

- **Brak walidacji znaków klucza Memcached** – `src/facade/memcache_parser.cc:157,174,239,423`:
  sprawdzana jest tylko długość ≤250; znaki `\r`, `\t`, `NUL` są akceptowane w kluczach
  (`set a\rb ...`, `get a\0b`), co przy odpowiedziach echo-klucza może łamać line-oriented
  klientów/proxy. Fix: walidacja zakresu bajtów klucza (np. `0x21..0x7e`).
- **Domyślne limity `RESPParser` praktycznie nieskończone** – `src/facade/resp_parser.h:89-94`,
  `resp_parser.cc:48-70`: `max_array_len=UINT32_MAX`, `max_bulk_len=UINT64_MAX`,
  `max_depth=UINT32_MAX`; konstruktor domyślny/`Reset()` instalują je w hiredis. Ścieżki
  produkcyjne nadpisują je flagami, ale każde użycie domyślnego konstruktora nie ma limitów.
  Fix: konserwatywne wartości domyślne + jawne opt-in dla unlimited.

**Optymalizacje parserów (aneks A):** unikać kopiowania i ponownego skanowania
`tmp_buf_` w `MemcacheParser::Parse` (parser inkrementalny / zwalnianie pojemności);
`ParseLen` mógłby parsować cyfry inkrementalnie zamiast kopiować fragmenty do `small_buf_`;
`ParseInline` kopiuje tokeny do `buf_stash_` i potem do `PushArg` (przenieść bezpośrednio);
`MaybeShrink()`/`BackedArguments::MaybeShrink()` `shrink_to_fit()` po każdym większym poleceniu
powoduje realokacje – użyć histerezy; `ParseMeta` dekoduje base64 do `std::string blob` i kopiuje
do `BackedArguments` – dekodować od razu do docelowego bufora.

---

## Plan weryfikacji / testów (do uruchomienia po zbudowaniu)

- `cd build-dbg && ninja dragonfly server_family_test` — brak builda w oknie audytu (repo nie
  zawierało `build-dbg`), więc testy nie zostały uruchomione.
- Testy jednostkowe do dodania:
  - `src/server/server_family_test.cc`: `FlushDbSyntax`, `ConfigRewriteMode`,
    `ClientPauseOverflow`.
  - `src/server/http_api_test.cc` (jeśli istnieje) lub `tests/dragonfly/http_conf_test.py`:
    auth + allowlist `/api`.
  - TSAN: równoległe `INFO ALL`, równoległe `CONFIG SET`, `CLIENT PAUSE` + `SHUTDOWN`.
- Regresja istniejąca: `ctest -V -L DFLY` oraz `pytest tests/dragonfly/server_family_test.py
  tests/dragonfly/config_test.py tests/dragonfly/http_conf_test.py`.

## Ograniczenia

- Brak wykonanego buildu/testów runtime z powodu 60-minutowego okna i braku `build-dbg`.
- Część agentów nie zdążyła zwrócić raportu przed deadline'em; raport obejmuje wyłącznie
  findingi zweryfikowane w kodzie, z podaniem dokładnych lokalizacji.
