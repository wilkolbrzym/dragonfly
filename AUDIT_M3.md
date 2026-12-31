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
- **P1:** 9 pozycji (HTTP `/api` auth/ACL + komendy administracyjne; deadlock `CONFIG SET`;
  runtime downgrade TLS; OOB read w `ParseLen`; segmentacyjny desync parsera RESP/inline;
  TLS client bez weryfikacji certyfikatu/hostname; `ok_backend` ignoruje `--bind`;
  TOCTOU stanu LOADING w `main_service`; `req_auth` cache'owany przy tworzeniu połączenia).
- **P2:** 27 pozycji (w tym aneksy A–D: parsery, listener/TLS, dispatch/main_service, common/parser).
- **P3 / optymalizacje:** liczne (w aneksach A–D; każdorazowo z file:line).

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

## Aneks B – listener / TLS / transport (wyniki agenta 3)

### P1-6. TLS client (`tls_replication`) nie weryfikuje certyfikatu serwera ani hostname → MITM replikacji

- **Pliki:** `src/facade/tls_helpers.cc:96,113-123,138`; użycie `src/server/protocol_client.cc:120-149,216-220`
- **Root cause:** `CreateSslCntx` startuje z `mask = SSL_VERIFY_NONE`; `SSL_VERIFY_PEER |
  SSL_VERIFY_FAIL_IF_NO_PEER_CERT` ustawiane tylko gdy `tls_ca_cert_file`/`dir` są niepuste.
  Rola `CLIENT` dostaje tę samą logikę, brak SNI (`SSL_set_tlsext_host_name`) i weryfikacji
  hostname (`X509_VERIFY_PARAM_set1_host`). `ValidateClientTlsFlags()` nie wymaga CA.
- **Trigger:** `--tls_replication` bez CA (dozwolona konfiguracja) lub CA podpisujące certyfikaty
  innych hostów; atakujący w sieci przejmuje połączenie replikacji.
- **Impact:** pełny MITM replikacji: podszycie się pod master, wstrzykiwanie komend, kradzież
  `masterauth` i danych.
- **Fix:** dla roli CLIENT wymagać CA (fail config), zawsze `SSL_VERIFY_PEER`, ustawić
  `X509_VERIFY_PARAM_set1_host` na hostname mastera i wysyłać SNI; odrzucać certyfikaty IP-only
  bez jawnej zgody.
- **Weryfikacja:** replika z `tls_replication=yes`, certyfikat/klucz bez CA przez proxy z
  self-signed cert: obecnie replikacja działa, po fixie błąd weryfikacji; test cert dla innego
  hosta.

### P1-7. `ok_backend` ignoruje `--bind` i słucha na wszystkich interfejsach bez auth

- **Pliki:** `src/facade/ok_main.cc:50-52,694-695`
- **Root cause:** `--bind` to jawny no-op ("always binds on all interfaces"); `RunEngine` woła
  `acceptor->AddListener(port, ...)` bez adresu. Usługa daje nieuwierzytelnione `SET`/`GET`.
- **Trigger:** `ok_backend --bind 127.0.0.1 --port 6379`; nasłuchuje na `0.0.0.0`/`::`.
- **Impact:** obejście restrykcji operatora; zdalni klienci mogą czytać/pisać cały keyspace.
- **Fix:** honorować `--bind` w `AddListener` lub odrzucić niepusty `--bind`/wymagać jawnego adresu.
- **Weryfikacja:** `ss -ltn` po starcie; połączenie z innego hosta musi być odrzucone.

### P2 (aneks B)

- **`tls_session_caching=false` nie wyłącza cache'u sesji ani ticketów TLS 1.3**
  (`tls_helpers.cc:35,146-151`): kod ustawia cache tylko w gałęzi `true`; OpenSSL domyślnie ma
  `SSL_SESS_CACHE_SERVER` i 2 tickety TLS 1.3. Stolen ticket omija mTLS przy resumed handshake.
  Fix: `else { SSL_CTX_set_session_cache_mode(OFF); SSL_CTX_set_num_tickets(0); SSL_OP_NO_TICKET; }`.
- **`/metrics` nieuwierzytelnione na głównym porcie Redis domyślnie**
  (`dragonfly_listener.cc:151-159`, `ok_main.cc:667-671`, `dragonfly_connection.cc:59`,
  `main_service.cc:3166-3173`): `primary_port_http_enabled` domyślnie true, auth funktor
  zawsze przepuszcza `/metrics` i `/healthz`. Unauthenticated metryki + amplifikacja przez
  `HandleMetrics` (`AwaitFiberOnAll` z mutexem) na głównym porcie.
- **`ok_backend`: UAF `OkService`/`pool_` przy shutdownie** (`ok_main.cc:673-707,667-671,769-770`):
  `OkService` na stacku `RunEngine` ginie przed zniszczeniem `AcceptServer`/listenerów, a
  callback `/metrics` i listener trzymają `this`.

### P3 (aneks B)

- `CreateSslCntx` nie sprawdza `SSL_CTX_new()`, przecieka `ctx` na ścieżkach błędów, nie woła
  `SSL_CTX_check_private_key`; `DFLY_SSL_CHECK` robi `exit(17)` → `CONFIG SET tls true` z błędnym
  `--tls_ciphers` zabija proces zamiast zwrócić błąd (`tls_helpers.cc:89-140`,
  `server_family.cc:1808-1812`).
- Przepełnienie `total + start` w `PickConnectionProactor` (`dragonfly_listener.cc:383-394`):
  `--conn_io_thread_start=pool-1`, `--conn_io_threads≈2^32-1` → `res_id == pool_size` i OOB
  (`total > pp->size() - start`).
- `OnMaxConnectionsReached` pisze plaintext `-ERR max number of clients reached` do gniazda TLS
  (`dragonfly_listener.cc:335-338`) → protocol confusion.
- Haki pamięci OpenSSL: ignorowany wynik `CRYPTO_set_mem_functions`, brak guardu NULL w
  free/realloc, `OPENSSL_cleanup()` w refcount listenerów nie liczący `SSL_CTX` klienta replikacji
  (`dragonfly_listener.cc:104-170`).
- `ParsedArgs::WrapperBacked::Tail` bez bounds-check; `size()` może underflow'ować
  (`facade_types.h:69-79,140-149`).
- `GetSocketInfo` ignoruje błąd `inet_ntop` → niezinicjalizowane bufory w reply
  (`socket_utils.cc:63-79`).
- `ok_backend` `SET` ignoruje opcje `EX/NX/XX` (`ok_main.cc:268-277,291-299,404-413`).

## Aneks C – main_service / dispatch / command_registry (wyniki agenta 4)

### P1-8. TOCTOU licznika `loading_state_counter_` vs `global_state_`

- **Pliki:** `src/server/main_service.cc:3094-3119`, `3132-3153`
- **Root cause:** `SwitchState(ACTIVE, LOADING)` zwalnia `mu_`, zanim `RequestLoadingState`
  ponownie weźmie lock i zwiększy `loading_state_counter_`. Równoległy `RemoveLoadingState` może
  zbić licznik do 0, zrobić `SwitchState` na ACTIVE, a potem `RequestLoadingState` zwiększy
  licznik do 1 i zwróci `true` przy `global_state_ == ACTIVE`.
- **Trigger / impact:** nakładające się ścieżki load/save (np. `EnterExclusiveLoading` vs
  `RemoveLoadingState`); nowa operacja ładująca sądzi, że jest LOADING, a serwer obsługuje
  komendy w ACTIVE → naruszenie niezmienników, data race na db/loaderze.
- **Fix:** przejście stanu i inkrement licznika w jednej sekcji pod `mu_`.
- **Weryfikacja:** stress dwóch proactorów `RequestLoadingState`/`RemoveLoadingState`; asercja
  `(state == LOADING) == (counter > 0)` pod TSAN.

### P1-9. `req_auth` cache'owany tylko przy tworzeniu połączenia — zmiany `requirepass`/ACL nie wymuszają auth na istniejących połączeniach

- **Pliki:** `src/server/main_service.cc:1946-1976` (`CreateContext`), `2052-2064` (`Reset`),
  egzekwowanie `1428-1432`
- **Root cause:** `res->req_auth = DefaultUserRequiresAuth(cred)` to snapshot stanu użytkownika
  `default` z chwili tworzenia połączenia. Połączenie utworzone gdy default ma `nopass` ma
  `req_auth=false` na zawsze (do reconnectu/`RESET`), a poświadczenia są snapshotowane w ACL.
- **Trigger / impact:** start bez hasła → klient się łączy → admin `CONFIG SET requirepass ...`
  lub `ACL SETUSER default >pass`; stare połączenie dalej wykonuje komendy bez auth (do momentu
  rozłączenia). Obejście nowo włączonego auth.
- **Fix:** sprawdzać wymóg auth dynamicznie w `VerifyCommandState` albo aktualizować
  `req_auth`/credentials wszystkich połączeń przy zmianie hasła/ACL (jak `IsAuthExpired`).
- **Weryfikacja:** połączenie bez hasła, `CONFIG SET requirepass secret`, na starym połączeniu
  `GET` musi zwrócić `-NOAUTH` (obecnie przechodzi).

### P2 (aneks C)

- **Aliasy komend obejmują `--restricted_commands`** (`command_registry.cc:239-261,359-377`,
  `main_service.cc:1374`): `CommandId::Clone` nie kopiuje `restricted_`, a aliasy w `Init` nie
  przechodzą przez filtr; `--restricted_commands=FLUSHALL --command_alias=FLUSH=FLUSHALL` da się
  wykonać z nieuprzywilejowanego portu. Dodatkowo alias może kolidować z istniejącą komendą.
  Fix: kopiować/egzekwować `restricted_` przy aliasach, odrzucać kolizje.
- **Nieograniczony wzrost pamięci kolejki MULTI** (`main_service.cc:864-882,2069-2076`):
  `exec_info.body` rośnie bez limitu bajtów/liczby komend (TODO w kodzie); klient może trzymać
  duże argumenty do EXEC/DISCARD. Fix: limit per połączenie i błąd po przekroczeniu.
- **`version_monitor`: niezaufana odpowiedź HTTP bez limitu rozmiaru/timeoutów + `std::regex`**
  (`version_monitor.cc:37-50,52-107,257-262`): `response<string_body>` może rosnąć bez limitu,
  tylko connect timeout 2s, brak read/send timeoutu; `std::regex_match` na danych z sieci (w
  dodatku wbrew AGENTS.md – ryzyko stack overflow na fiberze). Impact: memory/stack exhaustion lub
  hang shutdownu.
- **Globalny mutex `mu_` na ścieżce nieznanych komend bez auth** (`main_service.cc:1930-1939,1546`):
  `ReportUnknownCmd` bierze procesowy `fb2::Mutex mu_` (współdzielony ze `SwitchState`/`Shutdown`)
  i trzyma go przez budowę `ErrorReply`; flood nieznanych komend serializuje proactory. Off-by-one:
  `size() <= kMaxUknownCommands` wpuszcza 65 wpisów przy limicie 64. Fix: shardowany/thread-local
  licznik, krótki lock, reply poza lockiem.

### P3 / optymalizacje (aneks C)

- **Wyścig reset/record histogramu latencji dla aliasów** (`command_registry.cc:252-259,330-347`,
  `server_family.cc:3289`): aliasy dzielą wskaźnik `latency_histogram_`; `CONFIG RESETSTAT` robi
  nieatomowy `hdr_reset` na jednym wątku, gdy inne nagrywają `hdr_record_value_atomic`.
- **`CONFIG SET slowlog-max-len` bez górnego limitu** (`slowlog.cc:15-17`,
  `server_family.cc:1795`): `4294967295` → próba alokacji setek GB (`bad_alloc`).
- **Wyciek wrażliwych argumentów do MONITOR/SLOWLOG** (`main_service.cc:299-320,635-668,671-688`,
  `command_registry.cc:281-298`, `slowlog.cc:35`): `NonSecretArgCount` nie ukrywa EVAL KEYS/ARGV ani
  `MIGRATE ... AUTH <pass>`; `FailedCommandToString` może przekroczyć limit 256 B przez
  `reason.substr(0, sep + 1)`.
- **`TryEvalDelex` omija ACL/restricted-check dla `DELEX`** (`main_service.cc:2388-2435,2425`):
  autoryzuje GET/DEL, ale wywołuje wewnętrzne `DELEX` bez `VerifyCommandState`.
- **Hot-path optymalizacje:** `CommandRegistry::FindExtended` (`command_registry.cc:407-437`) robi
  `uppercase` do heap `std::string` i `StrCat` na każdą komendę; `CommandCache::last_verb_`
  realokuje string przy zmianach; `DispatchMonitor` buduje pełny sformatowany string dla każdej
  komendy, gdy istnieje choć jeden monitor; `Command` introspection (`main_service.cc:2981-3075`)
  alokuje wektory/`StrCat` per wywołanie (można cache'ować); `SlowLogShard` używa
  `boost::circular_buffer` (kopie przy push); `ReportUnknownCmd` trzyma globalny mutex.

---

## Aneks D – common / cmd_arg_parser / parsed_command (wyniki agenta 7)

### P1/P2 (latent) – `BackedArguments::Assign` ufa `len`, iteruje `begin..end` bez zgodności

- **Plik:** `src/common/backed_args.h:165-172`
- **Root cause:** `offsets_.resize(len)`, potem `offsets_[idx++] = total_size` dla każdego elementu
  iteratora bez sprawdzenia, że `end - begin == len`. Gdy elementów > `len` → heap OOB write;
  gdy mniej → pozostają zerowe/stale wpisy i `at()`/`elem_len()` błędnie interpretują dane.
  Dodatkowo `total_size` (size_t) jest zawężane do `uint32_t` bez kontroli >4 GiB.
- **Trigger:** wywołanie `Assign`/konstruktora z `len` różnym od liczby elementów (obecni
  callersi w `debugcmd.cc:153`, `set_family.cc:357`, `journal/executor.cc:34` przekazują
  `.size()`, ale API jest niezabezpieczone; np. `BackedArguments(I,I,size_t)` linia 32).
- **Fix:** sprawdzić `idx >= len` (błąd), po pętli `resize(idx)` i walidować `total_size <= UINT32_MAX`.
- **Weryfikacja:** test ASAN `BackedArguments(begin,end,len-1)` i `len+1`.

### P2 (aneks D)

- **`ParsedArgs::Tail` / `WrapperBacked::size()` underflow + niezaznaczone `at()`**
  (`facade_types.h:139-161`, `backed_args.h:76-92`): `Tail(offset)` ustawia `index_ += offset`
  bez clamp; `size()` zwraca `args_->size() - index_` → underflow do ogromnej wartości;
  `at(i)` czyta `offsets_[index]` bez sprawdzenia. Fix: clamp/assert w `Tail`, bounds-check w `at`.
  Test: `ParsedArgs(one_arg).Tail(2).size()` pod ASAN.
- **`CmdArgParser::Range::operator[]` ignoruje `count_`** (`cmd_arg_parser.h:317-319,427-442`):
  `Range` trzyma cały tail, nie przycięty do `count_`, więc `range[i]` dla `i >= size()`
  sięga poza zadeklarowany zakres (albo OOB przez `at()`). Fix: przyciąć `args_` do `count_`
  i dodać bounds-check/assert.
- **`Range::operator ParsedArgs()` tylko `assert(count_ == args_.size())`**
  (`cmd_arg_parser.h:327-331`): w release zwraca cały tail, ignorując `count_`.
  Fix: zwracać przycięty zakres, nie polegać na asercie.
- **Wyciek ramki korutyny w `ParsedCommand::SuspendedCommand::operator=(&&)`**
  (`parsed_command.h:185-189`): nadpisuje `coro` bez zniszczenia poprzedniego uchwytu.
  Trigger: `Resolve(blocker, coro)` gdy `reply_` już trzyma `SuspendedCommand`. Fix: destroy
  obecnego `coro` przed assignem; test LSAN.
- **Podwójne `SendReply()` wznawia wyczyszczoną korutynę (UB/crash)**
  (`parsed_command.cc:112-129`, `parsed_command.h:150-160`): po pierwszym `SendReply` `coro`
  jest puste, ale `CanReply()` nadal zwraca `blocker->IsCompleted()`, więc drugie wywołanie
  przechodzi `DCHECK` w release i robi `coro.resume()` na pustym uchwycie. Fix: flaga `sent_`
  lub wymóg niepustego `coro` w `SendReply`. Test: dwukrotny `SendReply()` pod UBSAN.
- **Niezabezpieczony `std::get` w `RespExpr::GetBuf/GetVec`** (`resp_expr.h:51-57`):
  brak sprawdzenia alternatywy → `std::bad_variant_access`/abort przy typie INT64/DOUBLE/NIL/BOOL
  na ścieżce stringowej. Fix: `holds_alternative`/`DCHECK` lub optional.
- **`DecodeToString` zakłada jednorazowy `DecodeChunk` i nie sprawdza null `ops`**
  (`borrowed_string.h:160-168`): ignoruje zwrócone `{src_consumed, dec_written}`; obecna
  implementacja ASCII konsumuje całość, ale kontrakt dopuszcza częściowe dekodowanie.
  Fix: pętla po `src_consumed` + sprawdzenie `ops != nullptr`.
- **`BackedArguments::Front()` bez guardu pustego zbioru** (`backed_args.h:60-62`):
  na pustym obiekcie `offsets_[0]` OOB i możliwy `string_view{nullptr, SIZE_MAX}`.
  Fix: `assert(!empty())`/zwrócić `{}`; test ASAN.
- **`StringOrView::FromView` przechowuje nieposiadany `string_view` z płytką kopią**
  (`string_or_view.h:21-31`): ryzyko dangling view, gdy źródłowy string umrze.
  Fix: usunąć/ograniczyć `FromView` dla rvalue, dokumentować lifetime.

### P3 (aneks D)

- `BackedArguments` zawężenie offsets/długości do `uint32_t` bez kontroli >4 GiB
  (`backed_args.h:76-79,113-118,165-187`) — przy aggregate >4 GiB zawijanie offsets;
  protokół zwykle ogranicza rozmiar, ale brak jawnego guardu.
- `NextRange` mnożenie `count * group`, `Skip`/`Peek`/`HasAtLeast` dodawanie bez kontroli
  przepełnienia (`cmd_arg_parser.h:429-441,541-548,359-361,589-591`).
- `BorrowedString` ignoruje parametr `decoded_size` (`borrowed_string.h:32-35`).
- `dtoa.cc:26-45`: brak parametru rozmiaru dest; pętla `significand % 10 == 0` zakłada
  niezerowy significand (obecnie unreachable przez guard, fragile).
- `ArgRange::operator[]` bez bounds-check (`arg_range.h:59-61`).
- `RespExpr::UsedMemory()` zwraca 0 (nie liczy `Vec*`); `operator<<` w `namespace std`
  (`resp_expr.h:64-66,80-85`) — UB wg standardu (hardening).
- **Optymalizacje:** `BackedArguments::Assign` robi `shrink_to_fit` przy każdym większym
  poleceniu (realokacje); `ExtendLastArg` przy `cap*2 < total` rośnie geometrycznie zamiast
  rezerwować znane `total`; `Range` mógłby nie przechowywać całego tail.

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
