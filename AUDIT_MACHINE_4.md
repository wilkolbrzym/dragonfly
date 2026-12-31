# Audyt repozytorium Dragonfly — raport maszyny 4

- **Maszyna:** 4
- **Data:** 2026-12-31
- **Zakres (wg uzgodnienia w issue #1):** `src/server/cluster/**`, `src/server/journal/**`, `src/server/tiering/**`, `src/server/search/**`, `src/server/acl/**`, `src/redis/**` (Lua), `script_mgr.*`, `rdb_load*`, `rdb_save*`, `snapshot.*`, `serializer_*`, `replica*`, `dflycmd.cc`, `replication_family.cc`, `server_state.*`, `tiered_storage.*`, `synchronization.*`
- **Metoda:** 7 równoległych przeglądów kodu (cluster, journal/replication, tiering, search, ACL/auth, Lua, RDB/snapshot) + weryfikacja najważniejszych znalezisk przez niezależne odczytanie wskazanych linii.
- **Testy:** W środowisku nie było zbudowanego drzewa (`build-dbg`/`build-opt` nie istnieją, submoduł `helio/` jest pusty), więc nie było możliwe zbudowanie binarki ani uruchomienie testów C++/pytest w budżecie 60 min. Wszystkie znaleziska są potwierdzone analizą kodu (z dokładnymi referencjami plik:linia); przy każdym wskazano istniejące pokrycie testowe i lukę testową. Nie modyfikowano kodu produkcyjnego.

## Podsumowanie

| ID | Priorytet | Obszar | Tytuł |
|----|-----------|--------|-------|
| M4-01 | P1 (kandydat P0) | search | `FT.HYBRID ... LOAD <count>` — nieograniczony `reserve()` z inputu klienta → OOM/DoS |
| M4-02 | P1 | rdb | `ReadLzf` bez ograniczenia współczynnika kompresji → 512 MiB alokacji z ~10-bajtowego RESTORE |
| M4-03 | P1 | rdb | Granica chunka w środku pary/trójki → OOB read w `CreateHMap`/`CreateSet` |
| M4-04 | P1 | journal | Nieograniczone `Reserve(num_strings, cmd_size)` z niezaufanego nagłówka rekordu → OOM |
| M4-05 | P1 | journal | Rekurencyjne `SELECT` → przepełnienie stosu fiber |
| M4-06 | P1 | cluster | `DFLYMIGRATE FLOW` — brak walidacji `shard_id` → OOB / crash |
| M4-07 | P1 | cluster | `DFLYMIGRATE INIT <flows_num>` — nieograniczone `resize()` |
| M4-08 | P1 | cluster | `LOG(FATAL)` w `Coordinator` przy błędzie peera/konfiguracji → crash węzła |
| M4-09 | P1 | tiering | `StashInfo::entries` ma typ `uint8_t` → przepełnienie >255 wpisów w binie, przedwczesne zwolnienie segmentu |
| M4-10 | P1 | tiering | `LIST_NODE`: `Serialize` zapisuje tylko `strs[0]`, a rozmiar szacowany z obu → utrata danych / wyciek alokacji |
| M4-11 | P1/P2 | tiering | `CancelPendingLoad` pozostawia `EntryOps` → anulowany odczyt nadal wykonuje `NotifyFetched`/`NotifyDelete` |
| M4-12 | P1/P2 | tiering | Brak walidacji uszkodzonej strony small-bin w `DeleteBin` → OOB read / wyjątek |
| M4-13 | P1/P2 | acl | `ACL LOG`: username z nieudanego `AUTH` z CRLF → RESP response splitting / log injection |
| M4-14 | P1/P2 | lua | `dragonfly.randstr(16MiB, 32768)` → ~512 GiB bez globalnego limitu; longjmp Lua przecieka bufor C++ |
| M4-15 | P1/P2 | lua | `SCRIPT FLUSH` bez hoppa transakcji — prawdopodobna rozbieżność cache skryptów master/replika/AOF |
| M4-16 | P2 | rdb | EOF z niedokończonymi chunkami akceptowany jako sukces; suma kontrolna nie jest weryfikowana |
| M4-17 | P2 | rdb | `raw_level` HNSW rzutowany na `int` bez walidacji → ujemny/ogromny `resize` |
| M4-18 | P2 | acl | `ACL SAVE` nie sanityzuje nazwy użytkownika → wstrzyknięcie linii do pliku ACL / blokada startu |
| M4-19 | P2 | acl | `-@kategoria` używa XOR zamiast czyszczenia bitu w `acl_categories_` |
| M4-20 | P2 | acl | Zewnętrzny auth: `exp` overflow / nie-całkowite `exp` = sesja nigdy nie wygasa |
| M4-21 | P2 | acl | Porównania haseł admina/HTTP nie są constant-time; enumeracja użytkowników w `AuthUser` |
| M4-22 | P2 | acl | `nopass` wywnioskowane z `HasPassword("")` mylnie traktuje jawne puste hasło jak nopass |
| M4-23 | P2 | lua | `SCRIPT LOAD ""` zwraca SHA, ale nie zapisuje skryptu → `NOSCRIPT` |
| M4-24 | P2 | lua | `SCRIPT FLAGS` rośnie `db_` bez ograniczeń dla dowolnych 40-bajtowych SHA |
| M4-25 | P2 | lua | `mu_` trzymane podczas operacji cross-shard w `ScriptMgr` — ryzyko zakleszczenia |
| M4-26 | P2 | cluster | `DFLYCLUSTER GETSLOTINFO` — powtarzane zakresy dają koszt O(N×16384) |
| M4-27 | P2 | cluster | `TakeOutOutgoingMigrations` — `DCHECK` + dereferencja `end()` w release |
| M4-28 | P2 | tiering | `CanOffload()` ignoruje stan grow/cooldown → powtarzany skan i churn |
| M4-29 | P2 | tiering | Błąd `fallocate` tylko `VLOG(1)`, plik mimo to dodawany do storage |

---

## P1 — szczegóły

### M4-01 [P1, kandydat P0] `FT.HYBRID ... LOAD <count>`: nieograniczony `reserve()`

- **Lokalizacja:** `src/server/search/search_family.cc:2030-2043` (`ParseHybridLoad`)
- **Kod:**
  ```cpp
  const size_t count = parser->Next<size_t>();
  std::vector<FieldReference> fields;
  fields.reserve(count);
  for (size_t i = 0; i < count; ++i) { ... }
  ```
- **Przyczyna:** `count` pochodzi wprost od klienta i jest przekazywane do `std::vector::reserve()` **przed** sprawdzeniem `HasAtLeast(count)` / błędów parsera. Brak walidacji liczby pozostałych argumentów. `FieldReference` ma ~48 B, więc `LOAD 100000000` rezerwuje ~4–5 GiB, a `LOAD 4000000000000000000` rzuca `std::length_error`.
- **Trigger:** `FT.HYBRID <idx> SEARCH "*" VSIM @v $b LOAD 100000000` (lub większe). Wymagane uprawnienie `@read` (nie jest to `@dangerous`).
- **Wpływ:** atakujący wywołuje alokację dowolnie dużej pamięci / OOM-kill procesu (DoS). Wyjątek `std::length_error`/`std::bad_alloc` jest wprawdzie łapany w `main_service.cc:1759`, ale przy dużym, poprawnym rozmiarze dochodzi do realnej alokacji i zabicia procesu przez OOM. Ten sam wzorzec został już wcześniej naprawiony dla `PREFIX`/`STOPWORDS` (test regresyjny `search_family_test.cc:1450-1470`), ale `FT.HYBRID LOAD` pominięto.
- **Fix:** sprawdzić `parser->HasAtLeast(count)` (lub użyć `NextRange`) przed `reserve`; rezerwować tylko tyle, ile faktycznie jest argumentów.
- **Testy:** brak testu dla dużego `count` w `FT.HYBRID LOAD`; istnieją testy dla `FT.CREATE PREFIX/STOPWORDS`.

### M4-02 [P1] `ReadLzf` bez sprawdzenia współczynnika dekompresji (RESTORE → 512 MiB)

- **Lokalizacja:** `src/server/rdb_load.cc:1633-1659` (`ReadLzf`), alokacja w `src/server/rdb_load.cc:423` (`string tmp(lzfstr.uncompressed_len, '\0')`).
- **Przyczyna:** `ReadLzf` sprawdza tylko `uncompressed_len > 1ULL << 29` oraz `clen > RemainingBytes()`, po czym zapisuje `LzfString`. Nie ma ograniczenia `uncompressed_len <= 128 * clen`, które jest w `FetchLzfStringObject` (`rdb_load.cc:1406-1410`). Bufor 512 MiB jest alokowany **przed** nieudaną dekompresją `lzf_decompress`.
- **Trigger:** `RESTORE k 0 <payload> REPLACE` z typem `RDB_TYPE_STRING`/`HASH`/`SET`, gdzie string kodowany jest jako `RDB_ENC_LZF` z `clen=1`, `uncompressed_len=1<<29`. `source_limit_` (długość payloadu) nie ogranicza dekompresji.
- **Wpływ:** ~10-bajtowy payload wymusza alokację 512 MiB (wielokrotnie powtarzalne pola), OOM / `bad_alloc` → DoS. Powierzchnia osiągalna też z poziomu snapshotu/repliki.
- **Fix:** dodać w `ReadLzf` check `uncompressed_len / 128 > clen → rdb_file_corrupted` (analogicznie do `FetchLzfStringObject`) przed przechowywaniem, a najlepiej przed jakąkolwiek alokacją; rozważyć limit sumaryczny na obiekt.
- **Testy:** brak testu na niepoprawny `uncompressed_len`/ratio w `rdb_test.cc`.

### M4-03 [P1] Granica chunka w środku pary/trójki → OOB read w `CreateHMap`/`CreateSet`

- **Lokalizacja:** `src/server/rdb_load.cc:1660-1691` (`ReadSet`), `:1681-1684`, `:1740-1810` (`ReadHMap`), konsumenci `CreateSet` (`:600-613`) i `CreateHMap` (`:658-750`).
- **Przyczyna:** `ReadSet`/`ReadHMap` przerywają odczyt, gdy `ChunkBudgetExhausted()` (budżet bajtów chunka), co może nastąpić pomiędzy elementami pary/trójki. Wynikowy `LoadTrace::arr` ma rozmiar niepodzielny przez `increment` (2 dla hash/set, 3 dla hash z expiry). `CreateSet`/`CreateHMap` iterują po `arr` krokami `increment` i bezwarunkowo czytają `arr[i+1]` / `arr[i+2]` — ostatni krok wychodzi poza `std::vector` (heap OOB read). W trybie `chunked` (`config_.chunked`) zablokowany jest listpack i odczyt idzie tą samą pętlą dla pojedynczego chunka z `arr.size()==1` — dostęp do `arr[1]` od razu poza zakresem.
- **Trigger:** Snapshot/strumień replikacji z `TAGGED_CHUNK`, gdzie chunk kończy się w środku pary/trójki (np. pole bez wartości). Nie z poziomu `RESTORE` (RESTORE nie używa tagged chunków).
- **Wpływ:** OOB read / UB / crash lub skorumpowanie danych; dotyczy pełnego sync repliki, migracji slotów i (przy odpowiednio uszkodzonym pliku) startu z dysku.
- **Fix:** walidować `arr.size() % increment == 0` w `CreateSet`/`CreateHMap` (i zwracać `rdb_file_corrupted`) albo kończyć chunk tylko na granicy rekordu i przenosić leftovers między chunkami.
- **Testy:** testy chunkingu w `rdb_test.cc` dotyczą poprawnych podziałów; brak przypadku cięcia w środku pary/trójki.

### M4-04 [P1] `JournalReader::ReadCommand`: nieograniczone `Reserve` z nagłówka

- **Lokalizacja:** `src/server/journal/serializer.cc:176-188`; `src/common/backed_args.h:39-42`.
- **Przyczyna:** `num_strings` i `cmd_size` to niezaufane `uint32_t` z nagłówka dowodu (`COMMAND`/`EXPIRED`) czytanego z AOF lub strumienia replikacji/migracji. Jedyne sprawdzenie to `cmd_size > UINT32_MAX - num_strings`; wartości idą bezpośrednio do `data->Reserve(num_strings, cmd_size + num_strings)`, która robi `offsets_.reserve(arg_cnt)` i `storage_.reserve(total_size)`. Wartości rzędu `UINT32_MAX` rezerwują wiele GiB **przed** odczytaniem jakiegokolwiek payloadu.
- **Trigger:** AOF z nagłówkiem `num_strings=1, cmd_size=0xFFFFFFF0` (lub `num_strings=0xFFFFFFFF`) lub złośliwy/kompromisowany master / źródło migracji wysyłające taki rekord.
- **Wpływ:** OOM/`std::bad_alloc` w fiber replikacji/AOF replay (poza `try/catch` dispatchu komend) → crash procesu; w najlepszym razie masywne alokacje i blokada.
- **Fix:** narzucić limity na `num_strings`/`cmd_size` (spójne z limitami protokołu/komend) przed `Reserve`; rezerwować inkrementalnie pod capem.
- **Testy:** `journal_test.cc:131` (`ReadRejectsMalformedEntries`) sprawdza złe opkody/krótkie rekordy, nie ogromne rozmiary.

### M4-05 [P1] Rekurencyjne `SELECT` w `JournalReader::ReadEntry` → stack overflow

- **Lokalizacja:** `src/server/journal/serializer.cc:210-217`.
- **Kod:**
  ```cpp
  if (opcode == journal::Op::SELECT) {
    SET_OR_RETURN(ReadUInt<uint16_t>(), dbid_);
    return ReadEntry(dest);
  }
  ```
- **Przyczyna:** każde kolejne `SELECT` to rekurencyjne wywołanie bez limitu głębokości; rekord zajmuje kilka bajtów na dysku/strumieniu, a pełną ramkę stosu.
- **Trigger:** AOF/strumień replikacji/migracji zawierający dziesiątki tysięcy `SELECT` (np. `0x03` + mały dbid powtarzane).
- **Wpływ:** deterministyczny crash (stack overflow) w fiberze o mniejszym stosie.
- **Fix:** zamienić rekurencję na pętlę `while (opcode == SELECT)`; opcjonalnie limit kolejnych `SELECT`.
- **Testy:** brak w `journal_test.cc`/`aof_test.cc`.

### M4-06 [P1] `DFLYMIGRATE FLOW` — brak walidacji `shard_id` → OOB

- **Lokalizacja:** `src/server/cluster/cluster_family.cc:1079-1123`; `src/server/cluster/incoming_slot_migration.cc:347-349`.
- **Przyczyna:** `shard_id` jest parsowany od klienta (`parser.Next<..., uint32_t>()`) i nigdy nie sprawdzany względem `shard_flows_.size()` / `shard_set->size()`. Jedyny guard to `DCHECK_LT(shard_id, shard_set->size())` (znika w release). `StartFlow` robi `shard_flows_[shard]->Start(...)` — `std::vector::operator[]` bez sprawdzenia. Ścieżka `Migrate(pool()->at(shard_id))` jest równie niezabezpieczona.
- **Trigger (klient z ACL `ADMIN` na węźle `--cluster_mode=yes`):** `DFLYMIGRATE FLOW <source_id> 0` zanim nastąpi `INIT` (pusty wektor), albo `FLOW <id> 1000` po `INIT` (release: OOB); `shard_id=0xFFFFFFFF` omija porównanie rzutowane na `int32_t`.
- **Wpływ:** zdalny crash / UB / odczyt-zapis pamięci przez błędny `shared_ptr`/`ProactorBase*`; wymagane uprawnienie ADMIN, DFLYMIGRATE nie ma bramki roli klastra (`cluster_family.cc:1346`).
- **Fix:** walidować `shard_id < shard_flows_.size()` i `shard_id < shard_set->size()` przed użyciem, także wewnątrz `StartFlow`; odrzucać `FLOW` gdy `ShardNum()==0` lub stan != `C_SYNC`.
- **Testy:** brak testu na niepoprawny `shard_id` / FLOW przed INIT.

### M4-07 [P1] `DFLYMIGRATE INIT` — nieograniczony `flows_num`

- **Lokalizacja:** `src/server/cluster/cluster_family.cc:1016`; `src/server/cluster/incoming_slot_migration.cc:332-346`.
- **Przyczyna:** `flows_num` to dowolny `uint32_t` od klienta, bez porównania z `shard_set->size()`. `Init(shards_num)` robi `bc_ = BlockingCounter(shards_num); shard_flows_.resize(shards_num);` i w pętli alokuje `shards_num` obiektów `ClusterShardMigration`. `flows_num == 0` też jest akceptowane.
- **Trigger:** `DFLYMIGRATE INIT <source_id> 4294967295 <zakres...>` dla istniejącej migracji (zgodny `source_id` + sloty).
- **Wpływ:** alokacja wielogigabajtowa / `std::bad_alloc` (niezłapany w fiber → crash) lub ogromna pętla; przy dużej, ale nie-OOM wartości `bc_` czeka na flows, które nie przyjdą → blokada `ACK`/`Stop()` do timeoutu (30 s) pod `migration_mu_`, blokując `DFLYCLUSTER CONFIG`/`SLOT-MIGRATION-STATUS`.
- **Fix:** wymagać `flows_num == shard_set->size()` (lub przynajmniej `1 <= flows_num <= shard_set->size()`).
- **Testy:** brak testów dla `flows_num=0`/ogromnego.

### M4-08 [P1] `Coordinator`: `LOG(FATAL)` przy błędzie peera/konfiguracji

- **Lokalizacja:** `src/server/cluster/coordinator.cc:142,192,218`; `:206-207` (`shards_config.size() - 1` — underflow dla 1 sharda); wywołania z `src/server/search/search_family.cc:2956,3367`.
- **Przyczyna:** niezaimplementowane ścieżki błędów kończą się `LOG(FATAL)`:
  - brak `ClusterConfig` (`:192`),
  - brak klienta do sharda (`:218`),
  - błąd odczytu odpowiedzi (`:142`).
  `DispatchAll` jest używane przez operacje wyszukiwania w klastrze wieloshardowym. Błąd połączenia/DNS/timeout lub zły peer zabija cały proces. Dla konfiguracji z 1 shardem `size()-1 == 0`, a lokalny shard jest pomijany w pętli → przyszłość nigdy nie jest rozwiązana (zawieszenie żądania).
- **Trigger:** węzeł w klastrze >1 shard z nieosiągalnym peerem + komenda search/aggregate (lub złośliwy/wolny peer).
- **Wpływ:** crash/DoS węzła (potencjalnie z zapytania klienta bez uprawnień admin).
- **Fix:** propagować błąd (`GenericError`/`CrossShardRequest::Exec`) zamiast `LOG(FATAL)`; obsłużyć `shards_config.size() <= 1` i lokalny przypadek.
- **Testy:** brak.

### M4-09 [P1] `SmallBins::StashInfo::entries` — `uint8_t` przepełnia się dla >255 wpisów

- **Lokalizacja:** `src/server/tiering/small_bins.h:110-113` (`uint8_t entries; uint16_t bytes;`); `src/server/tiering/small_bins.cc:128` (`StashInfo{uint8_t(list.size()), bytes}`), `:172-185` (`--bin.entries == 0` → `Erase`).
- **Przyczyna:** `Stash()` wpycha do binu wartości małe (każda min. 12 B nagłówka, `StashedValueSize = 12 + value.size()`), a flush następuje dopiero gdy `2 + bytes_ + value_bytes > 4096`. Do jednego 4 KiB binu mieści się do `(4096-2)/12 = 341` wpisów. `StashInfo::entries` jest `uint8_t`, więc `list.size()` jest obcinane modulo 256 (np. 256 → 0, 341 → 85). `Delete(segment)` sprawdza `--bin.entries == 0`:
  - dla `entries==0` (256 wpisów) `--0` daje 255 (underflow) — bin nigdy nie jest zwalniany (wyciek statystyk/segmentu),
  - dla `entries=341→85` po 85 usunięciach `bin.entries` staje się 0 i segment jest zwalniany, mimo że **256 pozostałych wpisów nadal wskazuje na ten segment** → zwolniony offset może zostać ponownie przydzielony → odczyt/zapis obcych danych lub podwójne zwolnienie.
- **Trigger:** tiering (`--tiered_prefix=...`) + ≥256 drobnych wartości (np. `SET k ""`/1-bajtowe) w jednym binie, następnie usuwanie kluczy.
- **Wpływ:** utrata danych / corruption / UAF na poziomie segmentów dyskowych; ciężkie w diagnozie.
- **Fix:** zmienić typ na `uint16_t` (lub szerszy) + statyczny `static_assert`/runtime guard na max wpisów w binie; rozważyć flush binu przy 255 wpisach.
- **Testy:** `small_bins_test.cc` nie testuje >255 drobnych wpisów.

### M4-10 [P1] `LIST_NODE`: serializacja zapisuje tylko jeden z dwóch buforów

- **Lokalizacja:** `src/server/tiered_storage.cc:147-182` (`EstimatedSerializedSize` sumuje `a[0].size()+a[1].size()`, a `Serialize` dla `LIST_NODE` kopiuje tylko `strs[0]` i zwraca `strs[0].size()`), `src/server/tiering/op_manager.cc:148-156`, `src/server/tiering/external_alloc.cc:360-366`.
- **Przyczyna:** `StashDescriptor::Serialize` dla `ExternalRep::LIST_NODE` ignoruje drugi `string_view`. `PrepareAndStash` tworzy `DiskSegment{offset, written}` z krótkiego `written`, a alokator wcześniej zaksięgował `GoodSize(estimated_size)`. Przy `MarkAsFree(segment)` z mniejszym rozmiarem `ExternalAllocator::Free` zwraca do extent tree tylko `alignup(written, 4KB)` i księgowość się rozjeżdża.
- **Wpływ:** jeśli drugi bufor niepusty — cicha utrata danych listy; dla dużych obiektów (>1 MiB) trwały wyciek miejsca i korupcja księgowości alokatora. Dotyczy też generalnie writerów zwracających mniej niż oszacowano.
- **Fix:** serializować oba bufory dla `LIST_NODE` (jak dla `STRING`) lub walidować w release `written == EstimatedSerializedSize()` i rolować alokację rozmiarem pierwotnie zarezerwowanym.
- **Testy:** brak testu krótkiego writera/`LIST_NODE` w tieringu.

### M4-11 [P1/P2] `CancelPendingLoad` nie anuluje skutków odczytu

- **Lokalizacja:** `src/server/tiering/op_manager.cc:107-116` (`CancelPendingLoad`), `:185-214` (`ProcessRead`); `src/server/tiered_storage.cc:436-468`.
- **Przyczyna:** `CancelPendingLoad` woła callbacki błędem i czyści `read_cbs`, ale nie usuwa/nie oznacza `EntryOps` w `pending_reads_`. Po zakończeniu I/O `ProcessRead` nadal wywołuje `NotifyFetched` i `NotifyDelete`. `NotifyFetched` pomija upload tylko gdy `!WasTouched()`; jeśli klucz był wcześniej dotknięty (touched), anulowany odczyt nadal wgrywa wartość i usuwa jej segment z dysku.
- **Trigger:** `TieredStorage::CancelLoad` (np. `MaterializeForIndexing`) dla touched value, po czym odczyt się kończy.
- **Wpływ:** anulowana operacja mutuje stan DB/pamięci i zwalnia storage; wyścig z indeksowaniem/snapshotem, błędy księgowania.
- **Fix:** oznaczać anulowane `EntryOps` i w `ProcessRead` pomijać `NotifyFetched`/`NotifyDelete` (deletion tylko gdy `DeleteOffloaded` tego zażądał).
- **Testy:** istniejący `CancelledMaterializationLeavesHashExternal` dotyczy tylko untouched hash.

### M4-12 [P1/P2] `DeleteBin`: brak walidacji uszkodzonej strony

- **Lokalizacja:** `src/server/tiering/small_bins.cc:225-248`; `src/server/tiered_storage.cc:388`.
- **Przyczyna:** `DeleteBin` ufa polu `uint16_t entries` z odczytanej strony 4 KiB i każdemu `length` wpisu. Czyta `10 * entries` bajtów nagłówków, potem `data += length` bez sprawdzania względem `kPageSize`/`value.size()`. Późniejszy `Defragment` robi `page.substr(item_segment.offset - segment.offset, item_segment.length)` z niezaufanymi offsetami.
- **Trigger:** uszkodzona/bit-rot strona binu odczytana jako poprawna (lub spreparowany plik backingowy).
- **Wpływ:** OOB read, `std::out_of_range` z `substr` (niezłapany crash), przekazanie śmieciowych segmentów do upload/delete.
- **Fix:** walidować `entries`, granice nagłówków i sumę długości ≤ `kPageSize`; odrzucać uszkodzoną stronę.
- **Testy:** brak testów uszkodzonych stron.

### M4-13 [P1/P2] `ACL LOG`: RESP response splitting / log injection przez username z CRLF

- **Lokalizacja:** `src/server/server_family.cc:2844` (`log.Add(*cntx, "AUTH", Reason::AUTH, std::string(username))`), `src/server/acl/acl_log.cc:36-45`, `src/server/acl/acl_family.cc:324` (`SendSimpleString(entry.username)`), `src/facade/reply_builder.cc:538-546`.
- **Przyczyna:** nieudany `AUTH <user> <badpass>` zapisuje surowy `username` do `AclLog`. `ACL LOG` wysyła go jako RESP simple string (`+...\r\n`), bez escapowania `\r\n`. Nazwa użytkownika z CRLF rozbija ramkę RESP.
- **Trigger:** nieuwierzytelniony klient: `AUTH "x\r\n+FAKE\r\n*1\r\n+OK" wrong`, następnie administrator wykonuje `ACL LOG`.
- **Wpływ:** wstrzyknięcie dodatkowych elementów/ramek RESP do sesji admina, podszycie wpisów `ACL LOG`, zepsucie konsumentów logów. `client-info` to drugi wektor.
- **Fix:** sanityzować/escapować `username`, `object`, `client_info` (usuwać/odrzucać `\r\n` i kontrolne bajty) lub wysyłać jako bulk string; walidować username na AUTH.
- **Testy:** brak testu z CRLF w `acl_family_test.cc`.

### M4-14 [P1/P2] Lua `dragonfly.randstr`: brak łącznego limitu rozmiaru; longjmp przecieka bufor

- **Lokalizacja:** `src/core/interpreter.cc:554-602`; `src/core/interpreter.cc` (Lua API w `interpreter_polyfill.h` / `mimalloc_glue`).
- **Przyczyna:** `kMaxRandstrSize = 16 MiB` i `kMaxRandstrCount = 32768` są niezależne → jedno wywołanie `dragonfly.randstr(16<<20, 32<<10)` tworzy ~512 GiB stringów. Alokator Lua nie odrzuca alokacji — może tylko wywołać GC. Dodatkowo błędy Lua używają `longjmp`, co omija destruktor `std::string buf` (wyciek 16 MiB na nieudane wywołanie).
- **Trigger:** `EVAL "return dragonfly.randstr(16777216, 32768)" 0` lub pętla `dragonfly.randstr(16777216)`.
- **Wpływ:** OOM/crash — DoS przez klienta z prawem `EVAL`.
- **Fix:** związać `dsize * count` globalnym limitem (np. kilka MiB), alokować bufor bez RAII przez wywołania Lua / jako userdata, egzekwować twardy limit pamięci interpretera.
- **Testy:** brak testów limitów (tylko happy path).

### M4-15 [P1/P2] `SCRIPT FLUSH` bez hoppa transakcji — rozbieżność journal/replika

- **Lokalizacja:** `src/server/script_mgr.cc:146-150` (`FlushCmd`) vs `:172-175` (`LoadCmd`), `:211` (`ConfigCmd`); rejestracja `SCRIPT` w `src/server/server_family.cc:4412`: `CO::NOSCRIPT | CO::NO_KEY_TRANSACTIONAL` (flaga `NO_KEY_TRANSACTIONAL` wg `command_registry.h:38` włącza journalowanie).
- **Przyczyna:** `FlushCmd` modyfikuje `db_` i per-thread cache, ale nie robi `tx->ScheduleSingleHop(...)` (w przeciwieństwie do LOAD/FLAGS, które jawnie „journal the command via the transaction framework”).
- **Trigger:** klient A `SCRIPT LOAD foo`; klient B `SCRIPT FLUSH`; replika/AOF dalej zawiera skrypt; po replay AOF skrypty wracają.
- **Wpływ:** rozbieżność cache skryptów mistrz/replika oraz po restarcie; `EVALSHA` różne na węzłach.
- **Fix:** dodać hop jak w LOAD/FLAGS albo potwierdzić intencję i spójnie wyłączyć journalowanie `SCRIPT`.
- **Testy:** brak; wymaga potwierdzenia (pewność średnia co do flagi journalowania `SCRIPT`).

---

## P2 — szczegóły

### M4-16 [P2] RDB: EOF z niedokończonymi chunkami i brak weryfikacji checksumy
`src/server/rdb_load.cc:2825-2837`: przy `RDB_OPCODE_EOF` niepuste `current_chunk_state_`/`stream_states_` tylko logują `WARNING` i kończą ładowanie sukcesem (potem `FinishLoad` odrzuca niedokończone chunked values) → cicha utrata danych / akceptacja uszkodzonego snapshotu. `VerifyChecksum` (`:3436-3445`) czyta 8 bajtów i zwraca `kOk` bez porównania. Fix: zwracać `rdb_file_corrupted` przy niezakończonych strumieniach; implementować porównanie CRC64 lub jawnie udokumentować wyłącznik. Testy: brak.

### M4-17 [P2] RDB HNSW: `raw_level` bez walidacji rzutowane na `int`
`src/server/rdb_load.cc:3946-3952` (`node.level = static_cast<int>(raw_level); node.levels_links.resize(node.level + 1)`) i `:4002-4005` (`for (int lvl = 0; lvl <= level; ++lvl)`). `raw_level=0x80000000` → `INT_MIN` → `resize` z ogromnym `size_t` (wyjątek/crash), `0xFFFFFFFF` → `-1` (ciche pominięcie linków i złe parsowanie dalszych danych), `INT_MAX` → UB w pętli. Fix: odrzucać `raw_level > sane max` (np. 64), używać licznika unsigned. Testy: brak.

### M4-18 [P2] `ACL SAVE`: brak sanityzacji nazwy użytkownika
`src/server/acl/acl_family.cc:287-297,478-492,545,838`: `ACL SETUSER` przyjmuje nazwę ze spacjami/nowymi liniami; `ACL SAVE` zapisuje `USER <name> ...` bez escapowania; parser dzieli po spacji, a nowa linia wstrzykuje reguły. Efekt: korupcja pliku ACL, wstrzyknięcie użytkownika/reguł, przy złym pliku `exit(1)` na starcie (`:838`). Fix: odrzucać whitespace/control chars w nazwach użytkowników i namespace. Testy: brak przypadku whitespace w `acl_family_test.cc`.

### M4-19 [P2] ACL: `-@kategoria` używa XOR zamiast czyszczenia bitu
`src/server/acl/user.cc:138-146`: `acl_categories_ ^= cat;`. Dla `-@all` z świeżego usera maska staje się all-ones, wielokrotne `-@cat` przełącza bity — `AclCategory()`/`UserCredentials.acl_categories` są błędne (egzekucja używa `commands_`, więc nie ma bezpośredniego bypassu dziś). Fix: `acl_categories_ &= ~cat;`.

### M4-20 [P2] ACL/JWT: `exp` overflow i nie-całkowite `exp`
`src/server/acl/jwt_validator.cc:130-145`: `exp` przyjmowane jako dowolny `int64`; `from_time_t(INT64_MAX)`/`exp_wall - now_wall` mogą przepełnić czas (UB). Nie-całkowite `exp` (string/float) kończy się zwróceniem `ValidationResult` z `time_point::max()`, czyli sesją nigdy nie wygasającą zamiast odrzucenia. Fix: walidować zakres `exp` i wymagać typu integer, liczyć duration w sekundach z saturacją. Testy: brak.

### M4-21 [P2] ACL/auth: timing side-channel i enumeracja użytkowników
`src/server/server_family.cc:2855` (`pass == GetPassword()`), `src/server/main_service.cc:3170` (`password == pass`), `src/server/acl/user_registry.cc:113-120` (`AuthUser` wraca natychmiast dla nieznanego usera vs SHA-256 dla istniejącego). Porównania `std::string` kończą się na pierwszym różnym bajcie → teoretyczny timing attack na hasło admina/HTTP i enumeracja userów. Fix: constant-time compare (np. `CRYPTO_memcmp` na hashu), hashować hasło przed lookupem.

### M4-22 [P2] ACL: `nopass` wywnioskowane z `HasPassword("")`
`src/server/acl/user_registry.cc:100`: `cred.nopass = user.IsActive() && user.HasPassword("");` — `HasPassword("")` jest prawdziwe zarówno dla `nopass`, jak i dla jawnego pustego hasła (`> ""`). `DefaultUserRequiresAuth` (`main_service.cc:1946-1949`) traktuje wtedy usera jako nopass. Dziś niskie ryzyko, ale błędna semantyka. Fix: odrębne `HasNopass()` w `UserCredentials`.

### M4-23 [P2] Lua: `SCRIPT LOAD ""` zwraca SHA bez zapisania skryptu
`src/server/script_mgr.cc:152-160`: pusty body zwraca SHA (`da39a3...`) bez `Insert()`; `EVALSHA <sha> 0` daje `NOSCRIPT` (Redis cache'uje pusty skrypt). Fix: usunąć early-return / wstawić pusty skrypt.

### M4-24 [P2] Lua: `SCRIPT FLAGS` rośnie `db_` bez ograniczeń
`src/server/script_mgr.cc:180-209,97`: walidowana jest tylko długość 40 bajtów; dowolny 40-bajtowy string tworzy wpis `db_`, nigdy nie czyszczony poza `SCRIPT FLUSH`, bez walidacji hex/limitu. Pętla `SCRIPT FLAGS <losowe40B> legacy-float` → nieograniczony wzrost pamięci. Fix: walidować hex, ograniczyć/evictować wpisy bez `body`.

### M4-25 [P2] Lua: `mu_` trzymane podczas operacji cross-shard
`src/server/script_mgr.cc:189-208` (`ConfigCmd` trzyma `lock_guard lk{mu_}` wokół `UpdateScriptCaches` → `AwaitBrief`), `:361-368,396-405,411-417` (`Insert`/`OnScriptError`/`FlushAllScript` z `AwaitFiberOnAll`). Komentarz `:187-188` sam mówi, że `mu_` nie może być trzymane przez hop — a kolejne ścieżki to robią; przy równoległych `SCRIPT` na różnych wątkach możliwe wzajemne czekanie i zakleszczenie/stall. Fix: liczyć parametry pod lockiem, zwolnić `mu_`, dopiero potem publikować do cache'ów.

### M4-26 [P2] Cluster: `DFLYCLUSTER GETSLOTINFO` — CPU DoS
`src/server/cluster/cluster_family.cc:667-703`: każdy argument może być zakresem powtarzanym dowolnie; dla każdego slotu w zakresie wykonywane jest `owned.Contains(slot)` w pętli, a `total_slots` rośnie bez deduplikacji (N×16384 iteracji i tak duża odpowiedź). Fix: deduplikować/capować zakresy przed alokacją i raportowaniem.

### M4-27 [P2] Cluster: `TakeOutOutgoingMigrations` — dereferencja `end()` w release
`src/server/cluster/cluster_family.cc:945-947`: `DCHECK(it != end)` + bezwarunkowe `*it`. Przy rozjechaniu list config/jobs (np. duplikat/nieoczekiwana tożsamość migracji) w release dereferencja `end()`. Fix: log i zwrot zamiast `DCHECK`.

### M4-28 [P2] Tiering: `CanOffload()` ignoruje stan grow/cooldown
`src/server/tiering/disk_storage.cc:198-220`: gdy `grow_.at_limit` jest false, `CanOffload()` porównuje do `max_size_` mimo trwającego async grow/cooldownu. `RunOffloading` skanuje wpisy, oznacza stash-pending i `PrepareStash` zwraca `operation_in_progress/would_block`, potem flagi są czyszczone (`tiered_storage.cc:592-607`) → powtarzane pełne skany i serializacje. Fix: uwzględniać bieżącą pojemność + pending grow lub zwracać false w trakcie grow/backoff. Testy: brak.

### M4-29 [P2] Tiering: błąd `fallocate` tylko logowany
`src/server/tiering/disk_storage.cc:115-121`: niepowodzenie `fallocate` jest logowane `VLOG(1)`, a `AddStorage()` i tak dodaje plik. Błąd ENOSPC ujawnia się dopiero przy pojedynczych zapisach. Fix: odrzucać otwarcie pliku/storage przy błędzie alokacji.

---

## Obszary sprawdzone i uznane za bezpieczne / bez potwierdzonych błędów

- **Search:** silnik wyrażeń filtrów (`filter_expr.*`, `filter_eval.*`, `filter_parser.y`) — destrukcja, kompilacja i ewaluacja iteracyjne; głębokie zagnieżdżenia testowane (`search_family_test.cc:1469+`); brak `std::regex` w module; walidacja wymiarów wektorów i KNN; parsery `PREFIX`/`STOPWORDS`/`GROUPBY` sprawdzają `HasAtLeast` przed `reserve` (poza `FT.HYBRID LOAD`, M4-01).
- **Cluster:** `SlotSet::GetRemovedSlots`, `IsConfigValid`, walidacja slotów w `DflyCluster*`, porządkowanie locków config/migracja (poza opisanymi ścieżkami).
- **Journal/AOF:** `aof_manifest.cc` (magic/wersja/CRC32C), `aof_chain_reader.cc`/`aof.cc` (nazwy segmentów, ciągłość LSN, CRC, limity bloków) — bez potwierdzonych błędów.
- **Tiering:** bounds odczytów/zapisów dyskowych, zaokrąglenia stron, drain pending I/O przy shutdown — poprawne.
- **ACL:** `GlobMatcher` iteracyjny (brak ReDoS), parser reguł fail-closed, przechowywanie haseł jako SHA-256, wsparcie `#hex`; brak `std::regex`.
- **Lua:** sandbox `_G`/bibliotek (usunięte `debug`/`loadfile`/`dofile`, `load` tylko tekst), walidacja SHA i `numkeys` w `EVAL*`, iteracyjny serializer wyników z limitem głębokości 128.
- **RDB:** `FetchBuf`/`EnsureRead`/`LoadLen`/`ReadPackedUInt`/`ReadStringObj` mają solidne sprawdzenia zakresów; `ReadTOPK`/`ReadCMS`/`ReadCuckoo` walidują rozmiary i overflow; `ReadTOPK` dodatkowo weryfikuje `counters_buffer.size()` względem `width*depth*4`.

## Ograniczenia i rekomendacje

1. Ze względu na brak builda w środowisku nie wykonano testów wykonawczych; rekomendowane jest dodanie testów regresyjnych (wskazanych wyżej) i uruchomienie `ctest -V -L DFLY` po naprawach.
2. Najwyższy priorytet napraw: M4-01, M4-02, M4-03, M4-04, M4-05, M4-06, M4-07, M4-08, M4-09, M4-10.
3. Nie audytowano wyczerpująco vendored `src/redis/lua/{cjson,cmsgpack,struct,bit}` ani ścieżek `lzf_*`/`rax.c`/`listpack.c`/`ziplist.c` (limit czasu); warto objąć je kolejną iteracją.
4. `SCRIPT FLUSH` (M4-15) wymaga potwierdzenia intencji co do journalowania `SCRIPT` przed wdrożeniem poprawki.
