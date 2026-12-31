# Raport audytu repozytorium Dragonfly — maszyna 2

- **Maszyna:** 2
- **Data:** 2026-12-31 (UTC)
- **Fork:** `wilkolbrzym/dragonfly` (oficjalne `dragonflydb/dragonfly` nietknięte)
- **Commit:** `1416945973b40149331a1a76e9bac089ccd3c28b`
- **Koordynacja:** issue #1 (przydział obszarów), issue #2 (wycofane roszczenie maszyny 4); maszyna 3 i maszyna 4 potwierdziły podział w komentarzach do #1/#2.
- **Zakres maszyny 2 (uzgodniony):** `src/core/**`, rodziny komend danych w `src/server/*_family.cc` (string, list, set, hset, zset, stream, bitops, geo, hll, json, bloom, cms, topk, cuckoo_filter, generic), `generic_family.cc`, `memory_cmd.cc`, `db_slice`, `engine_shard*`, `transaction`/`tx_base`, `blocking_controller`, `multi_command_squasher`, `container_utils`, `namespaces`, `sharding`, `string_stats`.
- **Metoda:** 7 równoległych agentów audytowych (każdy czytał przypisany wycinek kodu, szukał P0/P1 i optymalizacji, weryfikował strażniki i call site'y), a następnie weryfikacja najważniejszych ustaleń w kodzie źródłowym przez maszynę 2.

> **Ważne ograniczenie środowiskowe:** snapshot nie zawiera katalogu buildu (`build-dbg/`/`build-opt/`), submoduł `helio/` jest nie zainicjalizowany (pusty), a zależności (Abseil, jsoncons, mimalloc itd.) nie są obecne w obrazie. Zbudowanie Dragonfly w oknie 60 min nie było możliwe, dlatego **nie wykonano testów runtime ani builda**; wszystkie ustalenia potwierdzono analizą statyczną z dokładnymi cytatami linii. Dla każdego znaleziska wskazano istniejące testy pokrywające dany obszar oraz konkretne testy regresyjne do dodania po zbudowaniu (mające potwierdzić, że poprawka nie psuje istniejącego zachowania).

## Podsumowanie

| Severity | Liczba | ID |
|---|---|---|
| P0 | 0 (brak potwierdzonego) | — |
| P1 | 4–5 | M2-01, M2-02, M2-03, M2-04, M2-12 (P1/P2) |
| P2 | 9 | M2-05 … M2-13 |
| OPT | 1 | M2-05 |

Silniejsze obszary (dziesiątkowe radzenie sobie z walidacją) odnotowano w sekcji „Obszary bez znalezisk krytycznych".

---

## Znaleziska P1

### M2-01 [P1] `BF.RESERVE` — wymuszenie alokacji ~1 TB z jednego polecenia (zdalny OOM/DoS)

- **Pliki:** `src/core/bloom.cc:70-89` (`Bloom::Init`), `src/server/bloom_family.cc:37-39,154-164` (`SbfParams::ok`, `CmdReserve`).
- **Przyczyna:** walidacja parametrów sprawdza tylko `error > 0 && error < 0.5`; `capacity` to `uint32_t` bez górnego limitu. `BPE(fp_prob)` rośnie jak `-log(fp_prob)`, więc ekstremalnie małe `error` daje ogromną liczbę bitów, zaokrąglaną w górę przez `absl::bit_ceil`, a następnie `heap->allocate(length)` i `memset`.
- **Kod:**
  ```cpp
  bool ok() const { return error > 0 and error < 0.5; }           // bloom_family.cc:37-39
  double bpe = BPE(fp_prob);                                       // bloom.cc:75
  uint64_t bits = uint64_t(ceil(entries * bpe));                   // bloom.cc:78
  bits = absl::bit_ceil(bits);                                     // bloom.cc:82
  uint64_t length = bits / 8;                                      // bloom.cc:84
  bf_ = (uint8_t*)heap->allocate(length);                          // bloom.cc:85
  memset(bf_, 0, length);                                          // bloom.cc:86
  ```
- **Trigger:** `BF.RESERVE k 1e-300 4294967295` → `bpe ≈ 1435`, `entries*bpe ≈ 6.16e12`, `bit_ceil` = 2^43 bitów → `length ≈ 1.1 TB`. Już `BF.RESERVE k 1e-9 4294967295` żąda ~34 GB.
- **Wpływ:** zdalny DoS bez uwierzytelnienia (domyślna konfiguracja Dragonfly nie wymaga hasła): `memset` dotyka strony i proces pada od OOM-killera / `std::bad_alloc` w fiberze. `CO::DENYOOM` sprawdza bieżące zużycie pamięci przed wykonaniem, nie rozmiar tej jednej alokacji.
- **Pewność:** wysoka (analiza statyczna; `1e-300` parsuje się jako poprawny `double`).
- **Fix:** ograniczyć `error` od dołu (np. `>= 1e-4` lub minimalne BPE / maksymalny rozmiar filtra), jawnie walidować `entries * bpe` przed `bit_ceil` i odrzucać przekroczenie budżetu (np. `kMaxStrLen`-podobny limit).
- **Test:** w `src/server/bloom_family_test.cc` (lub `bloom_test.cc`): `BF.RESERVE k 1e-300 4294967295` i `BF.RESERVE k 1e-9 4294967295` mają zwrócić błąd walidacji i nie alokować; istniejące testy `BF.RESERVE` (`bloom_family_test.cc`) muszą pozostać zielone.

### M2-02 [P1] `BF.LOADCHUNK` — `data_length` z nagłówka klienta steruje alokacją (DoS/OOM)

- **Pliki:** `src/core/bloom.cc:413-443` (`AddNewFilterToSBF`), `:200-205` (`SBF::AllocateFilter`), `:451-482` (`LoadSBFChunk`), wywołanie `src/server/bloom_family.cc:144` (`OpLoadChunk`).
- **Przyczyna:** `data_length` pochodzi z 44-bajtowego nagłówka dostarczonego przez klienta i jest walidowane tylko jako niezerowa potęga dwójki; brak górnego limitu i brak powiązania z rozmiarem payloadu.
  ```cpp
  if (data_length == 0 || !absl::has_single_bit(data_length)) return kBadInput;  // bloom.cc:425-426
  ...
  auto* ptr = sbf->AllocateFilter(data_length, hash_cnt);                        // bloom.cc:441
  memset(ptr, 0, data_length);                                                   // bloom.cc:442
  ```
- **Trigger:** najpierw utworzyć SBF w fazie ładowania (`cursor == 1` + poprawny nagłówek), potem `BF.LOADCHUNK k 45 <44-bajtowy blob>`: `write_pos = 45 - 44 = 1` → `global_offset = 0`, brak filtrów → `AddNewFilterToSBF`; nagłówek z `hash_cnt=1`, `data_length=1ULL<<40`, `fp_prob=0.01`, `max_capacity=1`, `current_size=0`, `prev_size=0` alokuje i zeruje terabajty.
- **Wpływ:** zdalny OOM/crash.
- **Pewność:** wysoka; sprawdzona arytmetyka `LoadSBFChunk` i warunki wejścia.
- **Fix:** nałożyć jawny maksymalny rozmiar filtra (np. limit chunka/budżet), walidować `data_length` oraz spójność `state` (`max_capacity`, `current_size`, `prev_size`) przed alokacją.
- **Test:** test jednostkowy `LoadSBFChunk`/`AddNewFilterToSBF` z `data_length = 1ULL<<40` i pustym payloadem → `kBadInput`/`kOutOfRange`; plus test `BF.LOADCHUNK` end-to-end w `bloom_family_test.cc`, że poprawny zapis/odczyt (round-trip `BF.SAVE`/`BF.LOADCHUNK`) nadal działa.

### M2-03 [P1] `JSON.MERGE` obejmuje limit głębokości JSON (64) → głęboka rekurencja i stack overflow

- **Pliki:** `src/core/json/json_object.cc:24-39` (limit nakładany wyłącznie przy pojedynczym parse), `src/server/json_family.cc:1700-1712` (`OpMerge` + `MutateOuterFirst`), `src/core/json/path.cc:255-305` (`MutateOuterFirst`, `TakeNested`/`FindValue`), funkcje rekurencyjne: `src/server/json_family.cc:816-841` (`CountJsonFields`), `:266-294` (`Send`), serializacja/destrukcja jsoncons.
- **Przyczyna:** `max_nesting_depth(64)` działa tylko na payload parsowany w `JSON.SET`/`JSON.MERGE`. `MutateOuterFirst` po zmianie dopasowań zewnętrznych znajduje dopasowania zagnieżdżone już w *nowej* wartości i stosuje do nich zmianę ponownie. Pozwala to dokładać ~63 poziomy na jedno polecenie, mimo że każdy payload ma ≤64 poziomy. Po stronie serwera nie ma walidacji głębokości dokumentu po mutacji.
- **Trigger:** dokument `{"x": ...}`, payload o głębokości ~60; powtórzyć ~1000× `JSON.MERGE k '$..x' '<60-poziomowy JSON>'`; następnie `JSON.DEBUG FIELDS k` / `JSON.GET k $` / `JSON.DEL k` (rekurencyjne `CountJsonFields`, serializacja, destruktor jsoncons). Głębokość rzędu kilkudziesięciu tysięcy na małym stosie fibera → przepełnienie stosu i crash procesu.
- **Wpływ:** DoS (crash całego serwera z jednego klienta), potencjalnie uszkodzenie stosu.
- **Pewność:** średnio-wysoka; mechanizm `MutateOuterFirst`/`TakeNested`/`FindValue` i brak walidacji po merge prześledzone w kodzie; brak runtime'owego progu głębokości (brak builda).
- **Fix:** walidować maksymalną głębokość dokumentu po każdej mutacji (lub ograniczać depth w `MutateOuterFirst`/`jsonpointer::add`/merge); dodatkowo zamienić `CountJsonFields`, serializację i destrukcję na iteracyjne.
- **Test:** w `src/server/json_family_test.cc`: pętla `JSON.MERGE k '$..x' '<payload depth ~60>'` (np. 100–200 iteracji), potem `JSON.DEBUG FIELDS`/`JSON.GET`/`JSON.DEL` — oczekiwany błąd lub brak przyrostu głębokości, brak crasha; uruchomić też w ASAN/UBSAN. Istniejące testy `JSON.MERGE` w `json_family_test.cc` muszą przechodzić.

### M2-04 [P1/P2] `CMS.INCRBY` / `CMS.MERGE` — signed integer overflow (`int64_t`) = UB i uszkodzone liczniki

- **Pliki:** `src/core/cms.cc:78-90` (`CMS::IncrBy`), `:109-119` (`CMS::MergeFrom`), `src/server/cms_family.cc:41-43` (`PositiveCmsIncrement`), `:306-345` (parsowanie wag), `:456-467` (`CMS.MERGE`).
- **Przyczyna:** brak kontroli przepełnienia:
  ```cpp
  count_ += increment;                               // cms.cc:79
  counters_[offset] += increment;                    // cms.cc:87
  counters_[i] += other.counters_[i] * weight;       // cms.cc:114
  count_ += other.count_ * weight;                   // cms.cc:117
  ```
  `PositiveCmsIncrement` dopuszcza `v > 0` do `INT64_MAX`; `CMS.MERGE` parsuje wagi przez `absl::SimpleAtoi` (dozwolone `LLONG_MIN`/wartości ujemne).
- **Trigger:** `CMS.INITBYDIM k 1 1`; `CMS.INCRBY k a 9223372036854775807`; `CMS.INCRBY k a 1` → drugie `+=` przekracza `INT64_MAX` (zarówno `counters_`, jak i `count_`). Wariant: `CMS.MERGE dst 1 src WEIGHTS -1` z licznikiem `2^62`.
- **Wpływ:** UB (w buildzie UBSAN proces się zatrzymuje), w release zawinięcie modulo 2^64 → ujemne/zaniżone wyniki `CMS.QUERY`/`CMS.INFO` (trwałe uszkodzenie danych).
- **Pewność:** wysoka.
- **Fix:** arytmetyka ze sprawdzaniem (`__builtin_add_overflow`/`__builtin_mul_overflow`) — nasycać lub zwracać błąd przy przekroczeniu; rozważyć walidację wag (`>= 0` wg specyfikacji CMS) i 128-bitowy akumulator.
- **Test:** w `src/server/cms_family_test.cc`: `CMS.INCRBY` `LLONG_MAX` + `1` → błąd/brak UB; `CMS.MERGE` z `WEIGHTS LLONG_MIN`; uruchomienie pod UBSAN. Istniejące testy `CMS.*` mają pozostać zielone.

---

## Znaleziska P2 / optymalizacje

### M2-05 [OPT/P2] `JSON.SET` nowego klucza parsuje i alokuje dokument dwukrotnie

- **Plik:** `src/server/json_family.cc:549-570` (`SetFullJson`); komentarz w kodzie wprost przyznaje podwójny parse (`ShardJsonFromString` called twice).
- **Przyczyna:** dla nowego klucza (oraz nadpisania stringa) `AddOrFind` daje `OBJ_STRING`; pierwszy `ShardJsonFromString(json_str)` służy tylko walidacji, a jego wynik jest natychmiast niszczony; drugi parse następuje po `PrepareOverwrite`/`Reset`.
- **Wpływ:** ~2× czas parsera i 2× szczytowa alokacja na shard heapie dla dużych dokumentów — amplifikacja DoS; wpływa też na chwilowe liczniki pamięci.
- **Pewność:** pewna (odczyt kodu).
- **Fix:** sparsować raz do `std::optional<JsonType>`, przenieść wynik zamiast go niszczyć; zachować ścieżkę walidacji przed `RemoveDoc` dla istniejącego `OBJ_JSON`.
- **Test:** `src/server/json_family_memory_test.cc` — brak podwójnego wzrostu zużycia pamięci / licznika parsowań; istniejące testy `JSON.SET` (w tym `json_family_memory_test.cc`) bez zmian.

### M2-06 [P2] `AggFunction` (`max`/`min`/…): pierwsza nie-liczba trwale wyłącza funkcję

- **Pliki:** `src/core/json/path.h:37-51` (`AggFunction::Apply`), `src/core/json/driver.cc:37-40` (`MaxImpl::ApplyImpl`).
- **Przyczyna:** `Apply()` robi `if (valid_ != 0) valid_ = ApplyImpl(src);`, a `MaxImpl::ApplyImpl` zwraca `false` dla `!src.is_number()`. Pierwsza nie-liczba ustawia `valid_ = 0` na zawsze, więc `GetResult()` zwraca `null`.
- **Trigger:** `JSON.SET k $ '{"a":["x",5,1]}'`; `JSON.GET k 'max($.a[*])'` → `null` zamiast `5`.
- **Wpływ:** błędne wyniki agregacji (logic bug).
- **Pewność:** pewna dla `valid_`; dodatkowo gramatyka dopuszcza `function_expr opt_relative_location` (`max($.a).b`), a `EvaluatePath` traktuje segmenty po funkcji jako część wejścia funkcji (średnia pewność).
- **Fix:** rozdzielić stan „nie wywołano" od „brak poprawnych wartości" (np. enum); ignorować nie-liczby zamiast wyłączać funkcję; w gramatyce ograniczyć funkcję do korzenia albo odrzucać segmenty po funkcji.
- **Test:** `json_family_test.cc`: `max`/`min`/`avg` na tablicy mieszanej `["x",5,1]`, pustej i ze Stringami; zachować istniejące testy agregacji.

### M2-07 [P2] `JSON.ARRINDEX`: `start_index >= size` zwraca dopasowanie z ostatniego elementu zamiast `-1`

- **Plik:** `src/server/json_family.cc:1490-1496`.
- **Przyczyna:**
  ```cpp
  if (pos_start_index >= array_size && pos_end_index < array_size) return -1;
  pos_start_index = std::min(pos_start_index, array_size - 1);
  ```
  dla `end_index == 0` `pos_end_index = array_size`, więc warunek jest fałszywy i zachodzi clamp do `array_size - 1`.
- **Trigger:** `JSON.SET k $ '[7]'`; `JSON.ARRINDEX k $ 7 5` → zwraca `0` zamiast `-1`.
- **Wpływ:** błędny wynik logiczny (mitris-app reliance), brak zagrożenia pamięci.
- **Pewność:** pewna (kod).
- **Fix:** przed clampem: `if (pos_start_index >= array_size) return -1;`; ujednolicić semantykę `end_index == 0`.
- **Test:** `json_family_test.cc`: przypadki `start >= size`, `start < -size`, `end=0` vs jawny `end`; istniejące testy `JSON.ARRINDEX` mają przechodzić.

### M2-08 [P2] UB (signed overflow) dla `INT_MIN` jako indeksu w `JSON.ARRPOP`/`ARRTRIM`/`ARRINDEX`

- **Pliki:** `src/server/json_family.cc:667` (`NormalizeNegativeIndex`: `static_cast<size_t>(-index)`), `:1482` (`OpArrIndex`: `static_cast<size_t>(-start_index)`).
- **Przyczyna:** `index` z `CmdArgParser::Next<int>()`; negacja `INT_MIN` jest UB. W UBSAN zgłoszenie/abort; w release zawinięcie, wynik przypadkowy.
- **Trigger:** `JSON.ARRPOP k $ -2147483648`; `JSON.ARRTRIM k $ -2147483648 0`; `JSON.ARRINDEX k $ 1 -2147483648`.
- **Wpływ:** UB (crash w buildzie UBSAN), nieprzewidywalny wynik w release.
- **Pewność:** pewna.
- **Fix:** liczyć w `int64_t` (`int64_t idx = index; ...`) lub jawnie odrzucać `INT_MIN`.
- **Test:** `json_family_test.cc` parametryzowany test z `-2147483648` dla trzech komend, uruchomiony pod UBSAN.

### M2-09 [P2] Legacy `JSON.DEL` (`--jsonpathv2=false`): `LOG(FATAL)` z zapytania + zniekształcanie kluczy z `\`

- **Plik:** `src/server/json_family.cc:697-814` (`GetNextIndex`, `JsonPointerFormatter`, `ConvertToJsonPointer`, `LOG(FATAL)` w liniach 746 i 808), użycie w `OpDel` (`:1232`).
- **Przyczyna:** ręczny parser ścieżek jsoncons zakłada format `$['key']`; `JsonPointerFormatter` dla pojedynczego `\` usuwa znak (gdy nie tworzy pary `\\`), więc klucz `a\b` (escapowany przez jsoncons) może wskazać inny klucz. Nietypowe escapowanie (np. `']`) może doprowadzić do `invalid_syntax` → `LOG(FATAL)`.
- **Wpływ:** uszkodzenie danych (usunięcie złego klucza) lub crash procesu; tylko przy `--jsonpathv2=false` (domyślnie true).
- **Pewność:** średnia (dokładny format `path_node::to_string` jsoncons nie był weryfikowalny — brak nagłówków w obrazie).
- **Fix:** budować JSON Pointer bezpośrednio z `path_node`/listy dopasowań, poprawnie escapować tokeny (`~`→`~0`, `/`→`~1`, zachować literalny `\`), zastąpić `LOG(FATAL)` zwracaniem błędu.
- **Test:** `json_family_test.cc` z `--jsonpathv2=false` dla kluczy `a\b`, `a\\b`, `a']`, `a'b`, `~`, `/`, pustego klucza: `JSON.DEL`/`JSON.SET` bez FATAL i bez usunięcia innego klucza.

### M2-10 [P2 — do weryfikacji] `FindValue` bez sprawdzenia `is_object()` po zmianie typu holdera w `JSON.MERGE`

- **Plik:** `src/core/json/path.cc:119-132` (linie 127-128: `holder->contains(*key) ? &holder->at(*key) : nullptr`).
- **Przyczyna:** `MutateOuterFirst` zapisuje kroki potomków jako klucze; po zmianie typu holdera (obiekt → tablica przez merge) `FindValue` nie sprawdza `is_object()`. **Weryfikacja:** nie udało się potwierdzić zachowania `jsoncons::basic_json::contains(key)` dla nie-obiektu (brak nagłówków jsoncons w obrazie); w wielu wersjach jsoncons `contains(key)` zwraca `false` dla nie-obiektu, co czyni to false positive. Zgłaszam do sprawdzenia w buildzie z jsoncons.
- **Trigger (do weryfikacji):** `JSON.SET k $ '{"a":{"a":1}}'`; `JSON.MERGE k '$..a' '[1,2]'`.
- **Fix:** dodać `if (!holder->is_object()) return nullptr;` przed `contains`.
- **Test:** `json_family_test.cc` z powyższym scenariuszem (oczekiwany brak crasha/assertu).

### M2-11 [P2 — do weryfikacji] `InternedString` — potencjalna żywotność między wątkami (`thread_local` pool)

- **Pliki:** `src/core/json/detail/interned_string.cc:35-97`, `interned_blob.h:81-99`, `engine_shard.cc:560` (`ResetPool`).
- **Obserwacje:** (1) `Release()` robi `pool_ref.erase(entry_)` i `Destroy(entry_)` w wątku wywołującym destruktor; jeśli `JsonType` zostanie zniszczony/przeniesiony na innym wątku niż powstał, lokalna pula nie znajdzie wpisu, a `Destroy` zwolni pamięć — w macierzystej puli zostaje dangling handle → potencjalny UAF/double free. (2) `BlobEq` dla pary handle–handle porównuje wskaźniki, a `InternedString::operator<=>` porównuje treść — mieszanie semantyki w heterogenicznym wyszukiwaniu `absl::flat_hash_set`. **Nie zweryfikowano** pełnej ścieżki przeniesienia JsonType między wątkami (snapshot/RDB/migracje) — zgłoszenie do dalszego audytu, kod nowy (2026).
- **Fix:** powiązać pulę z shardem (nie `thread_local`), w `Release()` obsłużyć brak wpisu w lokalnej puli bez zwalniania „obcej" pamięci; ujednolicić `BlobEq` do porównania treści.
- **Test:** test jednostkowy przenoszący/niszczący `InternedString` na innym wątku + `interned_blob_test.cc`.

### M2-12 [P1/P2] `MOVE`/`RENAME` — utrata danych źródłowego klucza przy `OUT_OF_MEMORY` i mylący wynik `MOVE`

- **Pliki:** `src/server/generic_family.cc:1109-1170` (`OpMove`, szczególnie 1149-1151), `:1172-1273` (`OpRen`, szczególnie 1253-1260), `:2630-2672` (`GenericFamily::Move`, mapowanie statusu 2669-2671), `src/server/db_slice.cc:939-948` (`AddOrFind` zwraca `OpStatus::OUT_OF_MEMORY`).
- **Przyczyna:** `OpMove`/`OpRen` najpierw usuwają źródło (`db_slice.DelMutable(...)`), a dopiero potem `db_slice.AddNew(...)` dla klucza docelowego. `AddNew`→`AddOrFind` może zwrócić `OUT_OF_MEMORY` (limit pamięci, non-cache). W `OpRen` źródło jest już skasowane, więc `RENAME` zwraca błąd, ale dane znikają. W `Move` handler:
  ```cpp
  if (res == OpStatus::IO_ERROR) return cmd_cntx->SendError(res);
  cmd_cntx->SendLong(res == OpStatus::OK);   // OUT_OF_MEMORY → 0, brak błędu
  ```
  więc klient dostaje `0` („nie przeniesiono"), choć źródłowy klucz został usunięty.
- **Trigger:** serwer przy limicie `maxmemory` (non-cache); `MOVE k 1` lub `RENAME k k2` przy alokacji nowego wpisu w docelowej bazie/shardzie → `OUT_OF_MEMORY`.
- **Wpływ:** utrata danych użytkownika bez raportowania błędu w `MOVE`; w `RENAME` błąd jest zgłaszany, ale dane również przepadają. Wymaga stanu blisko limitu pamięci, więc P1/P2 (data-loss edge case).
- **Pewność:** wysoka co do kodu i mapowania statusów; średnia co do częstości wystąpienia (zależna od budżetu pamięci i kolejności zwalniania).
- **Fix:** sprawdzić limit/`AddNew` przed usunięciem źródła (np. najpierw zaalokować wpis docelowy / wykonać `AddNew` z walidacją, a dopiero potem `DelMutable`), albo przy błędzie przywrócić źródło; w `Move` mapować wszystkie nie-OK statusy na `SendError`.
- **Test:** test w `generic_family_test.cc` przy `maxmemory` ustawionym tak, by `AddNew` odrzucił insert (lub test jednostkowy z mockiem Zwracającym `OUT_OF_MEMORY`): `MOVE`/`RENAME` mają zwrócić błąd i pozostawić klucz źródłowy; istniejące testy `MOVE`/`RENAME` bez zmian.

### M2-13 [P2] `MEMORY USAGE` nie sprawdza wygaśnięcia klucza i czyta PrimeTable poza transakcją

- **Plik:** `src/server/memory_cmd.cc:503-521` (`MemoryCmd::Usage`).
- **Przyczyna:** `pt->Find(key)` na surowej `PrimeTable` (bez `DbSlice::FindReadOnly`, bez `TryExpire`), przez `AwaitBrief` na wątku sharda, bez key locka transakcji. Klucz logicznie wygasły (jeszcze nie usunięty) zwraca rozmiar zamiast `nil`; ewentualny wyścig z modyfikacją w trakcie operacji na innym włóknie sharda (brak spójnego snapshotu).
- **Wpływ:** niepoprawny wynik (stale/expired key), niska pewność co do realnego wyścigu (single-threaded cooperative, ale `AwaitBrief` może trafić między fiberami); nie P0/P1.
- **Pewność:** wysoka dla braku sprawdzenia expiry, średnia dla konsekwencji wyścigu.
- **Fix:** użyć ścieżki `FindReadOnly`/transakcji (lub jawnego `TryExpire` + `DbSlice` API zamiast surowej `PrimeTable`), zablokować klucz.
- **Test:** `server_family_test.cc`: ustawić `PEXPIRE` z krótkim TTL, odczekać, `MEMORY USAGE` ma zwrócić `nil` (a nie rozmiar), porównać z `EXISTS`; istniejące testy `MEMORY USAGE` (tamże) bez zmian.

---

## Obszary bez znalezisk krytycznych (stan audytu)

- **Rdzeń kontenerów** (`DashTable`, `dense_set`, `oah_*`, `string_map`, `compact_object`, `listpack`, `qlist`, `sorted_map`, `glob_matcher`): agent #1 przeglądał m.in. `listpack.cc`, `qlist.cc`, `dense_set.*`, `dash*`, `oah*`; w chwili zamykania raportu nie zwrócił pełnego wyniku — audyt częściowy, brak potwierdzonego P0/P1 w przejrzanych fragmentach. `glob_matcher.cc` sprawdzony ręcznie przez maszynę 2: matcher jest iteracyjny (komentarz „Iterative on purpose: the recursive upstream matcher overflows small fiber stacks"), bez `std::regex` w ścieżkach fibera; brak oczywistego problemu.
- **String/bitops/memory_cmd**: częściowo — `SETRANGE`/`GETRANGE` sprawdzone ręcznie (M2-13 dotyczy `MEMORY USAGE`); `SETRANGE` ma walidację `NonNegative` i limit `kMaxStrLen = 1<<28` w `string_family.cc:1833`; brak potwierdzonego P0/P1 w sprawdzonych fragmentach.
- **List/set/hset/container_utils**, **zset/stream/geo**, **db_slice/engine_shard/transaction/blocking**: agenci #5/#6/#7 w trakcie w chwili zamykania raportu — audyt częściowy (brak wyników przed deadline); do uzupełnienia w kolejnej iteracji.
- **Probabilistyczne/search**: agent #3 przeanalizował `bloom`, `cms`, `cuckoo`, `mrmw_mutex`, `rax_tree`; `search/**`, `topk`, `hll` — audyt częściowy. Dodatkowo P2: `RaxTreeMap::try_emplace` (`src/core/search/rax_tree.h:225-238`) ignoruje wynik `raxInsert` — przy OOM zwraca sukces i przecieka `V*` (błąd odporności na OOM, nie zdalny trigger). `SBF::operator=` (`src/core/bloom.cc:188-198`) woła `filters_.clear()` bez `Bloom::Destroy`, a destruktor `Bloom` ma `CHECK(bf_ == nullptr)` — przypisanie przenoszące na niepusty SBF może przerwać proces; brak znalezionej osiągalnej ścieżki z komend, do zabezpieczenia testem.
- **JSON**: agent #2 przeczytał całość `src/core/json/**` i `json_family.cc`; ustalenia M2-03…M2-11.

## Weryfikacja i testy

- Z powodu braku builda/helio/third_party **żaden test nie został uruchomiony** w tym oknie. Wszystkie znaleziska są potwierdzone statycznie (kod + calling path + walidatory); przy każdym wskazano konkretny plik testów, w którym istnieje już pokrycie danego obszaru, oraz test regresyjny do dodania.
- Rekomendowana kolejność napraw: M2-01/M2-02 (alokacje BF — proste limity, wysokie ryzyko), M2-03 (głębokość JSON), M2-04 (CMS overflow), M2-12 (MOVE/RENAME OOM), następnie M2-05…M2-13.
- Po naprawach należy uruchomić: `ctest -V -L DFLY` oraz testy `src/server/bloom_family_test.cc`, `cms_family_test.cc`, `json_family_test.cc`, `json_family_memory_test.cc`, `generic_family_test.cc`, `server_family_test.cc` (lub odpowiednie cele ninja) i testy w ASAN/UBSAN (`WITH_ASAN=ON/WITH_USAN=ON`).

---

## Uzupełnienie (agent #7 — `db_slice`/`engine_shard`/`transaction`/`blocking_controller`, raport częściowy z 20:33 UTC)

Agent #7 przeanalizował całe `transaction.*`, `engine_shard.*`, `engine_shard_set.*`, `blocking_controller.cc`, `namespaces.cc`, `sharding.cc`, `string_stats.cc`, `tx_base.*`, `multi_command_squasher.cc`, `db_slice.cc:1-1800` i `db_slice.h` (nie zdążył: `db_slice.cc:1800-2508` — `DeleteExpiredStep`, eviction helpers, tracking/sampling).

### M2-14 [P1/P2, pewność średnia] Re-entrantna modyfikacja `awakened_keys`/`awakened_indices_` w `NotifyPendingAtomic`
- **Plik:** `src/server/blocking_controller.cc:189-212` (`NotifyPendingAtomic`), `:242-254` (`Awaken`), `:109-116` (`AddAwakeEvent`); re-entrantne wywołanie: `src/server/db_slice.cc:1033-1035` (`DelAtomic` → `bc->Awaken` dla `OBJ_STREAM`).
- **Przyczyna:** iteracja `for (DbIndex index : awakened_indices_)` i `for (string_view key : wt.awakened_keys)` woła `NotifyWatchQueue` → `wi.key_ready_checker(...)`, który może wywołać `FindReadOnly`→`TryExpire`→`DelAtomic`→`bc->Awaken(...)`→`awakened_keys.insert(...)` (i `awakened_indices_.insert(...)`) na tym samym `DbWatchTable`/`BlockingController`. Rehash `absl::flat_hash_set` unieważnia iteratory, a `string_view key` (dla SSO wskazuje wnętrze slotu) staje się wiszący. Dodatkowo `awakened_keys.clear()` po pętli może zgubić nowe zdarzenie.
- **Trigger:** zablokowany `XREAD`/`XREADGROUP` na wygasłym kluczu-stream (watch queue `SUSPENDED`) + inny klucz w tym samym DB wybudzany przez `NotifyPendingAtomic` (np. `LPUSH` na listę blokowaną przez `BLPOP`).
- **Wpływ:** UB/crash lub uszkodzenie sterty; możliwe zgubione wybudzenie (deadlock klienta blokującego).
- **Weryfikacja:** kod `NotifyPendingAtomic`/`Awaken`/`DelAtomic`/`TryExpire` sprawdzony; nie zweryfikowano czy `KeyReadyChecker` w `stream_family.cc`/`list_family.cc` faktycznie robi lookup z `TryExpire` na wygasłym kluczu — stąd pewność średnia.
- **Fix:** zebrać snapshot kluczy/indeksów przed iteracją lub kolejkować nowe `Awaken` do lokalnego wektora i scalać po pętli; analogicznie chronić `awakened_indices_`.
- **Test:** test jednostkowy `BlockingController` z dwoma watch queues w jednym DB: w trakcie `NotifyPendingAtomic` checker wygasza stream (`DelAtomic`) i dodaje nowy awakened key; sprawdzić brak ASAN/UBSAN i poprawne wybudzenie obu klientów.

### M2-15 [P2, pewność wysoka] `EnableShard(sid)` ustawia `ACTIVE` na `shard_data_[0]` zamiast `shard_data_[sid]`
- **Plik:** `src/server/transaction.cc:1083-1088`; wywołanie `PrepareSingleSquash` (`transaction.cc:587-601`).
- **Przyczyna:** `shard_data_.resize(NeedsFullShardData() ? shard_set->size() : 1); shard_data_.front().local_mask |= ACTIVE;` — `front()` to shard 0 tylko w układzie jednokomórkowym; dla `NeedsFullShardData()==true` i `sid != 0` ustawia `ACTIVE` na złym shardzie.
- **Trigger:** single-shard `EVAL`/`EVALSHA` z kluczami na shardzie `sid != 0`.
- **Wpływ:** dziś głównie naruszenie niezmiennika (maskowane `unique_shard_cnt_ == 1`); przyszłe użycie `IterateShards` z `unique_shard_cnt_ > 1` wysłałoby hop na zły shard / DCHECK.
- **Fix:** `shard_data_[NeedsFullShardData() ? sid : 0].local_mask |= ACTIVE;`.
- **Test:** `Transaction::PrepareSingleSquash` z `sid = 1` (≥2 shardy) i asercja, że `shard_data_[0]` nie ma `ACTIVE`.

### M2-16 [P2, pewność wysoka] Lazy lock registration dla transakcji GLOBAL w `ScheduleInShard`
- **Plik:** `src/server/transaction.cc:1246-1260` (`ScheduleInShard`), `:653-660` (`RunInShard`), `:533` (`MultiSwitchCmd`).
- **Przyczyna:** gdy na shardzie trwa preemptowany callback transakcji globalnej (`running_tx_ != nullptr`), nowa transakcja w `ScheduleInShard` wykonuje `db_slice.Acquire(running->LockMode(), running->GetLockArgs(...))` i ustawia `KEYLOCK_ACQUIRED` bez sprawdzenia `running->IsGlobal()`. Dla GLOBAL `GetLockArgs` ma puste `fps`, więc brak realnych locków, ale flaga `KEYLOCK_ACQUIRED` zostaje na stałe (gałąź `IsGlobal()` w `RunInShard` jej nie czyści i nie robi `Release`).
- **Trigger:** preempcja callbacku globalnej transakcji (np. `FLUSHALL`/`SAVE` z tiered/journal backpressure) + równoległy dispatch transakcji kluczowej na tym shardzie.
- **Wpływ:** naruszenie niezmiennika; latentny wyciek locków, jeśli globalna transakcja kiedykolwiek będzie miała niepuste `kv_fp_` (dziś maskowane pustymi `fps`).
- **Fix:** w bloku `running != nullptr` pominąć `IsGlobal()`; dodać asercję.
- **Test:** test z preemptującym globalnym callbackiem i drugą transakcją na tym shardzie; asercja `KEYLOCK_ACQUIRED == 0` i pustych `trans_locks`.

### M2-17 [P2/OPT, pewność średnia] `MultiCommandSquasher::SquashedHopCb` prefetchuje z `GetDefaultNamespace()` zamiast `cntx_->ns`
- **Plik:** `src/server/multi_command_squasher.cc:233-236`.
- **Wpływ:** w non-default namespace prefetch czyta zły `PrimeTable` (lub `nullptr` — safe-check); regresja wydajności, nie poprawności.
- **Fix:** `cntx_->ns->GetDbSlice(es->shard_id()).GetDBTable(...)`.
- **Test:** pipeline/MULTI w non-default namespace; weryfikacja prefetchu właściwej tabeli.

### M2-18 [P2, pewność średnia] `CalculateEvictionBytes`: underflow/overflow w obliczeniach RSS eviction
- **Plik:** `src/server/engine_shard.cc:961-975`, `:1004-1028`.
- **Przyczyna:** `std::min(global_used_rss_memory - eviction_state_.acc_deleted_bytes_during_eviction * shards_count, limit)` — ochrona to tylko `LOG_IF(DFATAL)` (w release ERROR), więc przy `acc * shards_count > global_used_rss_memory` (wahania RSS/wyścig między shardami) wynik zawija się; `min(..., limit)` daje `limit` i shard wymusza dodatkową evicję o `threshold` w każdym heartbeacie. Możliwa też utrata precyzji/przepełnienie `limit * (1. - threshold)` (double→size_t).
- **Trigger:** `--enable_heartbeat_rss_eviction` przy RSS blisko limitu i serii dużych `SET`/evict na wielu shardach.
- **Wpływ:** nadmierna evicja/wahania rozmiaru danych, log „RSS eviction underflow"; nie uszkodzenie danych.
- **Fix:** jawnie obsłużyć underflow (`global > acc*shards ? global - acc*shards : 0`), użyć `__int128`/`uint64_t` dla iloczynu i arytmetyki całkowitej zamiast `double`.
- **Test:** test z wstrzykniętym `acc_deleted_bytes_during_eviction > global_rss / shards` — brak dodatkowego celu evicji, brak underflow.

### M2-19 [P2, pewność średnia] `DeleteExpiredStats::deleted_bytes` ma `uint32_t` — przepełnienie przy dużych wygasłych wartościach
- **Plik:** `src/server/db_slice.h:554-558`, akumulacja `src/server/db_slice.cc:1837` (`result.deleted_bytes += bytes;`), użycie `src/server/engine_shard.cc:885-911`.
- **Przyczyna:** suma rozmiarów usuwanych wartości w jednym `DeleteExpiredStep` może przekroczyć 4 GiB (np. ~1400 elementów × 4 MB) → zawinięcie; `eviction_goal -= min(eviction_goal, size_t(stats.deleted_bytes))` i `total_heartbeat_expired_bytes` są zaniżone, heartbeat nie obniża celu evicji mimo zwolnienia pamięci.
- **Trigger:** dużo wygasłych kluczy z wielomegabajtowymi wartościami i włączony heartbeat expiry/eviction przy `maxmemory`.
- **Wpływ:** niedoszacowanie zwolnionej pamięci → zbyt mała evicja / przekłamane statystyki.
- **Fix:** zmienić typ na `uint64_t`/`size_t`.
- **Test:** test `DeleteExpiredStep` z kluczami o łącznym rozmiarze >4 GiB lub test typu/akumulacji; asercja `deleted_bytes ==` suma.

### M2-20 [P2/design, pewność wysoka] Heartbeat expiry/eviction wstrzymany przez dowolny `running_tx_` lub `IsJournalAppendBlocked()`
- **Plik:** `src/server/engine_shard.cc:799-827`.
- **Przyczyna:** `Heartbeat()` robi wczesny `return` gdy `db_slice.IsJournalAppendBlocked() || !can_acquire_global_lock || running_tx_ != nullptr`; komentarz przyznaje, że „this stalls the heartbeat for as long as callbacks keep getting suspended". Długie preempcje (journal backpressure, tiered read, snapshot wait) lub ciągłe krótkie preempcje blokują ekspirację, evicję, `TrimTrackingTable` i `tiered_storage_->Heartbeat()` na shardzie.
- **Trigger:** obciążenie z zawieszonymi callbackami lub wysokie pipeline z preempcjami przy `maxmemory` i wygasających kluczach.
- **Wpływ:** rosnące zużycie pamięci → OOM/reject; brak usuwania wygasłych kluczy; potencjalnie DoS.
- **Fix:** zamiast pomijać cały heartbeat rejestrować locki zawieszonej transakcji (jak w `ScheduleInShard`) lub wykonywać ekspirację w bezpiecznym punkcie po conclude.
- **Test:** symulacja długo preemptującego callbacku i weryfikacja postępu expiry/eviction.

**Obszary agenta #7 nieprzejrzane do końca:** `db_slice.cc:1800-2508` (`DeleteExpiredStep`, `FreeMemWithEvictionStepAtomic`, `TrackKeys`/`TrimTrackingTable`, sampling) — do dalszego audytu.

---

## Addendum po deadline (agent #1 — core containers, wynik częściowy zgłoszony 20:39 UTC)

Agent #1 przeczytał w całości `src/core/dense_set.{h,cc}`, `src/core/qlist.cc`, wrappery `detail/listpack*` oraz `src/core/glob_matcher.cc` (pierwsze ~120 linii). Nie zdążył: `compact_object.*`, `small_string.*`, `sds_utils.*`, `string_map/set.*`, `oah_*`, `bptree*`, `sorted_map.*`, `score_map.*`, `ptr_vector.h`, `flatbuffers.h`, `extent_tree.*`, `dash*`. W przejrzanych fragmentach brak potwierdzonych P0/P1; dwa P2:

### M2-21 [P2 — latentny, obecnie nieosiągalny zdalnie] Null deref + underflow w `QList::Erase(long start, unsigned count)`
- **Plik:** `src/core/qlist.cc:1618-1639`.
- **Przyczyna:** brak walidacji `start` względem `count_`:
  ```cpp
  if (start >= 0 && extent > (count_ - start)) {
    extent = count_ - start;   // dla start > count_ wynik ujemny -> konwersja do unsigned = ogromne extent
  } else if (start < 0 && extent > (unsigned long)(-start)) {
    extent = -start;
  }
  Iterator it = GetIterator(start);  // dla start poisza count_ lub start < -count_ zwraca {}
  Node* node = it.current_;          // nullptr
  while (extent) { Node* next = node->next; ... }  // NULL deref
  ```
- **Trigger (obecnie):** brak — jedyny caller to `ListWrapper::Erase` (`src/server/list_family.cc:306-308`) z `OpTrim` (`list_family.cc:835-836`), który normalizuje zakresy tak, że `ltrim ∈ [0, llen]`, `rtrim ≤ llen - ltrim - 1`. Ryzyko: każdy przyszły caller/refaktor `OpTrim` natychmiast daje segfault.
- **Wpływ:** crash (segfault) / DCHECK w debug.
- **Pewność:** wysoka co do defektu; wysoka co do braku obecnej ścieżki (grep po `src/`).
- **Fix:** na wejściu: `if (start < 0) start += count_; if (start < 0 || start >= (long)count_) return false;`, liczyć `extent` w `uint64_t` po walidacji, dodać `if (!node) return false;`.
- **Test:** `src/core/qlist_test.cc`: `QList ql; ql.Push("a", HEAD); ql.Erase(5, 1); ql.Erase(-5, 1);` — brak crasha, lista niezmieniona.

### M2-22 [P2 — hardening] `DenseSet::Shrink` nie weryfikuje precondition `new_size >= size_`
- **Plik:** `src/core/dense_set.cc:427-443` (kontrakt w `dense_set.h:253-256`: „new_size must be >= current number of elements").
- **Przyczyna:** w kodzie są tylko `DCHECK` na power-of-two, `kMinSize` i `< entries_.size()`; brak `DCHECK_GE(new_size, size_)`. Dla `new_size < size_` `ShrinkBucket` wrzuca elementy do `new_bid` bezpośrednio w `entries_.begin() + new_bid`, tworząc nadmiarowe łańcuchy i łamiąc niezmienniki displacement/`FindEmptyAround`.
- **Trigger:** wymaga callera z `new_size < size_` — osiągalność niezweryfikowana w tej iteracji.
- **Wpływ:** potencjalna korupcja tablicy/łańcuchów przy błędnym użyciu API.
- **Pewność:** średnia (defekt kontraktu potwierdzony, osiągalność niezweryfikowana).
- **Fix:** `DCHECK_GE(new_size, size_);` + w release `if (new_size < size_) { Reserve(size_); return; }`.
- **Test:** `src/core/dense_set_test.cc` — `Shrink` poniżej liczby elementów.

Pozostałe przejrzane fragmenty (`DenseSet` TTL/probing/grow-shrink/iteratory/Scan, `QList` Push/Pop/Insert/Replace/SplitNode/kompresja LZF/ZSTD, `glob_matcher`) — bez potwierdzonych błędów.

---

## Addendum po deadline (agent #5 — list/set/hset + container_utils, wynik częściowy zgłoszony 20:43 UTC)

Agent #5 przeczytał cały `list_family.cc` i `container_utils.{cc,h}` oraz wybrane fragmenty `set_family.cc` (`SPOP`, `SRANDMEMBER`, `SINTER(CARD)`, `SDIFF`, `SUNION`). **`hset_family.cc` nie został przejrzany**; pełny `set_family.cc` (SMOVE/SINTERSTORE/SREM/SSCAN) — częściowo.

### M2-23 [P1] `LMPOP`/`BLMPOP` z `COUNT > 1` journaluje `LPOP key` bez liczby elementów — rozjazd master/replica i AOF
- **Plik:** `src/server/list_family.cc:616-619` (`OpPop`), wywołania `:1260` (`CmdLMPop`) i `:1298` (`CmdBLMPop`), rejestracja `:1553-1554` (`CO::NO_AUTOJOURNAL`).
- **Przyczyna:** przy `journal_rewrite=true` `OpPop` zawsze zapisuje `LPOP key`/`RPOP key` bez `count`:
  ```cpp
  if (op_args.shard->journal() && journal_rewrite) {
    string command = dir == ListDir::LEFT ? "LPOP" : "RPOP";
    RecordJournal(op_args, command, ArgSlice{key});
  }
  ```
  `CmdLMPop`/`CmdBLMPop` wołają `OpPop(..., pop_count, true, true)` z `pop_count` z zakresu `[1, UINT32_MAX]`; obie komendy są `NO_AUTOJOURNAL`, więc to jedyny zapis w journalu. `MoveTwoShards` woła `OpPop(..., 1, ...)` (OK), `PopGeneric` ma `journal_rewrite=false` (OK).
- **Trigger:** `RPUSH k a b c` → `LMPOP 1 k LEFT COUNT 3` (lub `BLMPOP 0 1 k LEFT COUNT 3`).
- **Wpływ:** master usuwa 3 elementy, replika/AOF odtwarza pojedyncze `LPOP k` → lista na replice ma o 2 elementy za dużo; dalsze operacje dają różne wyniki (cicha dywergencja danych master↔replica, błędne AOF).
- **Pewność:** wysoka (kod i flagi sprawdzone); nie odpalano testów replikacji (brak builda).
- **Fix:** dopisać `count` do journalowanego polecenia gdy `count > 1` (`LPOP key <count>`/`RPOP key <count>`), albo przenieść journaling do handlerów i logować oryginalne `LMPOP ... COUNT n`; `journal_rewrite` zostawić tylko dla `count == 1`.
- **Test:** w `tests/dragonfly/replication_test.py` (lub istniejącym teście LMPOP+journal): `LMPOP 1 k RIGHT COUNT 3` / `BLMPOP` i porównanie `LRANGE k 0 -1` na masterze i replice; analogicznie `debug reload`/AOF.

### M2-24 [P2] Indeksy/`count` w komendach list parsowane jako `int32_t` zamiast 64-bit
- **Plik:** `src/server/list_family.cc:1420` (`LINDEX`), `:1463` (`LTRIM`), `:1476` (`LRANGE`), `:1494` (`LREM`), `:1508` (`LSET`).
- **Przyczyna:** `parser.Next<..., int32_t, ...>()`, podczas gdy Redis przyjmuje 64-bitowe indeksy/count; np. `LRANGE k 0 3000000000` zwraca błąd parsowania zamiast wyniku.
- **Uwaga przy naprawie:** `OpRem` (`list_family.cc:769-772`) robi `if (count < 0) count = -count;` na `long` — po rozszerzeniu do `int64_t` negacja `INT64_MIN` byłaby UB; użyć `uint64_t`/`llabs` z obsługą `INT64_MIN`.
- **Wpływ:** niezgodność z Redis (błędne odpowiedzi), brak korupcji.
- **Fix:** parsować jako `int64_t` i bezpiecznie normalizować zakresy; testy graniczne `LRANGE k 0 4294967296`, `LREM k -9223372036854775808 x`, `LINDEX k 2147483648`.

### M2-25 [P2, niska osiągalność] `OpMoveSingleShard`: niezaznaczone `OpResult` po ponownym `FindMutable(src)`
- **Plik:** `src/server/list_family.cc:492-504`.
- **Przyczyna:** po `AddOrFind(dest)` kod robi `src_res = db_slice.FindMutable(op_args.db_cntx, src, OBJ_LIST);` i od razu `src_it = src_res->it;` bez sprawdzenia statusu. Gdy `FindMutable` zwróci błąd (np. eviction przy `maxmemory` usunie `src` lub klucz wygaśnie), `operator->` zwraca domyślnie skonstruowany `ItAndUpdater`, a dalsze `Launder`/`DelAtomic` operuje na niepoprawnym iteratorze.
- **Trigger:** `LMOVE src dst LEFT RIGHT` w warunkach OOM/eviction (trudny do deterministycznego odtworzenia).
- **Fix:** sprawdzić status `FindMutable` (`RETURN_ON_BAD_STATUS`) i obsłużyć `KEY_NOTFOUND`.
- **Test:** test z `--maxmemory` wymuszającym eviction w trakcie `LMOVE` lub mock `DbSlice`.

**Ustalenia odrzucone po weryfikacji maszyny 2:** zgłoszony przez agenta #5 brak `post_updater.Run()` w `OpMoveSingleShard`/`OpSet` **nie jest błędem** — `DbSlice::AutoUpdater::~AutoUpdater()` (`src/server/db_slice.cc:616-618`) wywołuje `Run()` automatycznie (sprawdzone). Podobnie `CmdLPos` na `KEY_NOTFOUND` polega na domyślnie pustym `std::vector` w `OpResult` — działa poprawnie, jedynie ryzyko utrzymaniowe.

Sprawdzone bez zastrzeżeń: `container_utils` (`IterateList`/`IterateSortedSet`/`IterateSet`/`IterateMap`, `FindFirstNonEmpty`, `RunCbOnFirstNonEmptyBlocking`, `BPopPusher`), `ListPack::Pop/Push/At/Pos/Find/Remove`, `OpTrim`, `OpRange`, `OpPop` (klampowanie count), `SPOP`/`SRANDMEMBER` (fragmenty).

---

## Addendum po deadline (agenci #4 i #6 — string/bitops/memory oraz zset/stream/geo; wyniki częściowe, 20:48 UTC)

**Finalny status pokrycia:** wszyscy 7 agentów zwrócili wyniki (częściowe); obszary nieprzejrzane oznaczono poniżej. `hset_family.cc`, `stream_family.cc`, `geo_family.cc`, `score_map.cc`, część `sorted_map.cc`, `compact_object.*`, `string_map/set.*`, `oah_*`, `bptree*`, `dash*` oraz `db_slice.cc:1800-2508` pozostają do kolejnej iteracji.

### M2-26 [P1/P2] `BITFIELD ... OVERFLOW FAIL`: brak `nil` w odpowiedzi + tworzenie/mutacja klucza mimo FAIL
- **Plik:** `src/server/bitops_family.cc:802-804` (`Set::ApplyTo`), `:871-873` (`IncrBy::ApplyTo`), `:904-907` (visitor ustawia `should_commit_ = true` przed `ApplyTo`), `:951-984` (`StateExecutor::Execute`), `:798-800`/`:866-868` (`bytes.resize` przed `HandleOverflow`).
- **Przyczyna:** `ApplyTo` zwraca `{}` (nullopt) przy `Policy::FAIL`, a `Execute` robi `if (res) results.push_back(*res);` — nieudane podpole jest pomijane w odpowiedzi zamiast `nil`. `should_commit_` jest ustawiane przed sprawdzeniem overflow, a `bytes.resize(last_byte_offset + 1, 0)` wykonuje się przed `HandleOverflow`, więc klucz jest tworzony/rozszerzany i commitowany mimo FAIL.
- **Trigger:** `BITFIELD k OVERFLOW FAIL SET u8 0 300` → pusta tablica zamiast `[nil]` i powstaje `k = "\x00"`. `BITFIELD k SET i8 0 5 OVERFLOW FAIL SET i8 0 500` → `[5]` zamiast `[5, nil]`.
- **Wpływ:** niezgodność protokołu (klienci indeksują wyniki podpole po podpolu), fałszywe tworzenie/modyfikacja kluczy (auto-journal `CO::JOURNALED`).
- **Pewność:** wysoka (testy w `bitops_family_test.cc` nie pokrywają `OVERFLOW FAIL`).
- **Fix:** ustawiać `should_commit_` dopiero po sukcesie; rozróżniać „brak wyniku" od FAIL (pushować `nullopt` dla FAIL); przenieść resize po `HandleOverflow`.
- **Test:** `bitops_family_test.cc`: `BITFIELD k OVERFLOW FAIL SET u8 0 300` → `[nil]`, `EXISTS k == 0`; `... INCRBY u8 0 300` → `[nil]`, brak klucza; mieszanka z `GET`.

### M2-27 [P2] `BITFIELD OVERFLOW SAT`: ujemny `SET` na typie unsigned nasyca do max zamiast 0
- **Plik:** `src/server/bitops_family.cc:638-663` (`Overflow::UIntOverflow`), `:833-840` (`Set::HandleOverflow` z `incr=0`).
- **Przyczyna:** `bool underflow = incr < 0 && incr < -*value;` — dla `SET` `incr == 0`, więc `underflow` zawsze `false`; ujemna wartość daje `result = uint64_t(set_value_) > max` → SAT ustawia `max`.
- **Trigger:** `BITFIELD k OVERFLOW SAT SET u8 0 -1` → 255; Redis → 0.
- **Pewność:** wysoka co do kodu; semantyka Redis (`newval = i64 > 0 ? unsigned_max : 0`) do potwierdzenia testem.
- **Fix:** dla `incr == 0` wykrywać underflow po `*value < 0` (lub `set_value_ < 0` w `Set::HandleOverflow`).
- **Test:** `bitops_family_test.cc`: `SAT SET u8 0 -1` → 0; `SET u8 0 300` → 255; `INCRBY u8 0 -1` → 0.

### M2-28 [P1/P2] `BITOP`: TTL klucza docelowego rozjechany master/replika i niezgodny z Redis
- **Plik:** `src/server/bitops_family.cc:1243-1264` (`store_cb`), `:341-359` (`ElementAccess::Commit`), `:1462-1464` (rejestracja `CO::NO_AUTOJOURNAL`), `src/server/db_slice.cc:1416-1421` (`PrepareOverwrite` nie usuwa expire).
- **Przyczyna:** `Commit` robi `PrepareOverwrite` + `SetString` na istniejącym wpisie bez `RemoveExpire` — TTL zostaje w pamięci mastera. Journal (bo `NO_AUTOJOURNAL`) wysyła `SET dest_key op_result` bez `KEEPTTL`/`PXAT`, więc replika/AOF usuwa TTL. Redis przy nadpisaniu przez BITOP czyści TTL (`setKey`), więc master też różni się od Redis.
- **Trigger:** `SET dest v EX 100; SET src v; BITOP OR dest src` → master: `TTL dest > 0`; replika: `TTL dest == -1`. Także nadpisanie klucza złego typu z TTL (`LPUSH l x; EXPIRE l 100; BITOP OR l src`).
- **Wpływ:** replikacja/TTL divergence, niezgodność z Redis.
- **Pewność:** wysoka dla ścieżki master/replika (kod i flagi zweryfikowane); średnia co do dokładnej semantyki Redis (do potwierdzenia testem).
- **Fix:** w `Commit` (dla BITOP) wywołać `RemoveExpire` przed `SetString` lub journalować z explicytnym `PXAT`/`KEEPTTL`; uzgodnić z Redis.
- **Test:** `bitops_family_test.cc`: `SET dest v EX 100; BITOP OR dest src` → `TTL dest == -1` na masterze i po replayu; nadpisanie listy z TTL.

### M2-29 [P2 — do weryfikacji] `BITFIELD`/`BITFIELD_RO`: podwójne `Find` i `AddOrFind` w ścieżce read-only
- **Plik:** `src/server/bitops_family.cc:951-984` (`StateExecutor::Execute`: `Exists()` → `Find(false)` → `Value()` → ponowny `Find(false)` nadpisujący `updater_`), `:304-325`.
- **Przyczyna:** `ElementAccess::Find` przypisuje nowy `ItAndUpdater` bez `Run()`/`Cancel()` poprzedniego; `~AutoUpdater` co prawda wywoła `Run()`, ale `BITFIELD_RO` (READONLY) i tak może przechodzić przez `Find(false)`/`AddOrFind`. Nie potwierdzono skutku (niska pewność).
- **Fix:** w ścieżce read-only używać `FindReadOnly`; uniknąć drugiego `Find`.
- **Test:** test księgowania pamięci/statystyk po `BITFIELD_RO` i `BITFIELD` z wieloma podkomendami.

**Odrzucone po weryfikacji (agent #4):** `MSET`/`MSETNX` z nieparzystą liczbą argumentów **nie jest podatne** — `CommandId::Validate` sprawdza `tail_args.size() % interleave_step_` (`src/server/command_registry.cc:321-323`) i zwraca `wrong number of arguments`; pokrywa to istniejący test `StringFamilyTest.MSetNxOddArgs` (`src/server/string_family_test.cc:1147-1154`).

**Zweryfikowane bez znalezisk w string/bitops/memory:** `OpGetRange`, `CmdSetRange` (limit `kMaxStrLen`), `OpIncrBy` (guardy overflow), `CL.THROTTLE`, `ParseSetParams`/`CmdGetEx`, zakresy `BITFIELD`/`BITCOUNT`/`BITPOS`, `memory_cmd.cc` (`ARENA` waliduje `tid`, `Usage` przez `AwaitBrief` na właściwym shardzie).

### M2-30 [P2 — edge case] `IntervalVisitor::ActionRange`: wrap `uint32` przy `LIMIT` z dużym offsetem
- **Plik:** `src/server/zset_family.cc:492-509` (linie 497-498: `start += params_.offset; end = min<size_t>(size_t(start) + params_.limit - 1, end); if (start > end) return;`).
- **Przyczyna:** `start`/`offset` są 32-bit `unsigned`; przy `start + offset >= 2^32` następuje wrap → `start > end` fałszywe i zwracane elementy od początku zamiast pustej tablicy. Praktycznie wymaga zsetu z >2^31 elementami (P2).
- **Fix:** liczyć w `uint64_t`/`size_t`; test jednostkowy `IntervalVisitor` z `start=UINT32_MAX-1, offset=10` lub `ZRANGE key 0 100 LIMIT <duże> 10` → pusta tablica.

### M2-31 [P2 — do weryfikacji, niska pewność] `ZMPopGeneric` blocking: deref `*key_to_pop` po wybudzeniu
- **Plik:** `src/server/zset_family.cc:2574-2588`.
- **Przyczyna:** po `WaitOnWatch(...) == OK` w `cb` ustawiane jest `key_to_pop = *wake_key` tylko gdy `GetWakeKey(...)` ma wartość; w release `DCHECK(key_to_pop.has_value())` znika i `ZPopMinMaxInternal(*key_to_pop, ...)` może dereferencjonować pusty `optional` (np. wybudzenie przez wygaśnięcie/inny klucz/wyścig z `UNBLOCKED`). Nie zweryfikowano kontraktu `WaitOnWatch`/`GetWakeKey` — wymaga potwierdzenia.
- **Fix:** `if (!key_to_pop) { SendNullArray(); return; }` po `Execute`.
- **Test:** C++ test `BZMPOP` z równoległym `ZADD` wielu kluczy na różnych shardach / wybudzenie przez `DEL`, oraz python test.

**Zset zweryfikowane bez znalezisk P0/P1:** `CmdZRandMember` (limit `kMaxRandCount` chroni przed `abs(INT_MIN)`), `ZRANGESTORE` na brakującym źródle (`OpResult::v_{}` default — bezpieczne, wynik zgodny z Redis), `ZUNIONSTORE`/`ZDIFFSTORE` z dest jako źródłem, `PopListPack`, `IntervalVisitor::operator()(IndexInterval)` (ujemne/`INT64_MIN` bezpiecznie clampowane), `SortedMap::AddElem`, `ZBooleanOperation`/`ZINTERCARD`, `CmdZAdd` (walidacje NX/XX/GT/LT/INCR). `ZDIFF` odrzucający `SET` jest jawnie testowany (`zset_family_test.cc:1446-1451`) — świadoma różnica, nie bug. **Nie przejrzano:** `stream_family.cc`, `geo_family.cc`, `score_map.cc`, pozostała część `sorted_map.cc`.
