@GEMINI.md

## Zasady (repo publiczne)

To repo jest **publiczne**. Leży w nim wyłącznie zaszyfrowany panel `ivellios-panel-v3.enc` i
pliki zasad. Źródło panelu, testy, procedura wdrożenia i zespół agentów są w prywatnym repo
`home-assistant-bibice` (`CLAUDE.md` i `GEMINI.md` tam, sekcje „Panel Ivellios v3” i
„Panel: polecenia Darka”). Pracuj z tamtego repo; tu tylko kopiujesz gotowy `.enc`.

- **Wydanie panelu** to commit z samym `ivellios-panel-v3.enc` i push prosto na `main` (w wątku w
  chmurze na gałąź tego wątku). Tylko po jednym „OK” Darka na całe wdrożenie; kiedy jest nim samo
  polecenie „wdróż panel”, mówi `GEMINI.md` repo `home-assistant-bibice`. Przed pushem uruchom
  opisaną tam kontrolę: jeden commit ponad `origin/main` (w wątku w chmurze: jeden niewypchnięty),
  w nim tylko `.enc` z nagłówkiem `IVP1`, opis bez danych domu.
  Cokolwiek innego: nie pushuj i powiedz Darkowi. Hook strażnika pyta przy pushu o zgodę; push
  `main` doklejony do innych poleceń blokuje.
- **Każda inna zmiana** (README, GEMINI.md, CLAUDE.md, `.claude/`, `.github/`) idzie przez
  gałąź i PR, a scala ją Darek. Kontrola przed pushem gałęzi (push jest od razu publiczny): role
  `audytor` i `audytor-bezpieczenstwa` z repo `home-assistant-bibice`, a przy zmianie hooka, ustawień
  albo CI także `straznik-weryfikacji` (tabela „Który agent i skill” w `CLAUDE.md` tamtego repo).
- **Nigdy** nie dodawaj tu jawnego `.js`, `.map`, źródeł, zrzutów, plików `.b64` (rzut domu),
  tokenów, adresów ani nazw domowników. CI (`.github/workflows/tylko-enc.yml`) zaczerwieni się,
  gdy w repo pojawi się inny plik albo `.enc` nie będzie zaszyfrowany (nagłówek `IVP1`). Czerwony
  znaczek po wydaniu = natychmiast powiedz Darkowi. Blokada działa dla każdej gałęzi i tagu, bo
  push na dowolną gałąź jest od razu publiczny; testy hooka są w osobnym jobie `straz`.
- Nie czytaj i nie generuj klucza panelu (`.ivellios_panel_key.json` jest tylko na HA).

## Hook strażnika

`.claude/hooks/straz.py`, `test_straz.py` i `.claude/settings.json` to **kopia** plików z repo
`home-assistant-bibice`. Zmieniaj je tam (PR z testami), a tu kopiuj bez zmian; CI tego repo
uruchamia te same testy. Hook blokuje sekrety i polecenia niszczące, a pyta Darka o push,
scalenie PR, narzędzia HA poza odczytem i zmianę zasad agentów. Nie sprawdza treści
zapisywanych plików (np. nowy `panel.js`): to łapie dopiero CI, więc przed każdym commitem
patrz w `git status`.
