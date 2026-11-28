@GEMINI.md

## Zasady (repo publiczne)

To repo jest **publiczne**. Leży w nim wyłącznie zaszyfrowany panel `ivellios-panel-v3.enc` i
pliki zasad. Źródło panelu, testy, procedura wdrożenia i zespół agentów są w prywatnym repo
`home-assistant-bibice` (`CLAUDE.md` i `GEMINI.md` tam, sekcje „Panel Ivellios v3” i
„Panel: polecenia Darka”). Pracuj z tamtego repo; tu tylko kopiujesz gotowy `.enc`.

- **Wydanie panelu** to commit z samym `ivellios-panel-v3.enc` i push prosto na `main`. Tylko na
  polecenie Darka („wdróż panel”) i po jego „OK” dla `git status` oraz `git show --stat HEAD`
  (ma być jeden plik `.enc`). Hook strażnika pyta wtedy o zgodę; push `main` doklejony do
  innych poleceń blokuje.
- **Każda inna zmiana** (README, GEMINI.md, CLAUDE.md, `.claude/`, `.github/`) idzie przez
  gałąź i PR, a scala ją Darek. Recenzja: `agy` przez `hc`, a przy zmianie hooka, ustawień albo
  CI także Copilot (polecenia w `CLAUDE.md` repo `home-assistant-bibice`, „Praca zespołowa”;
  `--cwd` na to repo, raporty w `ha-review/<zadanie>/`).
- **Nigdy** nie dodawaj tu jawnego `.js`, `.map`, źródeł, zrzutów, plików `.b64` (rzut domu),
  tokenów, adresów ani nazw domowników. CI (`.github/workflows/tylko-enc.yml`) zaczerwieni się,
  gdy w repo pojawi się inny plik albo `.enc` nie będzie zaszyfrowany (nagłówek `IVP1`). Czerwony
  znaczek po wydaniu = natychmiast powiedz Darkowi.
- Nie czytaj i nie generuj klucza panelu (`.ivellios_panel_key.json` jest tylko na HA).

## Hook strażnika

`.claude/hooks/straz.py`, `test_straz.py` i `.claude/settings.json` to **kopia** plików z repo
`home-assistant-bibice`. Zmieniaj je tam (PR z testami), a tu kopiuj bez zmian; CI tego repo
uruchamia te same testy. Hook blokuje sekrety i polecenia niszczące, a pyta Darka o push,
scalenie PR, narzędzia HA poza odczytem i zmianę zasad agentów.
