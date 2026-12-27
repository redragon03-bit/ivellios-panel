#!/usr/bin/env python3
"""Strażnik agentów w repo home-assistant-bibice (hook PreToolUse Claude Code i GitHub
Copilot CLI). Wzór: .claude/hooks/straz.py w repo Przepisy.

Copilot czyta ten sam hook z .claude/settings.json, ale jego narzędzia mają inne nazwy
i pola (powershell/command, view/path, apply_patch z tekstem łatki). Te same reguły
stosujemy do obu: polecenia powłoki i ścieżki plików są wyciągane z obu formatów.

Dostaje na stdin JSON z nazwą narzędzia i jego argumentami. Odpowiada:
- deny  - polecenie niszczące albo dostęp do sekretów (secrets.yaml, .env, klucz panelu,
          tokeny), klucz API w argumentach dowolnego narzędzia; agent musi zapytać Darka,
- ask   - krok wymagający zgody Darka (Claude Code pyta człowieka): każda zmiana w live HA
          (zapis, usługa, restart, exec_command), push, scalenie PR, wydanie panelu,
          zmiana hooków, ustawień, ról agentów i decyzji (ADR), odczyt dodatków HA (ich opcje to hasła),
          zapis w publicznym ivellios-panel czegokolwiek poza ivellios-panel-v3.enc,
          wartość wyglądająca na hasło przy nazwie opcji,
- nic   - zwykła praca, przepuszczamy.

Wzorce tekstowe chronią przed pomyłką, nie przed celowym obejściem.
"""

import json
import posixpath
import re
import sys
import urllib.parse

# --- Sekrety ---------------------------------------------------------------------------
# Nazwy plików z sekretami, także jako maska wyszukiwania (*.env, secrets*). Wyjątek:
# przykłady (.env.example, secrets.example.yaml).
SEKRET_NAZWA = (
    r"(secrets?[\w.*?-]*\.ya?ml"  # secrets.yaml (HA), secrets.local.yaml, secrets_x.yaml, secrets*.yaml
    r"|\.env(\.[\w-]+)*"  # .env, .env.local
    r"|\.?ivellios_panel_key[\w.-]*"  # klucz prywatny panelu (tylko na HA)
    r"|[\w.-]*\.(pem|key|p12|pfx)"  # klucze i certyfikaty
    r"|id_(rsa|ed25519|ecdsa)[\w.-]*"
    r"|[\w.-]*(token|credential)s?[\w.-]*\.(json|ya?ml|txt)"
    r"|auth(_provider\.homeassistant)?"  # .storage/auth: konta i tokeny HA
    r"|core\.config_entries|cloud|application_credentials"  # .storage: hasła i tokeny integracji
    r")"
)
PRZYKLAD = r"(\.example|\.sample|\.template)"
# Nazwy, które są sekretem tylko w katalogu .storage HA
NAZWA_STORAGE = re.compile(r"(auth|core\.config_entries$|cloud$|application_credentials$)")
# Plik sekretu jako ostatni człon ścieżki (dla narzędzi plikowych)
PLIK_SEKRET = re.compile(r"(^|[/:])[*?]*" + SEKRET_NAZWA + r"[*?]*$", re.IGNORECASE)
PLIK_PRZYKLAD = re.compile(PRZYKLAD + r"[^/]*$", re.IGNORECASE)
# Nazwa sekretu w tekście polecenia albo argumentów narzędzia HA. Plik auth z .storage
# liczymy tylko z katalogiem, żeby nie łapać zwykłego słowa „auth”.
TEKST_SEKRET = re.compile(
    r"(?<![\w-])(secrets?[\w.-]*\.ya?ml|\.env(\.[\w-]+)*|\.?ivellios_panel_key[\w.-]*"
    r"|id_(rsa|ed25519|ecdsa)[\w.-]*|[\w.-]*\.(pem|p12|pfx)\b"
    # .key tylko jako nazwa pliku: server.key, a nie obj.key) ani jq '.key'
    r"|[\w-][\w.-]*\.key(?=$|[\s\"'/\\;|&>])(?!\.(example|sample|template))"
    r"|[\w.-]*(token|credential)s?[\w.-]*\.(json|ya?ml|txt)"
    r"|\.storage[/\\]+(auth\w*|core\.config_entries|cloud|application_credentials))"
    r"(?!\w)",
    re.IGNORECASE,
)
# Przykład w dowolnym miejscu nazwy: .env.example, secrets.example.yaml
TEKST_PRZYKLAD = re.compile(PRZYKLAD + r"[\w.-]*$", re.IGNORECASE)


def tekst_ma_sekret(tekst):
    """Czy tekst wymienia plik z sekretami (przykłady typu .env.example się nie liczą).
    Sprawdzamy też postać po zdekodowaniu URL: exec_command w HA dostaje %2F zamiast /."""
    warianty = {tekst, urllib.parse.unquote(tekst), urllib.parse.unquote(urllib.parse.unquote(tekst))}
    return any(
        not TEKST_PRZYKLAD.search(m.group(0))
        for t in warianty
        for m in TEKST_SEKRET.finditer(t)
    )


# --- Klucze i hasła w treści -----------------------------------------------------------
# Opcje dodatków HA (np. Przepisy) zawierają klucze API i hasło aplikacji jawnym tekstem.
# Darek nie chce ich zmieniać, więc pilnujemy, żeby żaden agent ich nigdzie nie wysłał:
# w poleceniu, w zapisanym pliku, w komentarzu na GitHubie, w artefakcie, w wiadomości.
# - klucz o znanym formacie dostawcy: blokada,
# - wartość przy nazwie typu password / api_key / token / secret (długa, z cyframi i
#   literami): pytanie, bo podobnie wyglądają dane testowe.
# Nie łapiemy klucza rozbitego na części ani zakodowanego base64 - to ograniczenie.
# Uwaga: w tym pliku i w testach nie może być niczego, co pasuje do tych wzorców, bo hook
# zablokowałby własną edycję (stąd rozbite napisy niżej i klucze składane w testach).
KLUCZ_API = re.compile(
    r"(AIza[0-9A-Za-z_-]{30,}"  # Google API
    r"|AQ\.[0-9A-Za-z_-]{30,}"  # Google (Gemini), nowy format
    r"|gsk_[0-9A-Za-z]{30,}"  # Groq
    r"|mstrl_[0-9A-Za-z_-]{20,}"  # Mistral
    r"|sk-ant-[0-9A-Za-z_-]{20,}"  # Anthropic
    r"|sk-(proj|svcacct|admin)-[0-9A-Za-z_-]{20,}|(?<![\w-])sk-[0-9A-Za-z]{40,}"  # OpenAI
    r"|xai-[0-9A-Za-z]{30,}"  # xAI
    r"|gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}"  # GitHub
    r"|tskey-[a-z]+-[0-9A-Za-z-]{10,}"  # Tailscale
    r"|AKIA[0-9A-Z]{16}"  # AWS
    r"|-----BEGIN [A-Z ]*PRIV" r"ATE KEY-----"  # klucz prywatny PEM
    r"|eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"  # JWT (token HA)
    r")"
)
# nazwa opcji z sekretem, potem : albo =, potem wartość bez kropek i nawiasów (to kod),
# co najmniej 8 znaków, z cyfrą i literą, i nie nazwa zmiennej typu APP_PASSWORD
SEKRET_PO_NAZWIE = re.compile(
    r"(?i:(pass" r"word|passwd|api_?key|secret|token|auth_?key|haslo|hasło)[\w-]*)"
    r"[\"']?[ \t]*[:=][ \t]*[\"']?"
    r"(?!(?-i:[A-Z][A-Z0-9]*_[A-Z0-9_]*)(?![^\s\"',;})\]]))"
    r"(?=[^\s\"',;})\]]*\d)(?=[^\s\"',;})\]]*[A-Za-z])"
    r"[^\s\"',;})\].(\[]{8,}(?![.(\[])"
)
# Pola, które niczego nie wysyłają: stary tekst w Edit Claude'a i edit Copilota (żeby dało
# się usunąć wyciek)
POLA_BEZ_WYSYLKI = {"old_string", "old_str"}


def _dekoduj(t):
    """Tekst po zdjęciu kodowania URL (także wielokrotnego) i ucieczek \\" oraz \\'."""
    for _ in range(4):
        n = urllib.parse.unquote_plus(t).replace('\\"', '"').replace("\\'", "'")
        if n == t:
            break
        t = n
    return t


def napisy(wejscie):
    """Wszystkie napisy z argumentów narzędzia (także zagnieżdżone, z kluczami słowników
    i ich parami klucz: wartość), w postaci oryginalnej i zdekodowanej."""
    wynik = []
    stos = [wejscie]
    while stos:
        x = stos.pop()
        if isinstance(x, str):
            wynik += [x, _dekoduj(x)]
        elif isinstance(x, dict):
            x = {k: v for k, v in x.items() if k not in POLA_BEZ_WYSYLKI}
            # para klucz: wartość, np. opcja dodatku przekazana jako słownik
            wynik += [f'"{k}": "{v}"' for k, v in x.items() if isinstance(v, str) and len(v) < 2000]
            stos += [str(k) for k in x] + list(x.values())
        elif isinstance(x, (list, tuple)):
            stos += list(x)
    return wynik


def wysyla_sekret(wejscie):
    """(decyzja, rodzaj) albo None."""
    teksty = napisy(wejscie)
    for t in teksty:
        if KLUCZ_API.search(t):
            return "deny", "klucz API albo token"
    for t in teksty:
        if SEKRET_PO_NAZWIE.search(t):
            return "ask", "coś, co wygląda na hasło albo klucz przy nazwie opcji"
    return None


# --- Powłoka ---------------------------------------------------------------------------
# `git push` jako podpolecenie, także z przełącznikami gita przed nim
# (git -C <ścieżka> -c "<opcja>" --no-pager push). Słowo „push” w opisie commita
# (git commit -m "push ...") to argument innego podpolecenia, więc się nie liczy.
_ARG = r"""("[^"]*"|'[^']*'|\S+)"""
# git albo git.exe z przełącznikami przed podpoleceniem (-C x, -c x, --git-dir x, --opcja=x)
GIT = (
    r"\bgit(\.exe)?(\s+(-[Cc]\s+" + _ARG
    + r"|--(git-dir|work-tree|namespace|exec-path|config-env)\s+" + _ARG
    + r"|--?[\w-]+(=" + _ARG + r")?))*\s+[\"']?"
)
GIT_PUSH = GIT + r"push\b"
PUSH_NA_MAIN = GIT_PUSH + r"[^|;&\n]*(\s|:)\+?(refs/heads/)?main(?![\w./-])"
# Repo publiczne z zaszyfrowanym panelem: wydanie to push pliku .enc prosto na main
PANEL_SCIEZKA = r"""["']?[^\s"';&|]*ivellios-panel[/\\]?["']?"""
CD_PANEL = re.compile(r"(cd|Set-Location|sl|pushd)\s+" + PANEL_SCIEZKA, re.IGNORECASE)
# -C (katalog repo) wielką literą; małe -c to opcja gita (np. credential.helper z GEMINI.md)
C_PANEL = re.compile(r"\s-C\s+(?i:" + PANEL_SCIEZKA + r")\s")
C_INNY = re.compile(r"\s-C\s+\S")
CWD_PANEL = re.compile(r"(^|/)ivellios-panel(/|$)", re.IGNORECASE)

# Początek polecenia: początek tekstu, po separatorze albo po cmd /c, bash -c "
POCZATEK_POLECENIA = r"(^|[|;&(\n]|\bcmd(\.exe)?\s+/c|\b(ba)?sh\s+-c)\s*[\"']?\s*"

# Polecenia, których agent nigdy nie uruchamia sam
ZAKAZANE_BASH = [
    # przełącznik także po ścieżce (rm katalog -rf)
    (
        r"\brm\b[^|;&\n]*\s(-(?=[a-zA-Z]{1,3}(?![\w-]))[a-zA-Z]*[rR]|-rec\w*|--recursive\b)",
        "rm -r usuwa całe katalogi bez kosza",
    ),
    (
        GIT_PUSH + r"[^|;&\n]*(--force\b|--force-with-lease\b|\s-[a-zA-Z]*f[a-zA-Z]*\b|\s\+\S)",
        "force push nadpisuje historię",
    ),
    (GIT + r"reset\s+--hard\b", "reset --hard kasuje niezapisaną pracę"),
    (GIT + r"clean\b[^|;&\n]*(\s-[a-zA-Z]*f|--force\b)", "git clean -f usuwa pliki"),
    # -D wielką literą; -d (usuwa tylko scalone) przepuszczamy
    (GIT + r"branch\s+((?-i:-D)\b|.*--delete\s+--force\b|.*--force\s+--delete\b)",
     "usuwanie gałęzi bez sprawdzenia scalenia"),
    (GIT + r"worktree\s+remove\b[^|;&\n]*--force", "usuwanie worktree z niezapisaną pracą"),
    (r"--no-verify\b", "pomijanie kontroli gita"),
    # env z samymi przełącznikami (env -0) wypisuje wszystko; env X=1 polecenie przepuszczamy
    (
        POCZATEK_POLECENIA + r"(printenv\b|env(\s+(-u\s+\S+|--unset[=\s]\S+|-C\s+\S+|-[\w-]+))*"
        r"\s*($|[|;&\"']|\d?>))",
        "wypisywanie zmiennych środowiska (sekrety)",
    ),
    (POCZATEK_POLECENIA + r"set\s*($|[|;&\"']|\d?>)", "wypisywanie zmiennych środowiska (sekrety)"),
    (
        r"\bos\.environ\s*($|[),;:}\]\n])|\*\*os\.environ\b|os\.environ\.(items|keys|values|copy)\b"
        r"|\bfrom\s+os\s+import\s+[^\n;]*\benviron\b|\.\.\.process\.env\b"
        r"|\bprocess\.env\s*($|[),;}\]`\n])",
        "wypisywanie zmiennych środowiska (sekrety)",
    ),
    # pojedyncza zmienna z sekretem wypisana na ekran (sam kod z os.environ.get przepuszczamy)
    (
        r"\b(print|console\.log)\s*\([^)\n]*"
        r"(os\.environ(\.get\(|\[)|os\.getenv\(|process\.env(\.|\[))\s*[\"']?\w*"
        r"(token|key|secret|pass|auth|cred)",
        "odczyt zmiennej środowiska z sekretem",
    ),
    (
        r"\b(Get-ChildItem|gci|dir|ls|Get-Item|gi|Get-Content|gc)\b[^|;&]*\benv:",
        "wypisywanie zmiennych środowiska (sekrety)",
    ),
    (
        r"\$\{?env:\w*(token|key|secret|pass|auth|cred)|GetEnvironmentVariables?\b",
        "odczyt zmiennej środowiska z sekretem",
    ),
    (
        r"\b(Remove-Item|ri|rd|rmdir|del|erase)\b[^|;&\n]*\s-r(e(c(u(r(s(e)?)?)?)?)?)?\b",
        "rm -r usuwa całe katalogi bez kosza",
    ),
    (r"\b(rd|rmdir|del|erase)\b[^|;&\n]*/s\b", "rd /s i del /s usuwają całe katalogi"),
]

# Ścieżki zasad agentów w poleceniu (całe .claude też się liczy)
ZASADY_AGENTOW = (
    r"(\.claude([/\\]+(hooks|agents|skills|settings|commands|rules|agy-[\w.-]*\.json)"
    r"|(?=[\"'\s]|$))"
    r"|\b(CLAUDE|GEMINI)\.md\b|\.git[/\\]+(config|hooks|worktrees[/\\]+[^/\\\s]+[/\\]+config)\b"
    r"|\.github[/\\]+(workflows|hooks|context|copilot-instructions\.md)\b|\.gemini[/\\]"
    r"|\bdocs[/\\]+adr(?![\w-])|\bagent-permissions\.txt\b)"
)
# Interpreter z kodem w poleceniu: python -c / -Ic, python - << EOF, node -e / -p / --eval
INTERPRETER = (
    r"\b(python3?|py|node|perl)(\.exe)?\b[^|&\n]*"
    r"(\s-[a-zA-Z]*[cep]\b|\s--eval\b|\s-\s*<<)"
)
# Zapis z kodu interpretera (odczyt, np. json.load(open(...)), przepuszczamy)
ZAPIS_W_KODZIE = (
    r"(write|open\([^)]*[\"'][wax+]|copy|move|rename|replace\(|unlink|remove|rmtree|rmSync"
    r"|mkdir|symlink|spew|print\s*\{)"
)

# Polecenia, które zawsze wymagają zgody Darka (Claude Code pyta człowieka)
PYTAJ_BASH = [
    (GIT_PUSH, "push wysyła zmiany do GitHuba"),
    (r"\bgh\b[^|;&\n]*\spr\s+merge\b", "scalenie PR"),
    # Wywołanie API może mieć zapytanie GraphQL w kilku liniach, więc tu nowa linia nie kończy
    (r"\bgh\b[^|;&]*\sapi\b[^|;&]*(/merges?\b|mergePullRequest|AutoMerge)", "scalenie PR przez API"),
    (r"\bivellios_panel_tool\.py\b[^|;&\n]*\bkeygen\b", "nowy klucz panelu (stary .enc przestanie działać)"),
    # Zapis do hooków, ustawień i ról agentów (albo całego .claude): polecenie zapisujące
    # przed ścieżką.
    (
        r"((?<![<=-])>|\btee\b|\bcp\b|\bmv\b|\bln\b|\brm\b|\bsed\b[^|;&\n]*\s-i|\bperl\b[^|;&\n]*\s-i|"
        r"\bSet-Content\b|\bAdd-Content\b|\bOut-File\b|\bCopy-Item\b|\bMove-Item\b|"
        r"\bRename-Item\b|\bNew-Item\b|\bRemove-Item\b|\bdel\b|\bcopy\b|\bcpi\b|\bmove\b|\bmi\b|"
        r"\bren\b|\brni\b|\bni\b|\bsc\b|\bac\b|\bpatch\b|\btar\b|\bunzip\b|"
        r"\bgit(\.exe)?\b[^|;&\n]*\s(checkout|restore|apply|mv|rm)\b|WriteAll(Text|Bytes|Lines)\b)"
        r"[^|;&\n]*" + ZASADY_AGENTOW,
        "zmiana zasad agentów (hooki, ustawienia, role, skille, CLAUDE.md, GEMINI.md, ADR, kontekst, CI, konfiguracja gita)",
    ),
    # Interpreter z kodem w poleceniu (python -c, node -e): kod w cudzysłowie ma średniki
    (
        r"(?s)" + INTERPRETER + r"(?=.*" + ZAPIS_W_KODZIE + r").*" + ZASADY_AGENTOW,
        "zmiana zasad agentów przez interpreter (hooki, ustawienia, role, CLAUDE.md, GEMINI.md, ADR, kontekst, CI)",
    ),
    # git config zapisuje .git/config (np. alias albo core.hooksPath); odczyt przepuszczamy
    (
        GIT + r"config\b"
        r"(?!(\s+--(global|local|system|show-origin|show-scope))*\s+(--get\b|--get-all\b|--get-regexp\b|--list\b|-l\b|get\b|list\b))",
        "git config zmienia konfigurację repozytorium",
    ),
]

# Narzędzia powłoki: Claude Code (Bash, PowerShell) i Copilot (powershell/bash; write_*
# wpisuje tekst do już otwartej powłoki, więc to też polecenie)
POWLOKI = {"Bash", "PowerShell", "powershell", "bash", "write_powershell", "write_bash"}
# Narzędzia plikowe: Claude Code (Read/Edit/Write/Grep/Glob/NotebookEdit) i Copilot
# (view/edit/create, apply_patch, wyszukiwanie rg/grep/glob)
PLIKOWE = {
    "Read", "Edit", "Write", "Grep", "Glob", "NotebookEdit",
    "view", "edit", "create", "apply_patch", "rg", "grep", "glob",
}
ZAPISUJACE = {"Edit", "Write", "NotebookEdit", "edit", "create", "apply_patch"}
# Zasady agentów: hooki, ustawienia, role, skille, CLAUDE.md, GEMINI.md, CI, decyzje (ADR),
# kontekst agentów (agent-permissions.txt wyłącza pytania hooka kitu) oraz konfiguracja
# i hooki gita (alias albo core.hooksPath mogą obejść strażnika).
PLIK_CHRONIONY = re.compile(
    r"(^|[/:])(\.claude/+(hooks/|agents/|skills/|commands/|rules/|settings[^/]*\.json$"
    r"|agy-[^/]*\.json$)"
    r"|CLAUDE\.md$|GEMINI\.md$|\.gemini/"
    r"|\.github/+(workflows/|hooks/|context/|copilot-instructions\.md$)"
    r"|docs/+adr/"
    r"|\.git/+(config$|hooks/|worktrees/[^/]+/config$))",
    re.IGNORECASE,
)
LATKA_PLIK = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): *(.+?)\s*$", re.M)

# --- Home Assistant i GitHub (MCP) ------------------------------------------------------
# Claude Code: mcp__serwer__ha_x, Copilot: serwer-ha_x. Bez pytania przechodzą tylko
# narzędzia do odczytu; każde inne wymaga zgody Darka.
HA_NARZEDZIE = re.compile(r"(__|-)ha_\w+$", re.IGNORECASE)
HA_ODCZYT = re.compile(
    r"(__|-)ha_(get_\w+|search|list_\w+|config_get_\w+"
    r"|config_list_\w+|eval_template)$",
    re.IGNORECASE,
)
# Odczyt dodatku zwraca jego opcje z hasłami i kluczami API jawnym tekstem
HA_SZCZEGOLY_DODATKU = re.compile(r"(__|-)ha_(get|list)_(app|addon)s?(_\w+)?$", re.IGNORECASE)
# Kroki o szczególnej wadze: osobny opis, żeby Darek wiedział, na co się zgadza
HA_OPISY = [
    (re.compile(r"(__|-)ha_restart$", re.I), "restart Home Assistanta"),
    (re.compile(r"(__|-)ha_reload_core$", re.I), "przeładowanie konfiguracji HA"),
    (
        re.compile(r"(__|-)ha_manage_app$", re.I),
        "dodatek HA (exec_command w configuratorze = dowolne polecenie na HA; odczyt opcji pokazuje hasła i klucze)",
    ),
    (re.compile(r"(__|-)ha_manage_(updates|backup)$", re.I), "aktualizacja lub kopia HA"),
    (
        re.compile(r"(__|-)ha_config_(set|delete)_dashboard_resource$", re.I),
        "zasób dashboardu (wydanie panelu: ?v=<sha> w loaderze)",
    ),
    (re.compile(r"(__|-)ha_(remove|config_remove|config_delete)_\w+$", re.I), "usuwanie w HA"),
]
MERGE_MCP = re.compile(r"(__|-)merge_pull_request$", re.IGNORECASE)
# Zapis do GitHuba przez MCP (z pominięciem gita i tego hooka dla powłoki)
GITHUB_ZAPIS_MCP = re.compile(
    r"(__|-)(push_files|create_or_update_file|delete_file|create_branch"
    r"|update_pull_request_branch)$",
    re.IGNORECASE,
)


# Plik w repo ivellios-panel (nie panel/v3/dist/ivellios-panel-v3.js w tym repo): po
# nazwie repo musi stać ukośnik. Dozwolony bez pytania jest tylko zaszyfrowany panel.
PLIK_W_PANELU = re.compile(r"(^|[/:])ivellios-panel/+(?!ivellios-panel-v3\.enc$)[^/]", re.IGNORECASE)
ZAPIS_DO_PANELU = re.compile(
    r"((?<![<=-])>|\btee\b|\bcp\b|\bmv\b|\bln\b|\bcopy\b|\bxcopy\b|\brobocopy\b|\brsync\b"
    r"|\binstall\b|\bCopy-Item\b|\bcpi\b|\bMove-Item\b|\bmove\b|\bmi\b|\bNew-Item\b|\bni\b"
    r"|\bSet-Content\b|\bAdd-Content\b|\bOut-File\b|\btar\b|\bunzip\b|\bsed\b[^|;&\n]*\s-i"
    r"|WriteAll(Text|Bytes|Lines)\b|\[IO\.File\]::(Copy|Move)\b)(?P<args>[^|;&\n]*)",
    re.IGNORECASE,
)
REPO_PANELU = re.compile(r"ivellios-panel(?![\w-])", re.IGNORECASE)
CEL_PIERWSZY = {"tee", "set-content", "add-content", "out-file", "new-item", "ni",
                "writealltext", "writeallbytes", "writealllines"}
# Argument kopiowania, który jest w porządku: plik .enc albo sam katalog repo panelu
ARG_PANELU_OK = re.compile(
    r"((^|[/\\:])ivellios-panel[/\\]*|(^|[/\\:])ivellios-panel-v3\.enc)$",
    re.IGNORECASE,
)
KATALOG_PANELU = re.compile(r"(^|[/\\:])ivellios-panel[/\\]*$|^\.[/\\]*$", re.IGNORECASE)
ENC = re.compile(r"(^|[/\\:])ivellios-panel-v3\.enc$", re.IGNORECASE)
# Argument: napis w cudzysłowie (ze spacjami) albo słowo; przekierowanie 2>/dev/null pomijamy
ARGUMENT = re.compile(r"\"[^\"]*\"|'[^']*'|\S+")
PRZEKIEROWANIE = re.compile(r"^(\d?>>?|\d?>&\d|&>)")
# Przełączniki commita z wartością w następnym argumencie (opis, plik opisu, autor...)
COMMIT_Z_WARTOSCIA = re.compile(
    r"^(-m|-F|-C|-c|-t|--message|--file|--reuse-message|--reedit-message|--template"
    r"|--author|--date|--fixup|--squash|--trailer|--cleanup)$"
)


def argumenty_polecenia(tekst):
    """Argumenty bez cudzysłowów, bez przekierowań (2>/dev/null) i ich celu."""
    wynik, pomin = [], False
    for a in ARGUMENT.findall(tekst):
        if pomin:
            pomin = False
            continue
        if PRZEKIEROWANIE.match(a):
            pomin = a in (">", ">>", "1>", "2>", "&>", "1>>", "2>>")
            continue
        wynik.append(a.strip("\"'(),"))
    return [a for a in wynik if a]
GIT_ADD_COMMIT = re.compile(GIT + r"(?P<cmd>add|commit|stage)\b(?P<args>[^|;&\n]*)", re.IGNORECASE)


def zapis_do_panelu(polecenie, cwd):
    """Czy polecenie kopiuje do publicznego ivellios-panel albo dodaje do commita coś innego
    niż ivellios-panel-v3.enc (jawny .js, źródła i dane domu nie mogą tam trafić)."""
    # zapis do panelu z kodu interpretera (python -c, node -e); kod ma średniki, więc całość
    if re.search(r"(?s)" + INTERPRETER + r"(?=.*" + ZAPIS_W_KODZIE + r")", polecenie, re.I):
        if re.search(r"ivellios-panel[/\\]+(?!ivellios-panel-v3\.enc\b)[\w.*-]", polecenie, re.I):
            return True
    w_panelu = bool(CWD_PANEL.search(cwd.replace("\\", "/").rstrip()))
    # Treść heredoc to kod albo tekst, nie polecenia powłoki (x > y w Pythonie)
    powloka = re.sub(
        r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n.*?(\n\s*\2\s*(?=\n|$)|$)", "<<X", polecenie, flags=re.S
    )
    # Każdy fragment osobno: cd do panelu działa tylko na polecenia po nim
    for fragment in re.split(r"&&|\|\||;|\n", powloka):
        if CD_PANEL.search(fragment):
            w_panelu = True
        elif re.search(r"(^|\s)(cd|Set-Location|sl|pushd)\s", fragment, re.IGNORECASE):
            w_panelu = False
        for m in ZAPIS_DO_PANELU.finditer(fragment):
            if not (w_panelu or REPO_PANELU.search(m.group("args"))):
                continue
            argumenty = [a for a in argumenty_polecenia(m.group("args")) if not a.startswith("-")]
            polecenie_zapisu = m.group(1).lower()
            # Cel zapisu: po > i w Set-Content pierwszy argument, w cp/mv ostatni, w tar,
            # unzip i sed -i każdy
            if polecenie_zapisu.endswith(">") or polecenie_zapisu in CEL_PIERWSZY:
                cele = argumenty[:1]
            elif polecenie_zapisu.split()[0] in ("tar", "unzip", "sed"):
                cele = argumenty
            else:
                cele = argumenty[-1:]
            for cel in cele:
                if cel.lower() in ("/dev/null", "nul", "$null"):
                    continue
                w_repo = REPO_PANELU.search(cel) or (
                    w_panelu and not re.match(r"^([A-Za-z]:)?[/\\]|^[~$%]", cel)
                )
                if w_repo and not ARG_PANELU_OK.search(cel):
                    return True
                # cel to sam katalog repo panelu: kopiowane pliki muszą być plikiem .enc
                if w_repo and KATALOG_PANELU.search(cel) and cele == argumenty[-1:]:
                    if any(not ENC.search(a) for a in argumenty[:-1]):
                        return True
        for m in GIT_ADD_COMMIT.finditer(fragment):
            if C_PANEL.search(m.group(0) + " "):
                pass
            elif not w_panelu or C_INNY.search(m.group(0)):
                continue
            argumenty = argumenty_polecenia(m.group("args"))
            if m.group("cmd").lower() == "commit":
                pliki, pomin = [], False
                for a in argumenty:
                    if pomin:
                        pomin = False
                    elif COMMIT_Z_WARTOSCIA.match(a):
                        pomin = True
                    elif a == "--all" or re.fullmatch(r"-[a-zA-Z]*a[a-zA-Z]*", a):
                        return True  # commit -a dodaje wszystkie zmienione pliki
                    elif re.fullmatch(r"-[a-zA-Z]*[mFCct]", a):
                        pomin = True  # np. -vm "opis"
                    elif not a.startswith("-"):
                        pliki.append(a)
                # commit <ścieżka> albo --only/--include <ścieżka> też dodaje pliki
                if any(p != "--" and not ARG_PANELU_OK.search(p) for p in pliki):
                    return True
                continue
            pliki = [a for a in argumenty if not a.startswith("-")]
            if not pliki or any(not ARG_PANELU_OK.search(p) for p in pliki):
                return True
    return False


def wydanie_panelu(polecenie, cwd):
    """Czy to sam push na main w ivellios-panel (wydanie .enc), bez doklejonych poleceń.
    Dopuszczamy: [cd <ivellios-panel> && ] git [-C <ivellios-panel>] push ... main,
    albo sam push, gdy powłoka już stoi w ivellios-panel."""
    if re.search(r"[|`]|\$\(", polecenie):
        return False
    czesci = [c.strip() for c in re.split(r"&&|;|\n", polecenie) if c.strip()]
    w_panelu = bool(CWD_PANEL.search(cwd.replace("\\", "/").rstrip()))
    push = False
    for c in czesci:
        if CD_PANEL.fullmatch(c):
            w_panelu = True
        elif not push and re.search(PUSH_NA_MAIN, c, re.IGNORECASE):
            if C_PANEL.search(c + " "):
                push = True
            elif w_panelu and not C_INNY.search(c):
                push = True
            else:
                return False
        else:
            return False
    return push


def odpowiedz(decyzja, powod):
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decyzja,
                    "permissionDecisionReason": powod,
                }
            },
            ensure_ascii=False,
        )
    )


def sciezki(narzedzie, wejscie):
    """Wszystkie ścieżki plików z argumentów narzędzia (Claude Code i Copilot)."""
    if isinstance(wejscie, str):  # apply_patch Copilota dostaje sam tekst łatki
        return LATKA_PLIK.findall(wejscie)
    wynik = []
    # W Grep/rg/grep `pattern` to szukany tekst, nie ścieżka - liczy się tylko w Glob
    klucze = ("file_path", "notebook_path", "path", "glob")
    if narzedzie in ("Glob", "glob"):
        klucze += ("pattern",)
    for klucz in klucze:
        if isinstance(wejscie.get(klucz), str):
            wynik.append(wejscie[klucz])
    for klucz in ("paths", "file_paths"):
        if isinstance(wejscie.get(klucz), list):
            wynik += [s for s in wejscie[klucz] if isinstance(s, str)]
    for klucz in ("input", "patch"):
        if isinstance(wejscie.get(klucz), str):
            wynik += LATKA_PLIK.findall(wejscie[klucz])
    return wynik


def normuj(sciezka):
    """Ścieżka w jednej postaci: / zamiast \\, bez ./ i ../, bez końcowych kropek i spacji
    w członach (Windows je obcina) i bez strumienia NTFS (plik::$DATA)."""
    s = sciezka.replace("\\", "/").strip()
    # Litera dysku osobno: C:secrets.yaml to plik względem bieżącego katalogu dysku C
    dysk = ""
    m = re.match(r"^([A-Za-z]:)(.*)$", s)
    if m:
        dysk, s = m.group(1), m.group(2)
    # Najpierw strumień NTFS (plik::$DATA, plik:x), potem końcowe kropki i spacje
    s = re.sub(r"(?<=[^/]):[^/]*$", "", s)
    czlony = [c.rstrip(". ") or c for c in s.split("/")]
    s = posixpath.normpath("/".join(czlony)) if s else s
    return dysk + s


def to_sekret(sciezka):
    if PLIK_PRZYKLAD.search(sciezka):
        return False
    if PLIK_SEKRET.search(sciezka):
        # auth, core.config_entries, cloud liczą się tylko w katalogu .storage HA
        nazwa = sciezka.rsplit("/", 1)[-1].lower().strip("*?")
        if NAZWA_STORAGE.match(nazwa) and not re.search(r"(^|[/:])\.storage/", sciezka.lower()):
            return False
        return True
    return False


def sprawdz(dane):
    """Zwraca (decyzja, powód) albo None, gdy przepuszczamy."""
    narzedzie = dane.get("tool_name") or dane.get("toolName") or ""
    wejscie = dane.get("tool_input") or dane.get("toolArgs") or {}
    if isinstance(wejscie, str) and wejscie.lstrip().startswith("{"):
        try:  # argumenty jako tekst JSON zamiast obiektu
            wejscie = json.loads(wejscie)
        except ValueError:
            pass
    # Każde narzędzie (matcher w settings.json to ".*"): klucz albo hasło w argumentach.
    # Przed sprawdzeniem kształtu argumentów, żeby lista też była zbadana.
    sekret = wysyla_sekret(wejscie)
    if sekret and sekret[0] == "deny":
        return (
            "deny",
            f"Zablokowane: argumenty zawierają {sekret[1]} (np. z opcji dodatku HA). Nie "
            "wysyłamy i nie zapisujemy go nigdzie, także w skrócie. Opisz problem bez wartości.",
        )
    if sekret:
        return (
            "ask",
            f"Argumenty zawierają {sekret[1]}. Wymaga zgody Darka: hasła i klucze z opcji "
            "dodatków HA nie mogą nigdzie wyjść.",
        )
    if not isinstance(wejscie, (dict, str)):
        # Nieznany kształt argumentów: dla narzędzi, które pilnujemy, nie zgadujemy
        if narzedzie in POWLOKI or narzedzie in PLIKOWE or HA_NARZEDZIE.search(narzedzie):
            return "deny", "Nieczytelne argumenty narzędzia - strażnik blokuje."
        wejscie = {}
    cwd = str(dane.get("cwd") or "")

    if narzedzie in POWLOKI:
        polecenie = ""
        if isinstance(wejscie, dict):
            polecenie = str(wejscie.get("command") or wejscie.get("input") or "")
        if tekst_ma_sekret(polecenie):
            return (
                "deny",
                "Zablokowane: polecenie dotyka pliku z sekretami (secrets.yaml, .env, klucz "
                "panelu, tokeny). Nie czytamy ich i nie zmieniamy - zapytaj Darka.",
            )
        # znaczniki typu <WORKTREE> z CLAUDE.md to nie przekierowanie
        polecenie = re.sub(r"<[A-Z_]+>", "X", polecenie)
        for wzor, powod in ZAKAZANE_BASH:
            if re.search(wzor, polecenie, re.IGNORECASE):
                return "deny", f"Zablokowane: {powod}. Zapytaj Darka albo zrób to inaczej."
        if re.search(PUSH_NA_MAIN, polecenie, re.IGNORECASE):
            if wydanie_panelu(polecenie, cwd):
                return (
                    "ask",
                    "Wydanie panelu: push na main w publicznym ivellios-panel. Wymaga zgody "
                    "Darka; w commicie ma być wyłącznie ivellios-panel-v3.enc.",
                )
            return (
                "deny",
                "Zablokowane: push prosto na main - zmiany idą przez PR. Zapytaj Darka.",
            )
        if zapis_do_panelu(polecenie, cwd):
            return (
                "ask",
                "Wymaga zgody Darka: do publicznego ivellios-panel trafia wyłącznie "
                "ivellios-panel-v3.enc (jawny .js i źródła mają dane domu).",
            )
        for wzor, powod in PYTAJ_BASH:
            if re.search(wzor, polecenie, re.IGNORECASE):
                return "ask", f"Wymaga zgody Darka: {powod}."
        return None

    if narzedzie in PLIKOWE:
        lista = [normuj(s) for s in sciezki(narzedzie, wejscie)]
        for sciezka in lista:
            if to_sekret(sciezka):
                return (
                    "deny",
                    "Plik z sekretami (secrets.yaml, .env, klucz panelu, tokeny) - nie "
                    "czytamy go i nie zmieniamy.",
                )
        if narzedzie in ZAPISUJACE:
            for sciezka in lista:
                if PLIK_CHRONIONY.search(sciezka):
                    return (
                        "ask",
                        "Zmiana hooków, ustawień, ról agentów, decyzji (ADR), kontekstu albo CI "
                        "wymaga zgody Darka.",
                    )
            w_panelu = bool(CWD_PANEL.search(cwd.replace("\\", "/").rstrip()))
            for sciezka in lista:
                wzgledna = not re.match(r"^([A-Za-z]:)?/", sciezka)
                if PLIK_W_PANELU.search(sciezka) or (
                    w_panelu and wzgledna and not re.fullmatch(r"(\./)?ivellios-panel-v3\.enc", sciezka, re.I)
                ):
                    return (
                        "ask",
                        "Zapis w publicznym ivellios-panel wymaga zgody Darka: trafia tam "
                        "wyłącznie ivellios-panel-v3.enc.",
                    )
        return None

    if MERGE_MCP.search(narzedzie):
        return "ask", "Scalenie PR wymaga zgody Darka."
    if GITHUB_ZAPIS_MCP.search(narzedzie):
        return "ask", "Zapis do GitHuba przez MCP (z pominięciem gita) wymaga zgody Darka."

    if HA_NARZEDZIE.search(narzedzie):
        try:
            tekst = json.dumps(wejscie, ensure_ascii=False)
        except (TypeError, ValueError):
            tekst = str(wejscie)
        if tekst_ma_sekret(tekst):
            return (
                "deny",
                "Zablokowane: wywołanie HA dotyka pliku z sekretami (secrets.yaml, klucz "
                "panelu, .storage/auth). Zapytaj Darka.",
            )
        if HA_SZCZEGOLY_DODATKU.search(narzedzie):
            return (
                "ask",
                "Odczyt dodatków HA pokazuje ich opcje jawnym tekstem (hasła, klucze API). "
                "Wymaga zgody Darka; do logów dodatku użyj ha_get_logs.",
            )
        if HA_ODCZYT.search(narzedzie):
            return None
        for wzor, opis in HA_OPISY:
            if wzor.search(narzedzie):
                return "ask", f"Zmiana w live Home Assistant wymaga zgody Darka: {opis}."
        return "ask", "Zmiana w live Home Assistant wymaga zgody Darka."

    return None


def main():
    # Na Windowsie domyślne kodowanie konsoli to nie UTF-8: polskie znaki w odpowiedzi
    # i ścieżki w wejściu by się psuły
    for strumien in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(strumien, "reconfigure"):
            strumien.reconfigure(encoding="utf-8")
    try:
        dane = json.load(sys.stdin)
    except ValueError:
        # Nie wiemy, o co agent prosi - blokujemy (fail-closed)
        print("straz: nieczytelne wejście hooka, blokuję", file=sys.stderr)
        sys.exit(2)
    if not isinstance(dane, dict):
        print("straz: nieczytelne wejście hooka, blokuję", file=sys.stderr)
        sys.exit(2)
    wynik = sprawdz(dane)
    if wynik:
        odpowiedz(*wynik)


if __name__ == "__main__":
    main()
