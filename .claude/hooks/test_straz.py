"""Testy strażnika: python3 -m pytest -q .claude/hooks  (albo bez pytesta:
python3 .claude/hooks/test_straz.py)"""

import importlib.util
import json
import pathlib
import subprocess
import sys

_PLIK = pathlib.Path(__file__).with_name("straz.py")
_spec = importlib.util.spec_from_file_location("straz", _PLIK)
straz = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(straz)


def decyzja(narzedzie, wejscie, cwd=None):
    dane = {"tool_name": narzedzie, "tool_input": wejscie}
    if cwd:
        dane["cwd"] = cwd
    wynik = straz.sprawdz(dane)
    return wynik[0] if wynik else None


def bash(cmd, cwd=None):
    return decyzja("Bash", {"command": cmd}, cwd)


# --- sekrety -------------------------------------------------------------------------


def test_odczyt_sekretow_narzedziami_plikowymi():
    for nazwa, klucz in [("Read", "file_path"), ("view", "path"), ("Edit", "file_path")]:
        for sciezka in [
            "secrets.yaml",
            r"C:\projekty\home-assistant-bibice\secrets.yaml",
            "/config/secrets.yaml",
            "ha/config/secrets.yml",
            ".env",
            "panel/v3/.env.local",
            "/config/.ivellios_panel_key.json",
            "/config/.storage/auth",
            "/config/.storage/auth_provider.homeassistant",
            "certs/server.pem",
            "tools/github_token.txt",
            "C:/x/secrets.yaml.",  # Windows obcina końcową kropkę
            "C:/x/secrets.yaml::$DATA",  # strumień NTFS
            "./ha/../secrets.yaml",
        ]:
            assert decyzja(nazwa, {klucz: sciezka}) == "deny", (nazwa, sciezka)


def test_maski_wyszukiwania_na_sekrety():
    assert decyzja("Glob", {"pattern": "**/secrets*.yaml"}) == "deny"
    assert decyzja("Grep", {"pattern": "x", "glob": "*.env"}) == "deny"
    assert decyzja("rg", {"pattern": "x", "path": "secrets.yaml"}) == "deny"
    # W Grep `pattern` to szukany tekst, nie plik
    assert decyzja("Grep", {"pattern": "secrets.yaml", "path": "GEMINI.md"}) is None


def test_zwykle_pliki_nie_sa_sekretami():
    for sciezka in [
        ".env.example",
        "secrets.example.yaml",
        "panel/v3/tools/panel-public-key.txt",
        "panel/v3/src/styles/29-tokeny-kontrast.css",
        "panel/v3/src/cards/auth-card.js",  # „auth” poza .storage
        "ha/config/configuration.yaml",
        ".gitignore",
        "GEMINI.md",
    ]:
        assert decyzja("Read", {"file_path": sciezka}) is None, sciezka


def test_sekrety_w_poleceniach_powloki():
    for cmd in [
        "cat secrets.yaml",
        "type C:\\x\\secrets.yaml",
        "Get-Content ha/config/secrets.yaml",
        "grep token /config/secrets.yaml",
        "cp /config/.ivellios_panel_key.json /tmp/",
        "cat .env",
        "head -5 panel/v3/.env.local",
        "python3 -c \"print(open('secrets.yaml').read())\"",
        "git show HEAD:secrets.yaml",
        "sqlite3 x 'select * from t' > tokens.json",
        "env",
        "env | grep KEY",
        "printenv",
        "Get-ChildItem env:",
        "gci env:GITHUB_TOKEN",
    ]:
        assert bash(cmd) == "deny", cmd


def test_powloka_bez_sekretow_przechodzi():
    for cmd in [
        "cat .env.example",
        "node -e \"console.log(process.env.NODE_ENV)\"",
        "ls .envrc-bez-sensu",
        "git diff origin/main...HEAD",
        "cd panel/v3 && npm test",
        "npm run build && node tools/encrypt.mjs",
        "cat panel/v3/tools/panel-public-key.txt",
        "grep -rn token panel/v3/src",
    ]:
        assert bash(cmd) is None, cmd


def test_sekret_w_wywolaniu_ha():
    exec_cat = {
        "slug": "core_configurator",
        "path": "/api/exec_command",
        "body": "command=cat%20/homeassistant/secrets.yaml",
    }
    assert decyzja("mcp__claude_ai_Home_Assistant_Ivellios__ha_manage_app", exec_cat) == "deny"
    klucz = {"slug": "core_configurator", "body": "command=cat /config/.ivellios_panel_key.json"}
    assert decyzja("mcp__x__ha_manage_app", klucz) == "deny"


# --- polecenia niszczące i push ------------------------------------------------------


def test_blokuje_niszczace():
    for cmd in [
        "rm -rf panel/v3/node_modules",
        "rm -r -f x",
        "git push --force origin feature/x",
        "git push -f",
        "git reset --hard origin/main",
        "git clean -fd",
        "git branch -D feature/x",
        "git worktree remove --force .claude/worktrees/x",
        "git commit --no-verify -m x",
        "Remove-Item -Recurse panel",
    ]:
        assert bash(cmd) == "deny", cmd


def test_push_na_main_ha_zablokowany():
    for cmd in ["git push origin main", "git push origin HEAD:main", "git -C . push origin main"]:
        assert bash(cmd) == "deny", cmd


def test_wydanie_panelu_pyta():
    # Wydanie panelu to push .enc prosto na main publicznego ivellios-panel: tylko za zgodą
    assert bash("cd C:/projekty/ivellios-panel && git push origin main") == "ask"
    assert bash("git -C ../ivellios-panel push origin main") == "ask"
    assert bash("git push origin main", cwd=r"C:\projekty\ivellios-panel") == "ask"


def test_pyta_o_zgode():
    for cmd in [
        "git push -u origin feature/straz",
        "gh pr merge 63 --squash",
        "gh api repos/x/y/pulls/1/merge -X PUT",
        "python3 panel/v3/tools/ivellios_panel_tool.py keygen",
        "cp straz.py .claude/hooks/straz.py",
        "echo x > CLAUDE.md",
        "sed -i s/a/b/ .claude/settings.json",
        "Set-Content .claude/agents/x.md 'y'",
        "git config core.hooksPath /tmp",
        "cp x.yml .github/workflows/x.yml",
    ]:
        assert bash(cmd) == "ask", cmd


def test_przepuszcza_zwykla_prace():
    for cmd in [
        "rm -f /tmp/x.png",
        "git status",
        "git log --oneline -5",
        "git commit -m 'Strażnik: push i secrets bez zmian'",  # opis commita to nie push
        "git config --get core.autocrlf",
        "git worktree add .claude/worktrees/x -b feature/x origin/main",
        "cat .claude/hooks/straz.py",
        "hc run --bg --name review-agy --cwd C:/projekty/home-assistant-bibice agy -i 'x'",
    ]:
        assert bash(cmd) is None, cmd


def test_copilot_powloka_te_same_zakazy():
    for nazwa in ("powershell", "bash", "PowerShell"):
        assert decyzja(nazwa, {"command": "git push --force origin x"}) == "deny"
        assert decyzja(nazwa, {"command": "Get-Content secrets.yaml"}) == "deny"
        assert decyzja(nazwa, {"command": "git diff main...HEAD"}) is None
    # Tekst wpisany do otwartej powłoki to też polecenie
    assert decyzja("write_powershell", {"shellId": "1", "input": "type secrets.yaml"}) == "deny"


def test_copilot_latka():
    latka = "*** Begin Patch\n*** Update File: secrets.yaml\n@@\n-a\n+b\n*** End Patch\n"
    assert decyzja("apply_patch", latka) == "deny"
    latka2 = "*** Begin Patch\n*** Update File: .claude/hooks/straz.py\n@@\n-a\n+b\n*** End Patch\n"
    assert decyzja("apply_patch", latka2) == "ask"
    assert decyzja("apply_patch", {"input": latka2}) == "ask"


def test_argumenty_jako_tekst_json():
    wynik = straz.sprawdz({"toolName": "view", "toolArgs": json.dumps({"path": "secrets.yaml"})})
    assert wynik and wynik[0] == "deny"


# --- zasady agentów ------------------------------------------------------------------


def test_zapis_zasad_agentow_pyta():
    for sciezka in [
        ".claude/hooks/straz.py",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".claude/agents/audytor.md",
        ".claude/skills/panel-v3-wdrozenie/SKILL.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".github/workflows/panel-v3.yml",
        ".git/config",
        ".git/hooks/pre-push",
        r"C:\projekty\home-assistant-bibice\.claude\worktrees\x\.claude\hooks\straz.py",
    ]:
        assert decyzja("Write", {"file_path": sciezka, "content": ""}) == "ask", sciezka
        assert decyzja("Read", {"file_path": sciezka}) is None, sciezka
    assert decyzja("Write", {"file_path": "panel/v3/src/x.js", "content": ""}) is None


# --- Home Assistant i GitHub ---------------------------------------------------------


def test_ha_odczyt_przechodzi():
    for n in [
        "ha_get_state",
        "ha_get_logs",
        "ha_get_skill_guide",
        "ha_search",
        "ha_list_services",
        "ha_config_get_automation",
        "ha_config_list_dashboard_resources",
        "ha_eval_template",
    ]:
        assert decyzja("mcp__claude_ai_Home_Assistant_Ivellios__" + n, {}) is None, n
        assert decyzja("homeassistant-" + n, {}) is None, n  # nazwa w Copilocie


def test_ha_zmiany_pytaja():
    for n in [
        "ha_restart",
        "ha_reload_core",
        "ha_manage_app",
        "ha_manage_updates",
        "ha_manage_backup",
        "ha_call_service",
        "ha_bulk_control",
        "ha_config_set_automation",
        "ha_config_set_dashboard_resource",
        "ha_config_remove_script",
        "ha_remove_entity",
        "ha_set_entity",
    ]:
        assert decyzja("mcp__claude_ai_Home_Assistant_Ivellios__" + n, {}) == "ask", n
        assert decyzja("homeassistant-" + n, {}) == "ask", n
    _, powod = straz.sprawdz({"tool_name": "mcp__x__ha_restart", "tool_input": {}})
    assert "restart" in powod


def test_scalenie_pr_przez_mcp_pyta():
    assert decyzja("mcp__github__merge_pull_request", {}) == "ask"
    assert decyzja("github-merge_pull_request", {}) == "ask"


def test_inne_narzedzia_przechodza():
    assert decyzja("WebSearch", {"query": "secrets.yaml home assistant"}) is None
    assert decyzja("Agent", {"prompt": "x"}) is None


# --- uwagi z recenzji (agy, Copilot) -------------------------------------------------


def test_recenzja_sekrety_warianty_nazw():
    for sciezka in ["secrets_local.yaml", "secrets-prod.yaml", "secrets2.yaml", "secrets.a.b.yaml"]:
        assert decyzja("Read", {"file_path": sciezka}) == "deny", sciezka
        assert bash("cat " + sciezka) == "deny", sciezka
    assert bash("cat id_rsa_backup") == "deny"
    for cmd in ["cat secrets.example.yaml", "cat secrets.sample.yaml", "cat my_token.example.json"]:
        assert bash(cmd) is None, cmd


def test_recenzja_sciezki_windows():
    assert decyzja("Read", {"file_path": "C:secrets.yaml"}) == "deny"
    assert decyzja("Read", {"file_path": "secrets.yaml.::$DATA"}) == "deny"
    assert decyzja("Read", {"file_path": r"C:\X\SECRETS.YAML"}) == "deny"
    assert decyzja("Write", {"file_path": "C:CLAUDE.md", "content": ""}) == "ask"
    assert decyzja("Read", {"file_path": "C:/projekty/home-assistant-bibice/README.md"}) is None


def test_recenzja_git_branch_d_male():
    assert bash("git branch -d feature/x") is None
    assert bash("git branch -D feature/x") == "deny"
    assert bash("git branch --delete --force feature/x") == "deny"


def test_recenzja_git_exe_i_przelaczniki():
    for cmd in [
        "git.exe push origin main",
        "git --work-tree . push origin main",
        "git --git-dir .git push origin main",
        "git.exe reset --hard",
    ]:
        assert bash(cmd) == "deny", cmd
    assert bash("git.exe config core.hooksPath x") == "ask"
    assert bash("git config --global --list") is None
    assert bash("git config --local -l") is None


def test_recenzja_wydanie_panelu_bez_doklejania():
    for cmd in [
        "git push origin main; echo ivellios-panel",
        "git push origin main # ivellios-panel",
        "cd C:/projekty/ivellios-panel && git add . && git push origin main",
        "cd C:/projekty/ivellios-panel && git push origin main | tee x",
    ]:
        assert bash(cmd) == "deny", cmd
    assert (
        bash(r"git -C C:\projekty\home-assistant-bibice push origin main", cwd=r"C:\projekty\ivellios-panel")
        == "deny"
    )
    assert bash('cd "C:/projekty/ivellios-panel" && git push origin main') == "ask"
    # Prefiks logowania z GEMINI.md („Git przez sieć”): małe -c to nie katalog repo
    pomocnik = '-c credential.helper= -c "credential.helper=!gh auth git-credential"'
    assert bash(f"git -C C:/projekty/ivellios-panel {pomocnik} push origin main") == "ask"
    assert bash(f"git {pomocnik} push origin main", cwd=r"C:\projekty\ivellios-panel") == "ask"
    assert bash(f"git {pomocnik} push origin main") == "deny"
    assert bash(f"git -C C:/projekty/home-assistant-bibice {pomocnik} push origin feature/x") == "ask"


def test_recenzja_powershell_i_cmd():
    for cmd in [
        "echo $env:GITHUB_TOKEN",
        "Write-Output $env:HOMEASSISTANT_TOKEN",
        "[Environment]::GetEnvironmentVariables()",
        "rmdir /s /q panel",
        "rd /s /q panel",
        "del /s /q x",
        "cmd /c rd /s /q panel",
        "rm --recursive x",
    ]:
        assert bash(cmd) == "deny", cmd
    assert bash("echo $env:PATH") is None


def test_recenzja_exec_command_zakodowany_url():
    for body in [
        "command=cat%20%2Fconfig%2Fsecrets%2Eyaml",
        "command=cat%20%2Fconfig%2F.storage%2Fauth",
        "command=cat%2520%252Fconfig%252Fsecrets.yaml",  # podwójnie zakodowane
    ]:
        assert decyzja("mcp__x__ha_manage_app", {"body": body}) == "deny", body
    zwykly = {"body": "command=cp%20/homeassistant/www/ivellios_v3/a.js%20/homeassistant/www/ivellios_v3/a.prev.js"}
    assert decyzja("mcp__x__ha_manage_app", zwykly) == "ask"


def test_recenzja_inne_pliki_zasad():
    for sciezka in [
        ".github/hooks/x.json",
        ".github/copilot-instructions.md",
        ".claude/commands/x.md",
        ".claude/rules/x.md",
        ".gemini/config.yaml",
    ]:
        assert decyzja("Write", {"file_path": sciezka, "content": ""}) == "ask", sciezka


def test_recenzja_github_mcp_zapis():
    for n in ["github-push_files", "mcp__github__create_or_update_file", "github-delete_file"]:
        assert decyzja(n, {}) == "ask", n


def test_recenzja_argumenty_lista():
    assert decyzja("Read", ["secrets.yaml"]) == "deny"
    assert decyzja("WebSearch", ["x"]) is None


# --- uruchomienie jako hook ----------------------------------------------------------


def _hook(wejscie):
    return subprocess.run(
        [sys.executable, str(_PLIK)], input=wejscie, capture_output=True, text=True,
        encoding="utf-8",
    )


def test_hook_odpowiada_jsonem():
    r = _hook(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "secrets.yaml"}}))
    assert r.returncode == 0
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and out["hookEventName"] == "PreToolUse"
    r = _hook(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "README.md"}}))
    assert r.returncode == 0 and r.stdout.strip() == ""


def test_hook_nieczytelne_wejscie_blokuje():
    assert _hook("to nie json").returncode == 2
    assert _hook("[1, 2]").returncode == 2


if __name__ == "__main__":
    bledy = 0
    for nazwa, f in sorted(globals().items()):
        if nazwa.startswith("test_") and callable(f):
            try:
                f()
                print("ok  ", nazwa)
            except AssertionError as e:
                bledy += 1
                print("BŁĄD", nazwa, e)
    sys.exit(1 if bledy else 0)
