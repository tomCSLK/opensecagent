# Windows-Fassung von opensecagent: Weiterarbeit auf einem Windows-Rechner

Stand: 2026-12-29. Diese Datei beschreibt, was nötig ist, um opensecagent auf einem Windows-Rechner weiterzuentwickeln
und dort die Windows-Fassung (Phase 3 in `PLAN.md`) zu bauen, zu testen und als Installer zu verpacken. Was im Code zu
tun ist, steht in `PLAN.md` im Abschnitt „Phase 3: Windows (Plan)“; diese Datei ist die Anleitung für den Rechner.

**Heutiger Stand:** Die Windows-Fassung ist fertig bis auf die Updates (Phase 4). Programm und Tests bauen unter
Windows (CI-Job `windows-2025`, clippy und `cargo test` grün). Das Inventar liest Windows-Version, Programme des
Rechners und aller Benutzer, auch nicht angemeldeter (3a, 3b), PEP-514-Pythons und Store-Apps; das Programm läuft als
Windows-Dienst (3c) und entfernt bei der Anmeldung das alte PowerShell-Skript (3d). Der signierte Installer (3e)
richtet den Dienst ein, öffnet den Anmeldedialog und legt „Bei opensecmon anmelden“ ins Startmenü; er ist auf dem
eigenen Windows-Rechner installiert und angemeldet (2026-11-10, Version 0.1.2). Offen: der Installer 0.1.3 und damit
am eigenen Rechner die Probe von 3b und der Korrekturen aus der Gesamtprüfung, alles in einem Termin: **Abschnitt 0**.
Vorlage für das Inventar war das PowerShell-Skript aus opensecmon (`contrib/opensecmon-agent.ps1`).

## 0. Ein Termin: Installer 0.1.3 bauen, testen, signieren

Für den Rechner, auf dem schon 0.1.2 gebaut und installiert wurde; auf einem neuen zuerst Abschnitte 1 und 2. WSL,
cargo-deny und `CLAUDE.local.md` sind dafür nicht nötig. Schritte 1 bis 3 in einem **normalen** PowerShell-Fenster (das
Zertifikat hängt am angemeldeten Konto), Schritte 4 und 5 in einem Fenster **als Administrator**.

**1. Stand holen** (im Ordner `opensecagent`):

```powershell
git status --short                               # muss leer sein; sonst erst ansehen, nichts verwerfen
git pull --ff-only
Select-String '^version' Cargo.toml              # version = "0.1.3"
rustup update stable                             # die CI prüft mit der aktuellen stabilen Fassung
```

**2. Zertifikat bereitstellen:** SimplySign Desktop verbinden (Code aus der SimplySign-App), dann

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter
```

Leer heißt: SimplySign ist nicht verbunden.

**3. Bauen und mit Authenticode signieren:**

```powershell
powershell -ExecutionPolicy Bypass -File dev\build-installer.ps1 -CertSha1 <Thumbprint>
```

Am Ende müssen `Installer: …\target\installer\opensecagent-0.1.3-x64-setup.exe`, `SHA-256: …` und `Signed: …` stehen; die
**SHA-256 notieren** (Schritt 6). Steht dort `Unsigned`, fehlte `-CertSha1`. Bricht der Bau mit „Eine
Anwendungssteuerungsrichtlinie hat diese Datei blockiert“ (Fehler 4551) ab: Smart App Control, den genannten Ordner unter
`target\release\build\` löschen und das Skript noch einmal starten (Abschnitt 4). Scheitert nur das Signieren, die
Verbindung von SimplySign und das Internet (Zeitstempel) prüfen und das Skript noch einmal starten.

**4. Installieren und prüfen.** Den Installer starten (Update über 0.1.2; der Rechner bleibt angemeldet, es kommt **kein**
Anmeldedialog). Meldet Setup eine Datei in Benutzung, kurz warten und „Wiederholen“: 0.1.2 beendet erst das laufende
Einlesen. Danach in PowerShell **als Administrator** (der Installer trägt das Programm nicht in den `PATH` ein, daher der
volle Pfad):

```powershell
$a = "$env:ProgramFiles\opensecagent\opensecagent.exe"
$log = "$env:ProgramData\opensecagent\opensecagent.log"
& $a --version                                   # opensecagent 0.1.3
Get-Service opensecagent                         # Running
& $a report                                      # "Inventory sent" oder "Inventory unchanged"; bittet opensecmon zu
                                                 # warten, nach 5 Minuten noch einmal
& $a status                                      # "Connection: working", keine Zeile "Incomplete:" oder "Last error:"
Measure-Command { Stop-Service opensecagent } | Select-Object TotalSeconds   # wenige Sekunden
Start-Service opensecagent
Get-Content $log -Tail 10                        # "stopped", dann "opensecagent 0.1.3 started" (Zeiten in UTC)
```

Das Inventar ansehen und die Store-Apps mit Windows vergleichen (sendet nichts; Umlaute können in PowerShell 5.1 falsch
aussehen, das betrifft nur diese Anzeige):

```powershell
$i = & $a inventory | Out-String | ConvertFrom-Json
$i.items | Group-Object type, scope -NoElement   # Anzahlen etwa wie mit 0.1.2 (Seite des Rechners in opensecmon)
$store = Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage } |
    Select-Object -ExpandProperty PackageFamilyName | Sort-Object -Unique
$own = $i.items | Where-Object { $_.type -eq 'appx' } | Select-Object -ExpandProperty id
Compare-Object $store $own                       # leer = gleich
```

**5. Abgemeldeter Benutzer (3b)**, ein zweites Konto ist nicht nötig: Netzteil anschließen, Energiesparen aus, dann von
Windows **abmelden** (nicht sperren, nicht herunterfahren) und mindestens 20 Minuten warten; der Dienst läuft weiter und
muss die eigenen Programme jetzt aus der Datei `NTUSER.DAT` lesen. Wieder anmelden, PowerShell als Administrator:

```powershell
Get-Content "$env:ProgramData\opensecagent\opensecagent.log" -Tail 10
& "$env:ProgramFiles\opensecagent\opensecagent.exe" status
```

Gut ist: in der abgemeldeten Zeit (UTC) steht `inventory unchanged (sent its hash)` oder `inventory sent`, danach keine
Zeile `note: …` zu Programmen eines Benutzers, und auf der Seite des Rechners in opensecmon stehen die nur für dieses Konto
installierten Programme noch. Sonst die letzten 30 Zeilen des Logs aufheben (es enthält kein Token).

**6. Auf den Linux-Laptop bringen und dort signieren** (Abschnitt 6, Schritt 2), erst wenn 4 und 5 in Ordnung sind:

```bash
cd dist/0.1.3                                    # im Ordner opensecagent; die setup.exe hierher kopieren
sha256sum opensecagent-0.1.3-x64-setup.exe       # gleich wie in Schritt 3
ssh-keygen -Y sign -f <Schlüssel> -n opensecagent opensecagent-0.1.3-x64-setup.exe
ssh-keygen -Y verify -f ../../keys/allowed_signers -I opensecagent -n opensecagent \
  -s opensecagent-0.1.3-x64-setup.exe.sig < opensecagent-0.1.3-x64-setup.exe      # Good "opensecagent" signature
```

**Wenn etwas nicht klappt:** Den Installer 0.1.2 darüber installieren (auf der Seite des Rechners in opensecmon zum
Herunterladen); die Anmeldung bleibt erhalten. Nicht deinstallieren, das löscht die Anmeldung.

## 1. Was auf dem Windows-Rechner installiert sein muss

Windows 10/11 x64. Die meisten Werkzeuge sind dieselben wie für die Windows-Fassung von openpacketmon; Npcap
braucht opensecagent nicht.

| Was | Wofür | Installation |
|---|---|---|
| Git für Windows | Repo, Git Bash für die `dev/*.sh`-Skripte | `winget install Git.Git` |
| Visual Studio Build Tools mit „Desktop development with C++“ und Windows SDK | Linker, `rc.exe` für Icon und Versionsangaben | `winget install Microsoft.VisualStudio.2022.BuildTools`, dann die Komponente im Visual Studio Installer wählen; ein vorhandenes Visual Studio mit C++-Werkzeugen und SDK genügt |
| Rust (rustup, Toolchain `stable-x86_64-pc-windows-msvc`) | Bauen | `winget install Rustlang.Rustup`; `%USERPROFILE%\.cargo\bin` steht erst in einem **neuen** Terminal im Pfad |
| Python 3 | `dev/third-party-licenses.py` | `winget install Python.Python.3.12` |
| GitHub CLI | Anmeldung, Push, CI ansehen | `winget install GitHub.cli` |
| cargo-deny 0.20.2 | Lizenz- und Sicherheitsprüfung (gleiche Version wie die CI) | `cargo install cargo-deny --locked --version 0.20.2` |
| Inno Setup 6 | Installer (Phase 3, Schritt 3e) | `winget install JRSoftware.InnoSetup --scope user` |
| WSL 2 mit Ubuntu (optional) | Wegwerf-Instanz von opensecmon zum Testen (Abschnitt 5) | `wsl --install -d Ubuntu-24.04` (Administrator, danach Neustart) |
| Claude Code | Weiterarbeit | wie gewohnt |

Zum Ausprobieren des Installers ist eine zweite, saubere Windows-Umgebung sinnvoll (virtuelle Maschine oder die
Windows-Sandbox), in der noch nichts von opensecagent und kein Rust installiert ist.

## 2. Repos holen

opensecagent verweist in `CLAUDE.md` und `PLAN.md` auf opensecmon unter `../opensecmon/`. Damit die Verweise stimmen,
beide Repos nebeneinander holen (bis 2026-11 hieß der Ordner `SecurityDashboad`; ein vorhandener Klon darf so bleiben oder
umbenannt werden, zum Bauen wird er nicht gebraucht):

```powershell
gh auth login                      # Konto tomCSLK; beide Repos sind öffentlich, zum Pushen braucht es die Anmeldung
mkdir $env:USERPROFILE\Projekte; cd $env:USERPROFILE\Projekte
gh repo clone tomCSLK/opensecagent
gh repo clone tomCSLK/opensecmon
cd opensecagent
git config user.name tomCSLK
git config user.email m.tomcs@gmail.com
```

`.gitattributes` setzt für Textdateien `eol=lf`; die Zeilenenden bleiben also auch unter Windows richtig, und die
Shell-Skripte in `dev/` laufen danach wieder unter Linux.

Aus opensecmon wird unter Windows nur gelesen (`docs/agent-api.md`, `contrib/opensecmon-agent.ps1`, `src/agent.rs`,
`src/inventory/windows.rs`, `src/inventory/items.rs`). Braucht die Schnittstelle etwas Neues, wird es zuerst dort
festgelegt (Regel in `CLAUDE.md`); das geht auch vom Windows-Rechner, dann gelten die Regeln von
`../opensecmon/CLAUDE.md` (die Tests von opensecmon laufen nur unter Linux, also in WSL oder auf dem Laptop).

## 3. Dateien, die nicht im Repo sind

- **`CLAUDE.local.md`** (Arbeitsregeln und Angaben zu den eigenen Rechnern) liegt nur auf dem Linux-Laptop. Eine
  Fassung für den Windows-Rechner bringt der Nutzer selbst mit und legt sie in den Ordner `opensecagent\` (sie ist
  gitignored). Ohne sie fehlen Claude Code Regeln, die nicht öffentlich stehen sollen.
- **Signaturschlüssel des Herausgebers:** bleibt auf dem Linux-Laptop. Signiert wird dort (Abschnitt 6).
- **`dist/`** (gebaute und signierte Pakete): nur auf dem Laptop, unter Windows nicht nötig.
- Notizen von Claude Code und die Übersicht über alle Projekte liegen nur auf dem Laptop; die nötigen Regeln stehen in
  `CLAUDE.md` bzw. in der mitgebrachten `CLAUDE.local.md`.

## 4. Erster Lauf

In einem neuen PowerShell-Fenster im Ordner `opensecagent`:

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny --locked check
python -I dev/third-party-licenses.py --check
```

Alle fünf müssen grün sein, bevor die Arbeit beginnt (die CI prüft dasselbe unter Linux und Windows).

**Smart App Control** (falls an) blockiert ab und zu frisch gebaute, unsignierte Dateien in `target\`, auch Tests und
Build-Skripte von Abhängigkeiten („Eine Anwendungssteuerungsrichtlinie hat diese Datei blockiert“, Fehler 4551).
Abhilfe aus openpacketmon: den betroffenen Ordner unter `target\…\build\` löschen oder neu linken (Zeitstempel von
`src/main.rs` ändern), dann noch einmal bauen. Seit 2026-11-08 blockiert es hier auch `cargo fmt` (`cargo-fmt.exe` der
Toolchain ist unsigniert) und das selbst gebaute `cargo-deny.exe`. Ersatz für `cargo fmt --check`:
`& (rustup which rustfmt) --check --edition 2024 build.rs src\main.rs` (prüft das ganze Crate); `cargo deny` prüft die
CI bei jedem Push, oder in WSL.

Die Linux-Fassung muss unverändert weiter bauen: Windows-Code hinter `#[cfg(windows)]`, Linux-Code hinter
`#[cfg(target_os = "linux")]`. Die CI prüft beides bei jedem Push. Linux-Tests lassen sich unter Windows nicht
ausführen; wer Linux-Code anfasst, prüft in WSL (`cargo test` dort im selben Ordner unter `/mnt/c/…` ist langsam, besser
ein eigener Klon in WSL) oder wartet auf die CI.

## 5. Ausprobieren

**Ohne Administrator und ohne Netz:** `cargo run -- --dir $env:TEMP\osa inventory` zeigt, was
gemeldet würde. Programme anderer Benutzer und Store-Apps aller Benutzer brauchen Administrator- bzw. SYSTEM-Rechte; was
deshalb fehlt, steht als `note: …` dabei. Als SYSTEM testen z. B. mit `psexec -s` (Sysinternals) oder über den Dienst.

**Gegen opensecmon nur mit einer Wegwerf-Instanz, nie gegen ein produktives opensecmon.** Am einfachsten in WSL mit
dem Programm aus dem Release (statisch gebaut, läuft in jeder Linux-Umgebung; das Paket enthält auch opensecagent
0.1.2 mit Signatur, damit zeigt die Seite des Rechners einen Anmeldecode). Das Release 0.3.5 kennt `incomplete` noch nicht
(erst ab 0.3.9): unvollständige Listen lassen sich damit nicht prüfen:

```bash
# in WSL (Ubuntu), in einem eigenen Ordner
mkdir -p ~/osm-test && cd ~/osm-test
curl -LO https://github.com/tomCSLK/opensecmon/releases/download/v0.3.5/opensecmon_0.3.5-1_amd64.deb
curl -LO https://github.com/tomCSLK/opensecmon/releases/download/v0.3.5/SHA256SUMS
sha256sum -c SHA256SUMS && dpkg-deb -x opensecmon_0.3.5-1_amd64.deb pkg
cat > test.toml <<'EOF'
listen = "127.0.0.1:8445"
tls_cert_file = "tls-cert.pem"
tls_key_file = "tls-key.pem"
allowed_hosts = ["127.0.0.1:8445"]
database_path = "test.db"
secret_key_file = "secret.key"
cookie_secure = true
fetch_sources = false
agent_packages_dir = "pkg/usr/share/opensecmon/agent"
EOF
B=pkg/usr/bin/opensecmon
$B --config test.toml key generate
$B --config test.toml tls generate --name 127.0.0.1
$B --config test.toml user add test        # fragt nach einem Passwort
$B --config test.toml serve
```

Unter Windows dann `https://127.0.0.1:8445` öffnen (WSL 2 reicht `127.0.0.1` an Windows weiter), anmelden, unter
Assets → Rechner (Agent) einen Rechner anlegen, den Anmeldecode kopieren und mit
`cargo run -- --dir $env:TEMP\osa enroll` (Code auf der Eingabe) anmelden. Ohne Quellen gibt es keine Treffer, aber
Anmeldung, Meldung, Kurzform, `409`, `429` und die Seite „Nicht zugeordnet“ lassen sich prüfen. Danach den Ordner
`~/osm-test` löschen. Die Instanz nie mit `fetch_sources = true` starten (Erstimport rund 1,9 GB).

**Dienst im Terminal:** `cargo run -- --dir $env:TEMP\osa run` läuft wie unter Linux im Vordergrund (Zeilen auf der
Ausgabe, Ende mit Strg+C); ohne den Dienst-Manager fällt `run` von selbst auf diese Art zurück.

**Dienst einrichten** (Administrator; auf dem eigenen Rechner macht das der Nutzer). Die versteckten Befehle
`service-install` und `service-uninstall` sind für den Installer gedacht:

```powershell
# PowerShell als Administrator, im Ordner opensecagent
cargo build --release
target\release\opensecagent.exe service-install   # Ordner mit Zugriffsliste, Dienst einrichten und starten
Get-Service opensecagent                           # Running
sc.exe qc opensecagent                             # AUTO_START (DELAYED), LocalSystem, "...\opensecagent.exe" run
sc.exe qfailure opensecagent                       # Neustart nach 60 s, 60 s, 300 s; Zähler nach 86400 s zurück
icacls $env:ProgramData\opensecagent               # nur NT AUTHORITY\SYSTEM und VORDEFINIERT\Administratoren
Get-Content $env:ProgramData\opensecagent\opensecagent.log   # "opensecagent 0.1.3 started"
Restart-Service opensecagent                       # "stopped", dann wieder "started"
target\release\opensecagent.exe service-uninstall  # stoppt und entfernt den Dienst; der Ordner bleibt
```

Der Dienst führt ein Log `opensecagent.log` im Ordner des Agenten (mit Zeit in UTC; ab 1 MB wird es zu
`opensecagent.log.old`). Ohne Anmeldung schaut er jede Minute nach den Dateien und meldet nichts. Kann er den Ordner
nicht sichern (er gehört einem anderen Benutzer oder ist ein Link), startet er nicht und endet mit dem dienstspezifischen
Fehler 1 (`sc.exe query opensecagent`, `SERVICE_EXIT_CODE`); `service-install` nennt den Grund. Smart App Control kann
das unsignierte `target\release\opensecagent.exe` blockieren; dann die signierte Fassung nehmen (Abschnitt 6).

**Echter Test** auf dem eigenen Windows-Rechner gegen das eigene opensecmon: Installation und Anmeldung macht der
Nutzer (Arbeitsregel in `CLAUDE.md`), Claude liest nur die Ergebnisse.

## 6. Installer bauen und signieren (Herausgeber)

Ablauf (entschieden 2026-11-07, `PLAN.md` „Entschieden“ Punkte 6 und 8):

1. Auf dem Windows-Rechner bauen und mit Authenticode signieren, in einem Schritt (nur auf Auftrag):
   `powershell -ExecutionPolicy Bypass -File dev\build-installer.ps1 -CertSha1 <Fingerabdruck>` (oder Variable
   `OPENSECAGENT_SIGN_SHA1`). Ergebnis `target\installer\opensecagent-<version>-x64-setup.exe`, der Name, den
   opensecmon erwartet (`docs/agent-api.md`, „Updates of opensecagent“). Das Skript signiert `opensecagent.exe` vor dem
   Verpacken, ebenso `opensecagent-enroll.exe` (Startmenü-Eintrag); Inno Setup signiert Installer, Deinstaller und
   die temporären Kopien, die Setup beim Start entpackt
   (`SignTool`, `SignedUninstaller`). Alle mit SHA-256 und Zeitstempel von Certum (`http://time.certum.pl`), damit die
   Signatur auch nach Ablauf des Zertifikats gültig bleibt; danach `signtool verify /pa /all`. Die Authenticode-Signatur
   muss **vor** der eigenen Signatur kommen, weil sie die Datei verändert.
   - Zertifikat: Certum „Open Source Code Signing in the Cloud“ (seit 2026-11 ausgestellt, ein Jahr gültig).
     SimplySign Desktop muss verbunden sein (Anmeldung mit einem Code aus der SimplySign-App), dann liegt das
     Zertifikat im Speicher des Benutzers. Fingerabdruck:
     `Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter`.
   - `signtool.exe` kommt mit dem Windows SDK; das Skript sucht es selbst, `PATH` ist nicht nötig.
   - Blockiert Smart App Control beim Bauen eine Datei unter `target\` (Abschnitt 4), den genannten Ordner löschen und
     das Skript noch einmal starten.
2. Die fertige `setup.exe` auf den Linux-Laptop holen (z. B. als Anhang eines Entwurfs-Releases, über das NAS oder
   einen USB-Stick) und dort vom Nutzer mit dem Herausgeber-Schlüssel signieren:
   `ssh-keygen -Y sign -f <Schlüssel> -n opensecagent opensecagent-<version>-x64-setup.exe` (ergibt `.sig`). Vorher die
   SHA-256 mit der Ausgabe des Skripts vergleichen; genaue Befehle in Abschnitt 0, Schritt 6.
3. Auf dem Laptop in opensecmon `dev/agent-packages.sh <Ordner>` (prüft Namen und Signatur gegen
   `keys/allowed_signers`), dann das opensecmon-Paket bauen. Ein neuer Agent kommt so mit dem nächsten
   opensecmon-Paket zu den Anwendern.

Ohne Authenticode-Signatur warnt SmartScreen, und Smart App Control kann den Installer ganz blockieren; für eigene
Tests reicht die unsignierte Fassung (Smart App Control aus oder Testrechner ohne). Mit Signatur kann SmartScreen
anfangs trotzdem warnen, bis der Installer genug Reputation hat; Smart App Control lässt Dateien mit gültiger
Signatur einer vertrauenswürdigen Zertifizierungsstelle laufen.

**Was der Installer tut:** installiert `opensecagent.exe` und `opensecagent-enroll.exe` nach
`Program Files\opensecagent`, hält bei einem Update vorher den Dienst an (`net stop`), richtet ihn danach mit
`service-install` ein und startet ihn (Ordner `%ProgramData%\opensecagent` mit Zugriffsliste). Ist der Rechner noch
nicht angemeldet, öffnet er am Ende den Anmeldedialog (ohne zweite UAC-Abfrage, Setup hat schon Administratorrechte);
Abbrechen heißt später anmelden über „Bei opensecmon anmelden“ im Startmenü (UAC, dann derselbe Dialog). Der Dialog
nimmt den Code aus der Zwischenablage: in opensecmon „Kopieren“, dann „Anmelden“; liegt schon ein Code dort, sagt er es
gleich. Die Anmeldung entfernt auch das alte PowerShell-Skript (geplante Aufgabe `opensecmon-agent`, Ordner
`%ProgramData%\opensecmon-agent`). Ohne Fragen:
`opensecagent-<version>-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /CODE=osa1_…` (der Code geht über eine Datei im
temporären Ordner von Setup an das Programm, nicht über dessen Kommandozeile; ohne `/CODE` kein Dialog). Die
Deinstallation entfernt Dienst, Anmeldung und den Ordner des Agenten; der Rechner bleibt in opensecmon, bis er dort
gelöscht wird. `opensecagent-enroll.exe` ist ein kleines Fensterprogramm ohne Konsole, das per Manifest
Administratorrechte verlangt und `opensecagent.exe enroll-dialog` startet; der Dialog selbst (Aufgabendialoge von
Windows, `src/windialog.rs`) braucht die Common Controls 6 aus dem Manifest beider Programme
(`packaging/windows/opensecagent.manifest`, eingebunden in `build.rs`).

## 7. Zurück auf den Linux-Laptop

Commits wie gewohnt pushen (klein, Englisch, `git commit -s`). Auf dem Laptop danach `git pull` in `opensecagent`;
der Stand steht in `PLAN.md`. Die Zusammenfassung in der Projektübersicht auf dem Laptop wird dort nachgezogen.
