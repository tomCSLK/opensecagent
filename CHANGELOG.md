# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] - 2026-12-29

First release. Earlier versions (0.1.1, 0.1.2) came only with the packages of opensecmon; "Fixed" and "Security" compare
with 0.1.2.

### Added

- Security policy (`SECURITY.md`) and contribution guide (`CONTRIBUTING.md`).
- Project plan, license (AGPL-3.0-or-later), CI (Linux and Windows, cargo deny, list of third-party licenses).
- Command line `enroll`, `report`, `status`, `inventory`, `uninstall`, `version`.
- Enrollment with the enrollment code of opensecmon (`osa1_…`); the certificate is accepted by the fingerprint in
  the code or when it is valid for the address in the system's trust store.
- Reports as JSON with gzip, only the hash when nothing changed; a revoked computer stops reporting.
- Inventory of Debian, Ubuntu and systems based on them: os-release, running kernel, pending reboot, Ubuntu Pro,
  dpkg packages.
- Snaps, and Flatpaks of the system and of all users (read from the installation folders).
- Service mode `run`: reports at the interval opensecmon names with some jitter, backs off after failures, stops
  on SIGTERM.
- Enrollment dialog for the start menu (`enroll-dialog`, zenity or kdialog, German and English) that takes the
  code from the clipboard and enrolls through pkexec; OK with an empty field looks in the clipboard again, for a
  code copied after the dialog opened.
- The enrollment removes the agent script opensecmon offered before.
- A list that cannot be read (snaps, Flatpaks, the programs of a user, store apps) does not hold back the report: it
  names the type as incomplete, and opensecmon (from 0.3.9) keeps the entries it knows. What belongs to one user stays
  for a day of reports and is left out after that; homes on network file systems are left out at once. `status` and the
  log say what is missing. Only without the package list of dpkg or the version of the system the report waits.
- The same program in two versions on one computer (two users, 32 and 64 bit) is reported once per version; opensecmon
  keeps both from 0.3.10.
- At most 1,000 entries of one user are reported, and the programs of the machine come first in a full report.
- `status` also shows an error from before sending (the inventory could not be read) as the last error.
- Debian package files: hardened systemd service, polkit action, start menu entry and icon (`dev/deb.sh`).
- Inventory of Windows: the version of Windows, the programs of the machine and of the users signed in (Uninstall
  entries), Pythons of the Python install manager (PEP 514) and the store apps of all users.
- Windows installer (Inno Setup, `dev/build-installer.ps1`), signed with Authenticode. Icon, version information and
  manifest in the programs, the C runtime is linked in statically.
- Windows service: `run` works under the service manager (LocalSystem, delayed automatic start, restarted after
  failures) and writes its lines to `opensecagent.log` in the agent's folder; hidden commands `service-install` and
  `service-uninstall` for the installer. The agent's folder `%ProgramData%\opensecagent` gets an access list for
  SYSTEM and the administrators only; a folder of that name made by another user, or a link, is refused.
- Windows enrollment dialog (`enroll-dialog`, started by `opensecagent-enroll.exe` from the start menu entry
  "Enroll with opensecmon", which asks for administrator rights): takes the code from the clipboard, enrolls with a
  progress bar and says what went wrong, in German or English (texts shared with the Linux dialog).
- The installer sets up and starts the service, opens the enrollment dialog when the computer is not enrolled yet,
  adds the start menu entry, and enrolls without questions with `/VERYSILENT /CODE=…`; uninstalling removes the
  service and the enrollment. `enroll --code-file` reads the code from a file and deletes it.
- On Windows, the enrollment removes the agent script opensecmon offered before (scheduled task and folder
  `opensecmon-agent`).
- On Windows, the programs of users who are not signed in: their `NTUSER.DAT` is read as a file with a small reader
  of the registry hive format, without loading it into the registry. The size of what is copied from a hive is
  limited, whatever its lists claim.

### Fixed

- After the clock was set back the service did not report any more until it was started again at the right time.
- A computer without a trust store (a minimal Linux without `ca-certificates`) could not enroll, not even with the
  fingerprint in the code.
- Enrolling tries whether the agent's folder can be written before it sends the code, which opensecmon takes only once.
- A revoked computer read its whole inventory every minute; `status` said "working" for one opensecmon knows again, but
  the service stayed silent. Now `status` also lifts the block.
- The service stops at once, also while it reads the inventory or waits for opensecmon. Helper programs (`dpkg-query`,
  `snap`) are stopped after 60 seconds, a reading that hangs is given up after 5 minutes.
- The late answer to a report with the old token no longer marks a new enrollment as revoked.
- Users with IDs above 60000 (directory services, systemd-homed), homes in the folder of a domain (`/home/<domain>/`),
  and on Windows the users of Entra ID were left out.
- An AppStream file of a user with an ampersand close to a character outside ASCII ended the agent.
- Snaps installed several times (`firefox_work`) were left out.
- Of a store app with several packages, always the highest version is reported.
- Damaged files of the enrollment are named in the log instead of counting as "not enrolled".

### Security

- Files of users are checked before they are opened, not after (a link could point to a device).
- The password prompt with the text of the enrollment appears only for `opensecagent enroll`.
- Texts from opensecmon are shown without control characters.
- `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659; the agent was not affected).

[Unreleased]: https://github.com/tomCSLK/opensecagent/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/tomCSLK/opensecagent/releases/tag/v0.1.3
