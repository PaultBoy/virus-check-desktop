# Update checker, in-app update status and per-user installer with context menu

Objective: check GitHub Releases automatically and from a button, show in the UI
whether the app is up to date, download the published installer after verifying
its SHA-256, and ship an installer that adds context-menu entries to scan files
and folders.

Branch: `main`. Delivery: work-unit commits on main, tag release. Runner: `cargo test --workspace`.

## Specs

S1. Automatic update check at startup on a background thread (non-blocking, no scan data sent) and a manual **Check for updates** button. Smoke mode (`VCD_SMOKE`) skips the automatic request. The check reads `https://api.github.com/repos/PaultBoy/virus-check-desktop/releases/latest` with a `VirusCheckDesktop/<version>` User-Agent.

S2. Version comparison parses `vMAJOR.MINOR.PATCH` numerically: a newer latest release means an update is available; equal or older means up to date. Malformed release tags return a clear error.

S3. The status bar shows the update state: checking, up to date (with the current version), update available (with the latest version) and a **Download** button, downloading, downloaded with an **Install** button, or an error with a retry button. Labels are localized in English and Spanish. Install is disabled while a scan or detonation is busy.

S4. Download fetches the release installer asset (`VirusCheckDesktop-Setup-*.exe`), verifies the asset's `sha256:` digest reported by the GitHub API, and fails closed when the installer or digest is missing or the hash does not match. Files are saved under `%LOCALAPPDATA%\VirusCheckDesktop\updates`. **Install** launches the verified installer; Inno Setup closes and restarts the running app.

S5. The GUI executable accepts path arguments (`virus-check-desktop.exe <path>...`) and starts scanning those files or folders at startup through the existing scan flow.

S6. The Inno Setup 6 installer (`installer/VirusCheckDesktop.iss`, built by `installer/build.ps1`) installs per user without administrator rights into `{localappdata}\Programs\Virus Check Desktop`, includes the GUI, the CLI, README and LICENSE, creates a Start Menu shortcut, offers an optional desktop icon, ships an uninstaller, carries the app icon and VersionInfo metadata, and outputs `VirusCheckDesktop-Setup-<version>.exe`.

S7. The installer registers HKCU context-menu entries for files (`*\shell`), folders (`Directory\shell`) and folder backgrounds (`Directory\Background\shell`): localized verb (English `Scan with Virus Check Desktop`, Spanish `Analizar con Virus Check Desktop`), icon, `MultiSelectModel=Player` for files and folders, and a command launching `"{app}\virus-check-desktop.exe" "%1"` (or `"%V"` for folder backgrounds). The entries are an installer task (checked by default), skipped in silent installs when the task is disabled, and removed by uninstall.

S8. CI builds the installer in its own job from the test job's binaries, silently installs and uninstalls it on the runner to assert the installed files and the context-menu registry entries exist and are removed, and uploads the installer artifact. The release job publishes the installer alongside `vcd.exe` and `virus-check-desktop.exe`. The README documents installation, updates, command-line paths and building the installer. Version bumps to 0.12.0.

S9. Verification: unit tests for version comparison, release parsing, installer selection and digest validation; i18n tests; fmt/clippy/workspace tests; a real launch with a path argument showing the scan and the update status; installer build and silent install/uninstall in CI; Defender scan of the canary artifacts including the installer before tagging; release asset hashes recorded.

S10. When a newer release exists, a modal prompt opens automatically on startup and after a manual check. It offers **Download and install** (download the verified installer, then open it) or **Not now** (decline; the status bar keeps the available version and the check button reopens the prompt by checking again). No inline Download/Install button remains in the main window; download failures show in the prompt with Retry and Not now; Escape declines when no download is running.

## Tasks

- T1 Core update module in `crates/vcd-core/src/update.rs`: pure version/release parsing, GitHub API check via the existing download helpers, verified installer download, tests. S1-S4. Done.
- T2 App plumbing: startup path arguments, update state/events/threads, status-bar controls, English/Spanish strings and tests. S1-S5. Done.
- T3 Installer: `.iss`, `build.ps1`, `.gitignore`, README, version 0.12.0. S6, S7. Done.
- T4 CI installer job with silent install/uninstall smoke, installer artifact, release publishing. S8. Done.
- T5 Verify and release: captures, tests, canary plus Defender scan of all assets, tag v0.12.0, hashes in the log. S9. Done (v0.12.0).
- T6 Update prompt on startup and manual check; remove inline Download/Install buttons. S10. Done.
- T7 Verify and release v0.12.1: captures, tests, canary plus Defender scan, tag, hashes. S10. Pending.

## Log

L1. User request (2026-12-17): "En primer lugar, gracias por todo el trabajo hasta la fecha. Luego, me gustaría añadir al programa un comprobador de actualizaciones, tanto automático como en botón, que te permita descargar una nueva versión si está disponible. También me gustaría que la interfaz indicase si el programa está actualizado o no. Además, me gustaría crear una versión instalable de este programa, la cual añada una opción en el menú contextual para poder analizar archivos y carpetas sin buscar el ejecutable tú."

L2. Implemented the core updater in `crates/vcd-core/src/update.rs`: numeric `vMAJOR.MINOR.PATCH` comparison, latest-release JSON from the GitHub API fetched with the existing bounded download helpers (`VirusCheckDesktop/<version>` User-Agent), selection of the `VirusCheckDesktop-Setup-*.exe` asset, HTTPS-only URL and 64-hex `sha256:` digest required, and installer download to `%LOCALAPPDATA%\VirusCheckDesktop\updates` reusing an existing matching file and verifying the digest before returning it. Release failures/timeouts are not cached or hidden; unknown/malformed versions, a missing installer and a missing digest are clear errors. 5 new core tests (306 total, 3 ignored).

L3. Implemented the app side: `virus-check-desktop.exe <path>...` passes startup paths to the existing scan flow; the app checks for updates automatically on startup on a detached thread (skipped with `VCD_SMOKE`) and from the status-bar button, with status-bar states for checking, up to date (current version), available (latest version + Download), downloading, downloaded (Install), and error. Install is disabled while a scan/detonation is busy; the status bar repaints while work is pending; a smoke-only `VCD_SMOKE_UPDATE` hook renders chosen states for captures. English/Spanish strings added and asserted. Real launch with `benign-probe.cmd` as an argument scanned the file and showed `Actualizado (v0.12.0)` + `Buscar actualización`; smoke captures show `Descargar Actualización disponible: v99.0.0` and `Instalar Actualización descargada`.

L4. Added the Inno Setup 6 installer (`installer/VirusCheckDesktop.iss`, `installer/build.ps1`): per-user (`PrivilegesRequired=lowest`, no admin) under `{autopf}\Virus Check Desktop` (= `%LOCALAPPDATA%\Programs`), GUI + CLI + README + LICENSE, Start Menu shortcut, optional desktop icon, uninstaller, icon and VersionInfo metadata, and HKCU context-menu verbs for files (`*\shell`), folders (`Directory\shell`) and folder backgrounds (`Directory\Background\shell`) with English/Spanish labels, icon, `MultiSelectModel=Player`, and `%1` / `%V` commands. The CI `installer` job builds it from the test artifact, silently installs it into a temp directory, asserts the installed binaries, the three registry verbs/commands and the uninstaller, then uninstalls silently and asserts the verbs and app are gone; the release job publishes the setup alongside both binaries. README, `.gitignore` (`/dist/`) and version 0.12.0 updated.

L5. Independent review of b4d1480: one blocker — the `VCD_SMOKE_UPDATE` fake states kept their controls live, so Download could try `example.invalid` and Install could spawn `C:\Users\Public\VirusCheckDesktop-Setup-99.0.0.exe` if present. Fixed with an `update_smoke` flag that makes `start_update_check`, `start_update_download`, `launch_update_installer` and the control action block inert while the smoke override is set. Advisory: `safe_asset_name` now rejects `:` (drive-qualified names) with a probe; the `--ssl-no-revoke` trust assumption on the API JSON stays the previously accepted residual. 306 core tests (3 ignored), 28 app; fmt/clippy clean. The first edit of the hook missed the `app.update_smoke = true;` assignment; the reviewer caught it on recheck and it was added in `c198f6e`; re-review of `c198f6e` is clean.

L6. Release. v0.12.0 (tag `v0.12.0`, final commit c198f6e), CI run 50148954751 passed (test + installer job: Inno Setup built the setup, silent install/uninstall verified the installed files, the three HKCU context-menu verbs and commands, the uninstaller, and their removal) and its canary artifacts scanned clean before tagging; release run 50151691080 published. `vcd.exe` SHA-256 `56e6bd0ef70cb18ad2e8bd3c1c8e50e3c50ebe316ead8c324ed45ed69c51e6db` (19,072,000 bytes), `virus-check-desktop.exe` SHA-256 `187c8c8e19af328c4be4368a620fea69f9bf546684ffae01a99722cbe9fdde73` (29,721,088 bytes) and `VirusCheckDesktop-Setup-0.12.0.exe` SHA-256 `d1c8f32ecd2f0b27e2d5e092c0b6b08d7ccf9721d03af2672060750b991026fc` (13,638,412 bytes). All three report FileVersion 0.12.0 and scan clean with Defender 1.465.34.0; the GitHub asset digests match the local downloads. The installer was built and silently installed/uninstalled in CI; it was not installed on this machine.

L7. User request (2026-12-17): "Un cambio al programa: si hay una nueva actualización, un nuevo prompt para descargarlo debería aparecer al arrancar. En ese prompt, tienes la opción de descargar e instalar la actualización desde el programa, o tienes la opción de declinar la actualización (cancelar). Si pulsas el botón de buscar actualizaciones, el prompt debería aparecer, en vez del botón de 'Instalar actualización' en la ventana principal".

L8. Implemented the modal update prompt (`update_dialog`): `UpdateUi::Available { info, prompt }` with `prompt: true` whenever a check (automatic at startup or the status-bar check) finds a newer release, so both routes open the same prompt; **Descargar e instalar** (`update_prompt_accept`) starts the verified download and, when it finishes, `drain_update_events` launches the installer automatically; **Ahora no** (`not_now`) clears `prompt` and leaves the status bar showing `Actualización disponible: vX` plus the check button, which re-checks and reopens the prompt. `UpdateUi::Downloading { info }` shows a spinner in the prompt; download or launch errors move to `Failed { error, retry: Some(info) }`, shown in the prompt with **Reintentar** and **Ahora no**; Escape declines when not downloading. Removed the inline Download and Install buttons from the status bar (status text + check button remain) and the obsolete `update_download`/`update_install` strings. The prompt waits while the ClamAV or sandbox modal is open; the smoke hook covers available/declined/downloading/download_error/downloaded/failed states and stays inert. i18n tests updated; 306 core tests (3 ignored), 28 app; fmt/clippy clean. Bump to 0.12.1.
