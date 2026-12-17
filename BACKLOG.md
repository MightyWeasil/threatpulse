# ThreatPulse backlog

## Next update
(Nothing open. Add new requests here.)

## v0.4.0 items (all done 17 Dec 2026), requested 12-14 Dec 2026 after testing v0.3.0
1. **Rename the "AI model" settings menu to "Local AI Model"** (left sub-nav entry and the section heading).
   - Code: `ViewModels/SettingsViewModel.Navigation.cs` (section names), `Views/Settings/AiModelSection.axaml` (heading).
2. **"Which AI handles each task" at the bottom of both AI menus.** Show the routing block (CVE summaries, News summaries, Daily briefing, Ask AI → Local / Claude Code / Claude API / OpenAI / ...) at the bottom of **Local AI Model** and of **Cloud AI**, both editing the same settings.
   - Code: move the routing XAML out of `Views/Settings/CloudAiSection.axaml` into a shared `Views/Settings/AiRoutingPanel.axaml` UserControl (DataContext = SettingsViewModel, same `Routing` rows incl. the Claude Code usage warnings) and place it at the end of both `AiModelSection.axaml` and `CloudAiSection.axaml`. Both instances bind the same view-model rows, so a change in one shows in the other.
   - Update screenshot tests for both sections.
3. **"Report a bug" section in Settings** (requested 13 Dec 2026). A new entry in the Settings menu (between General and About):
   - Form: short title, "What happened?", "What did you expect?", "Steps to reproduce" (optional), and a checkbox "Include diagnostic info" (on by default).
   - Diagnostic info is gathered automatically and shown to the user before sending (read-only preview): app version, Windows version, detected RAM/GPU, local AI mode + model, AI routing, which feeds failed in the last sync, and the last ~200 lines of `threatpulse-<date>.log` + `llama-server.log`. **Redact secrets** first: API keys, SMTP password, the engine's per-start key, email addresses, user name in paths (`C:\Users\<name>` -> `C:\Users\<user>`).
   - Send options:
     - **"Open on GitHub"** (default): opens `https://github.com/MightyWeasil/threatpulse/issues/new` in the browser with title and body pre-filled (URL query `title`, `body`, `labels=bug`; keep the URL under ~7,000 characters, so the log excerpt goes to the clipboard / a file instead, with a note "paste the copied log below"). Needs a free GitHub account; say so on the button's tooltip.
     - **"Email the report"**: only shown when SMTP email is set up; sends the report with the full diagnostic file attached.
     - **"Save report as file"**: writes a `.txt` (or `.zip` with logs) to Documents for sending any other way.
     - **"Copy to clipboard"**.
   - Add a GitHub issue form `.github/ISSUE_TEMPLATE/bug_report.yml` with the same fields so reports filed directly on GitHub look the same, and `config.yml` pointing feature requests to Discussions or a separate template.
   - Also reachable from: the tray menu ("Report a bug..."), and the "Copy details" link after an AI failure (pre-fills the form with that error).
   - Code: `Views/Settings/ReportBugSection.axaml`, `ViewModels/SettingsViewModel.ReportBug.cs`, a `DiagnosticsCollector` + `Redactor` in Core (unit-test the redaction with fake keys/paths), navigation entry in `SettingsViewModel.Navigation.cs`.
4. **CVE page layout for actively exploited CVEs** (requested 13 Dec 2026). When a CVE opened from the Live feed is in CISA KEV, the page order must be:
   1. the **"Actively exploited"** banner (date added to KEV, ransomware use, CISA due date) – the only thing above the summary;
   2. the **AI summary** (with model name, or "Summarise now" if there is none yet);
   3. then everything else as today: header details (ID, CVSS, EPSS, vendor/product), Recommended action / Fix section, description, CVSS vector, references, related news, Ask AI.
   - For CVEs that aren't actively exploited: keep the AI summary as the first content block under the ID/title line (confirm with the user if unsure).
   - Code: `Views/CveDetailView.axaml` (reorder blocks; move the KEV pill into a full-width banner), `ViewModels/CveDetailViewModel.cs`. Update the `detail` screenshot tests (KEV and non-KEV).
5. **Mark as read / Hide on Live feed CVE entries** (requested 13 Dec 2026).
   - **Right-click menu** on each CVE card (and keyboard: Menu key / Shift+F10): **Mark as read** (toggles to **Mark as unread**), **Hide** (toggles to **Unhide** when shown via Show hidden), plus Open, Copy CVE ID, Open in NVD.
   - **Mark as read**: the card stays in the list but is greyed out (reduced opacity, no unread dot, no alert marker). Uses the existing `IsRead` column (`ICveRepository.MarkReadAsync`).
   - **Hide**: the card disappears from the Live feed (and Exploited now, if hidden there). New `IsHidden` column on `cves` (schema v3 migration, in place), `ICveRepository.SetHiddenAsync(id, bool)`, `FeedQuery.IncludeHidden` (default false) honoured by `QueryAsync`, `GetKevAsync`, counts and the tray's unread-critical count. Hidden CVEs still raise alerts if they later become exploited (or: unhide automatically when a CVE newly enters KEV – decide; default: unhide and alert).
   - **"Show hidden" checkbox** in the Live feed filter bar (top of page): when ticked, hidden CVEs appear with a "Hidden" tag and reduced opacity so they can be unhidden. Remembered in `AppSettings`.
   - Bulk: "Mark all as read" button for the current filter; multi-select (Ctrl/Shift+click) with the same right-click actions is a nice-to-have.
   - Apply the same Mark as read / Hide to **news** entries for consistency (news already has `IsRead`; add `IsHidden` to `news`).
   - Tests: repository (hide/unhide, query filter, migration from v2), view-model (context menu commands, greyed state), screenshot of the context menu open and of Show hidden on.
6. **Idle unload default = 2 minutes** (requested 13 Dec 2026). Already the code default since v0.2.0 (`AppSettings.EngineIdleUnloadMinutes = 2`), and the user's PC is on 2. Still to do:
   - One-time settings migration: settings files saved by v0.1.x contain the old default `10`; on first start of the new version, change an explicit `10` to `2` unless the user picked 10 in Settings after v0.2.0 (add `SettingsVersion` to `AppSettings`; migrate when it's missing/old).
   - Show "(default)" next to "2 minutes" in the dropdown, and add a "Reset to defaults" link for the AI model section.
   - Verify on Windows that the engine really unloads after 2 minutes idle (log line "Unloading llama-server after ...") and after the summary queue drains.
7. **First run: let the user choose the model and where to store it** (requested 13 Dec 2026). No automatic download on a new install.
   - The first-run window gets a "Local AI model" step: the four tiers (2B / 4B / 9B / 27B) as cards with download size, disk needed, what this PC can run, and "Recommended for this PC" on the best fit (`IModelCatalog.Recommended`). Also offer "Use my own (Ollama / llama.cpp / LM Studio)" and "Skip for now – no AI summaries until I pick one".
   - **Storage location**: shows the default folder (`%LOCALAPPDATA%\ThreatPulse\models`) with free space, and a "Change..." button (folder picker). Warn if the drive lacks space for the chosen model (+10 % margin), and if the folder is on a network drive or a OneDrive/Dropbox-synced folder (slow; sync would upload GBs).
   - Download starts only after the user confirms; the app is usable meanwhile (status in the top bar).
   - The offline installer (`--offline`, model bundled) still works: if a bundled model is found, preselect it ("Already included – no download") but still ask for the storage location.
   - Upgrades from earlier versions: don't show this step again if a model is already installed.
8. **Change where AI models are stored, from Settings** (requested 13 Dec 2026).
   - Settings → Local AI Model: "Model folder" row with the current path, size used, free space, "Change..." and "Open folder" buttons.
   - Changing it offers to **move** the installed models to the new folder (progress bar, cancel, verify SHA-256 after copy, then delete the old copies) or to **start empty** there. Stop the engine first; restart it after.
   - New `AppSettings.ModelsDirectory` (null = default); `AppPaths`/`ModelStore` read it instead of the fixed path; `SeedBundledModels` and the engine use it too.
   - Edge cases: folder not writable, drive removed/unplugged at start (show "Model folder not found – choose again", don't crash), path with non-ASCII characters (llama-server must still open it), same folder chosen again.
   - Tests: ModelStore with a custom folder, move with hash check, missing-folder handling.
9. **Daily briefing email shows as one block of plain text** (reported 13 Dec 2026).
   - **Cause** (`Core/Alerts/EmailNotifier.cs`, `EmailMessageBuilder.BuildBriefing`): the HTML part is the raw Markdown, HTML-escaped, inside one `<div style="white-space:pre-wrap">`. Gmail/Outlook ignore that CSS, so line breaks collapse into one paragraph and the Markdown markers (`#`, `**`, `-`) show literally. The plain-text part is also raw Markdown.
   - **Fix**: convert the briefing Markdown to real HTML – headings (`<h2>`/`<h3>`), bullet and numbered lists, bold/italic, paragraphs, links – with **inline styles only** (email clients strip `<style>` blocks) and a simple 640 px-wide table layout that works in Gmail, Outlook (desktop + web) and Apple Mail, light and dark mode.
     - Use Markdig (`Markdig` NuGet, MIT) or move the app's existing `Controls/MarkdownView` parsing into Core so app and email render the same way; sanitise the output (model text is untrusted: no raw HTML, scripts or remote images pass through).
     - Make CVE IDs clickable (`https://nvd.nist.gov/vuln/detail/{id}`) and show severity/"Actively exploited" as small coloured labels, matching the app.
     - Header with date and "ThreatPulse daily briefing"; footer with "Open ThreatPulse" note and how to turn the email off.
     - Plain-text part: readable text with Markdown markers removed (`#`/`**` stripped, bullets as "- ", blank lines between sections), so clients that show text only still look right.
   - Also apply the same HTML rendering to the alert emails (`BuildAlerts`), so all ThreatPulse emails look consistent.
   - Tests: builder output for a sample briefing (headings/lists/bold become HTML tags, no raw `**`/`#` in either part, HTML is escaped/sanitised, CVE links present); send one real test to a Gmail and an Outlook mailbox and look at both (desktop + phone).
10. **Alerts for an existing CVE must say what changed, and clicking one must show it** (reported 14 Dec 2026). Today an alert for a CVE that was already in the feed doesn't explain what triggered it, and opening it just shows the CVE page.
   - **Record the trigger.** When `SyncEngine` decides a CVE "materially changed" (or KEV/EPSS/MSRC/NVD merges change it), store the change as data, not just the new values: field, old value, new value, source, time. New `cve_changes` table (schema migration: `CveId`, `Field`, `OldValue`, `NewValue`, `Source`, `ChangedAt`, `AlertId`) and add `IReadOnlyList<CveChange> Changes` to the `Alert` record (Models.cs) so each alert carries its reasons; persist them in `alerts.json` with the inbox.
     - Fields to track: added to CISA KEV (+ ransomware use, due date), CVSS score/severity up or down, EPSS crossed a threshold or rose sharply, fix now available / Recommended action changed (KB, fixed version), new affected vendors/products (watchlist match), description changed, new references (exploit/PoC links), related news story linked, rejected/withdrawn.
   - **Notification text names the reason** in the title, e.g. "CVE-2026-1234 is now actively exploited", "CVE-2026-1234: severity raised 7.5 → 9.8 (Critical)", "CVE-2026-1234: fix available – KB5071234", "CVE-2026-1234: EPSS up to 62%". Several changes: the most important first + "and 2 more changes". Same wording in the bell panel, toasts and emails.
   - **Clicking the alert opens the CVE page with the change highlighted:**
     - A "What's new" banner at the top (directly under the "Actively exploited" banner from item 4, above the AI summary): each change as a line with old → new and when it happened, e.g. "Added to CISA KEV · 14 Dec 2026 (ransomware use: known)", "CVSS 7.5 → 9.8".
     - The changed fields on the page get an accent outline and a small "NEW" tag (severity pill, EPSS chip, Recommended action/Fix section, description, new reference links, new related news), and the page scrolls to the first one.
     - Highlights stay until the user has viewed the page (or clicks "Dismiss"); opening the same CVE from the feed later shows a quieter "Updated 14 Dec – see changes" link instead.
     - A "Change history" section at the bottom of the CVE page lists all recorded changes for that CVE, newest first.
   - **Live feed:** cards for CVEs with unseen changes show an "Updated" tag with a one-line reason ("now exploited", "severity raised") next to the existing alert marker.
   - Re-summarise automatically when the description changed or the CVE entered KEV, so the AI summary matches the new facts (mark the summary "updated").
   - Tests: change detection per field (and no change recorded for cosmetic lastModified bumps), alert wording, migration, detail view-model highlight state, screenshot of the detail page with the "What's new" banner and highlighted fields (light + dark).

## Done
- v0.2.0 (12 Dec 2026): items 0-8 below (gaming pause/FPS fix, tooltips, watchlist chips, resizable Exploited columns, GitHub auto-updates, cloud providers, "Use my own" local model, severity checkboxes, Recommended action).
- v0.4.1 (17 Dec 2026): fix: older CVEs newly added to CISA KEV (e.g. CVE-2026-58072, Veeam) were in the briefing but not in the Live feed; the date window now counts KEV addition and important changes, search covers all dates, cards say "Added to KEV <date>", no false "new product" change for differently spelled product names.
- v0.4.0 (17 Dec 2026): items 1-10 of the v0.4.0 list above (Local AI Model rename, routing panel in both AI menus, Report a bug, KEV page order, Mark as read / Hide / Show hidden, 2-minute idle default migration, first-run model and folder choice, model folder in Settings, formatted HTML emails, change tracking with "What's new"). Also: postponed briefing while gaming logged as info.
- v0.3.0 (12 Dec 2026): custom news feeds, alert bell + feed marker + sound, SMTP email alerts, Ollama empty-output fix, Live feed sort, Settings split into sections, Claude Code tile with installer and usage disclaimer.

---
## Earlier items (all done)
Requested 12 Dec 2026 after testing v0.1.5. Notes say where in the code each change goes.

## 0. FIRST PRIORITY: games capped around 140 fps while ThreatPulse runs in the background
Reported 12 Dec 2026 (RTX 4080, XG27AQWMG monitor). Frame rate / refresh seems stuck near 140 fps with ThreatPulse open in the background.

Evidence so far: the local AI engine (`llama-server.exe`, Vulkan, model in GPU memory) starts on the GPU whenever a refresh brings new items to summarise. The log shows it starting at 15:40, and it then stays loaded for 10 min (`EngineIdleUnloadMinutes`) before unloading.

Suspects, in order:
1. **Local AI on the GPU** competing with the game (GPU time + ~2 GB VRAM + a Vulkan context). Test: game with ThreatPulse running vs. Settings → AI routing off / engine unloaded.
2. **Avalonia window rendering every frame:** a running animation (sync spinner, progress bar, notification fade) keeps the compositor busy at the display rate even when the window is behind the game. Test: game with ThreatPulse hidden to tray vs. minimised vs. window open behind the game.
3. **GPU-accelerated window composition interfering with G-Sync / flip model** of the game (windowed/borderless games especially). Test: start with software rendering (`Win32PlatformOptions { RenderingMode = [Win32RenderingMode.Software] }`) and compare.

Fixes to build:
- **Pause local AI while gaming / full screen:** detect with `SHQueryUserNotificationState` (`QUNS_RUNNING_D3D_FULL_SCREEN`, `QUNS_BUSY`, `QUNS_PRESENTATION_MODE`) and, optionally, a high GPU load from another process. Unload the engine immediately when a game starts; resume summaries afterwards. Settings toggle "Pause AI while gaming or full screen" (on by default).
- **Shorter idle unload** (e.g. 2 min) and an option "Run local AI on CPU only" (`--n-gpu-layers 0`) for people who game a lot.
- **Lower engine priority:** start `llama-server` with BelowNormal process priority.
- **Stop all UI animations/timers when the window is hidden, minimised or not visible**; make sure nothing redraws while in the tray.
- **Suppress toasts during full-screen games** (same detection), queue them for later.
- Verify with a frame counter (e.g. NVIDIA overlay / PresentMon) in each of the three test states above.

## 1. Hover info for terms and controls
Tooltips on most things, especially acronyms: CVE, CVSS, EPSS, KEV / "Exploited", CWE, NVD, CPE, severity pills, "Summary pending", model tiers.
- Add `ToolTip.Tip` in `src/ThreatPulse.App/Views/*.axaml`; keep the texts in one resource file (e.g. `Styles/Glossary.axaml`) so wording is consistent.
- Example: EPSS = "Exploit Prediction Scoring System: estimated chance this CVE is exploited in the next 30 days (FIRST.org)".

## 2. Watchlist: pick common vendors instead of typing
Settings → Watchlist: selectable chips for the most common vendors (same set as first-run: Microsoft, Google, Apple, Cisco, Fortinet, Palo Alto Networks, Ivanti, VMware, Citrix, Linux, Oracle, Adobe, plus e.g. SAP, Atlassian, Juniper, SonicWall, F5, Zoho, WordPress, Mozilla).
- Better: suggest from vendors actually in the database (`SELECT Vendors FROM cves`, count, top 50) as an autocomplete on the text box.
- Code: `SettingsView.axaml` Watchlist card, `SettingsViewModel` (AddWatchCommand); reuse the chip list from `FirstRunViewModel`.

## 3. Resizable columns on "Exploited now"
- `Views/ExploitedView.axaml` uses card rows with fixed columns. Switch to a header row with `GridSplitter`s and shared column widths (`Grid.IsSharedSizeScope` / `SharedSizeGroup`), or Avalonia `DataGrid` (package `Avalonia.Controls.DataGrid`). Remember widths in settings.

## 4. Auto-updates from GitHub
- Velopack is already wired (`Program.cs`) and `tools/build-installer.sh` produces the update files.
- To do: create a GitHub repo; upload releases with `vpk upload github --repoUrl … --token …`; in the app use `UpdateManager(new GithubSource(repoUrl, null, false))`: check at startup + daily, download in background, "Restart to update" notification. Settings → General: "Check for updates" button + current version.

## 5. Claude and other AI providers
- Test connecting Claude: API key (Settings → Claude → Save + Test connection) and Claude Code (`claude -p`). Not yet tested on the PC.
- Add providers: OpenAI (GPT), DeepSeek, Google Gemini, Mistral, OpenRouter. Most are OpenAI-compatible chat APIs, so one `OpenAiCompatibleSummarizer` (base URL + key + model name) covers OpenAI, DeepSeek, OpenRouter, Mistral, and also LM Studio/Ollama.
- Code: `src/ThreatPulse.Core/Ai/` (new summarizer next to `ClaudeApiSummarizer`), `AiProviderKind` enum + routing combo boxes in Settings, keys in `ISecretStore`.
- Note: only API keys, not consumer subscription logins (same rule as Claude: third-party apps can't use claude.ai / ChatGPT subscription sign-in).

## 6. Local AI: 5th option "Use my own"
Let the user point at their own setup instead of the bundled engine:
- **Ollama:** detect `http://127.0.0.1:11434`, list installed models (`GET /api/tags`), use its OpenAI-compatible endpoint.
- **Own llama.cpp:** pick `llama-server.exe` and a `.gguf` model file (file pickers), or enter the URL of an already running server.
- **LM Studio:** URL `http://127.0.0.1:1234/v1`.
- Code: new `ModelTier.Custom` / `ModelInfo` from a picked file; `LlamaServerEngine` already accepts a server path; for an external server add an `ExternalEngine : ILocalEngine` that only holds a BaseUrl (+ optional key). Settings → AI model: 5th card "Use my own".

## 7. Severity filter: tick any combination
Replace the "Medium and up" dropdown with a multi-select (checkbox flyout or toggle chips): Any, Low, Medium, High, Critical (+ maybe "None / not scored").
- Code: `LiveFeedViewModel` (`MinSeverityIndex` → a set of severities), `FeedQuery.MinSeverity` → `IReadOnlySet<Severity>? Severities` in `Models.cs`, `CveRepository.QueryAsync` → `Severity IN (…)`. Update `tests/ThreatPulse.App.Tests` feed test.

## 8. "Recommended Action" line on High and Critical entries
Show one line on each High/Critical CVE card (and on the detail page) saying exactly what to install, e.g.
"Recommended Action: Install update KB5071234" or "Recommended Action: Install version 16.1.1 or higher".
Build it from structured data first, and use AI only as a labelled fallback:
1. **CVE List V5** `containers.cna.affected[].versions[]`: an entry with `lessThan: "16.1.1"` (status affected) → "Install version 16.1.1 or higher". Already downloaded in `CveJson5.Parse`; currently only vendor/product is kept.
2. **NVD** `configurations` CPE matches with `versionEndExcluding` → same wording (`NvdClient.ParsePage`).
3. **Microsoft** CVEs: KB numbers from the MSRC CVRF API (`https://api.msrc.microsoft.com/cvrf/v3.0/updates`, then the monthly document; `Remediations` with `Type=VendorFix` give KB articles and fixed builds per product). Show the KB for the user's own Windows version first if the app knows it.
4. **CISA KEV** `requiredAction` (often generic "Apply mitigations per vendor instructions") as a secondary line.
5. **Fallback:** the local model reads the description and reference titles and fills a `fixed_version` / `kb` field in the existing JSON schema. Show it with a small "AI-extracted, verify" marker and the vendor advisory link.
- Store as new columns `RecommendedAction` + `RecommendedActionSource` (cna, nvd, msrc, kev, ai) in `cves` (schema migration in `SqliteDatabase`); add to `CveRecord` in `Models.cs`.
- UI: `LiveFeedView.axaml` CVE card shows the line when Severity >= High (bold label, wraps to one line, tooltip shows the source); `CveDetailView.axaml` shows all affected products with their fixed versions.
- Tests: parsing of `lessThan` / `versionEndExcluding` / MSRC remediation fixtures.

## Also noted during testing
- Medium/Low CVEs show "Summary pending" forever (only exploited + High/Critical get automatic summaries). Make the label clearer ("Original description") and add a "Summarise now" button on the CVE detail page.
- Not yet tested on Windows: tray right-click menu (Pause alerts, Refresh now), the daily briefing (07:00), "Ask AI" panel.
- Before sharing publicly: code-signing certificate (Azure Trusted Signing is cheapest) so installs don't show the SmartScreen warning.

---

# Related project: ThreatPulse Mobile (Android + iOS)
Requested 14 Dec 2026. A phone version of ThreatPulse: same feed of new CVEs, actively exploited vulnerabilities and security news, watchlist alerts as phone notifications, and the daily briefing. Planning notes, not started.

## Decisions needed before starting
1. **Platforms:** Android only first (cheaper, faster: Google Play one-time $25 fee, sideloading possible), or Android + iOS together (Apple Developer Program $99/year, a Mac or cloud Mac build for iOS, App Store review).
2. **Standalone vs. companion:**
   - **Standalone:** the phone fetches the public feeds itself. Simple, no server, but background refresh is limited by Android/iOS battery rules (iOS may run it only a few times a day), so alerts can be late.
   - **Companion to the desktop app:** the PC does the work (sync + local AI) and the phone shows the results and gets alerts. Needs a way for the phone to reach the PC (a small relay/sync service, or a LAN-only mode), which means hosting and security work.
   - **Small cloud backend:** one server runs the sync for all users and sends real push notifications (Firebase Cloud Messaging / Apple Push). Best alerts, but ongoing hosting cost and a privacy policy.
3. **AI summaries on the phone:** local models are too heavy for most phones (a 0.8B–2B model needs 1–2 GB RAM and drains battery). Options: show the source text only; use the user's cloud API key (Claude/OpenAI/…); get summaries from the desktop app or backend.
4. **Repo:** separate `threatpulse-mobile` repo, or a `src/ThreatPulse.Mobile` project in this repo sharing `ThreatPulse.Core` (recommended: same repo, shared Core).

## Suggested approach
- **Tech:** Avalonia also targets Android and iOS, so the mobile app can reuse `ThreatPulse.Core` (feeds, database, sync, alert rules, Recommended action, cloud summarisers) and much of the UI code and styling. Alternative: .NET MAUI (also reuses Core, native controls). Avoid a rewrite in another language.
- **Core changes for mobile:** make the CVE List step optional (its 26 MB delta log is too heavy on mobile data) and rely on NVD + KEV + EPSS + RSS; cap the database size (e.g. last 30 days); Wi-Fi-only option for big downloads; no `llama-server`/local engine on mobile (`LocalEngineSwitch` mode "None").
- **Screens:** Live feed (CVE / News tabs instead of a split view), Exploited now, CVE detail (Actively exploited banner + AI summary on top, Recommended action), Briefing, Watchlist, Settings (feeds, notifications, cloud AI keys stored in the Android Keystore / iOS Keychain).
- **Notifications:** Android WorkManager periodic job (≥15 min) + local notifications; iOS BGAppRefreshTask (best effort). Real-time push only with a backend (decision 2).
- **Phases:**
  1. Android standalone MVP: feed, CVE detail, watchlist, local notifications, no AI (source text only) – install by APK from GitHub Releases for testing.
  2. Cloud AI summaries with the user's own key; daily briefing.
  3. Google Play release (store listing, privacy policy, data-safety form).
  4. iOS build + App Store, and/or companion/backend mode depending on decision 2.
- **Testing:** Android emulator in CI (GitHub Actions), real-device test on the user's phone; screenshot tests like the desktop app.
