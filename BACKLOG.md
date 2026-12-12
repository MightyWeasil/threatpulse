# ThreatPulse backlog

Requested 12 Dec 2026 after testing v0.1.5. Notes say where in the code each change goes.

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

## Also noted during testing
- Medium/Low CVEs show "Summary pending" forever (only exploited + High/Critical get automatic summaries). Make the label clearer ("Original description") and add a "Summarise now" button on the CVE detail page.
- Not yet tested on Windows: tray right-click menu (Pause alerts, Refresh now), the daily briefing (07:00), "Ask AI" panel.
- Before sharing publicly: code-signing certificate (Azure Trusted Signing is cheapest) so installs don't show the SmartScreen warning.
