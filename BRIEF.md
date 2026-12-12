# ThreatPulse – build brief for contributors

ThreatPulse is a Windows desktop app (Avalonia 11.3, .NET 10) that tracks new CVEs, actively exploited
vulnerabilities and security news, stores them in local SQLite, and shows them in a dated feed with short
AI summaries. Summaries come from a **bundled local model** (llama.cpp `llama-server.exe` + Qwen3.5 GGUF)
by default; Claude (API key, or the user's installed Claude Code via `claude -p`) is an optional upgrade.

## Layout
- `src/ThreatPulse.Core` – all logic (net10.0, cross-platform, unit-testable on Linux)
  - `Models/` shared models · `Data/` SQLite repos · `Feeds/` feed clients · `Sync/` sync engine
  - `Alerts/` alert rules · `Ai/` summarisers + router · `LocalAi/` hardware probe, model catalog/store, engine host
- `src/ThreatPulse.App` – Avalonia UI (WinExe, assembly name `ThreatPulse`)
- `tests/ThreatPulse.Core.Tests` – xUnit tests, fixtures in `Fixtures/`

## Shared contracts (do not change signatures without saying so in your final report)
`Models/Models.cs`, `Data/Contracts.cs`, `Feeds/Contracts.cs`, `Ai/Contracts.cs`, `LocalAi/Contracts.cs`,
`AppPaths.cs`, `Settings.cs`. Additive changes (new members, new types) are OK – list them in your report.

## Agreed concrete class names (other parts wire these up by name)
| Area | Classes |
| --- | --- |
| Data | `SqliteDatabase : IDatabase` (ctor `(string path)`), `CveRepository`, `NewsRepository`, `WatchlistRepository`, `BriefingRepository`, `KeyValueStore` (each ctor `(IDatabase db)`) |
| Feeds | `CveListClient`, `NvdClient`, `KevClient`, `EpssClient`, `RssClient` (each ctor `(HttpClient http, ILogger<T>? logger = null)`; `NvdClient` also takes `Func<string?> apiKey`) |
| Sync | `SyncEngine` – `Task<SyncResult> RunOnceAsync(CancellationToken)`, `event EventHandler<SyncProgress>? Progress`, `event EventHandler<SyncResult>? Completed`; `SyncScheduler` (timer every `AppSettings.RefreshMinutes`, catch-up on start) |
| Alerts | `AlertEngine` – `IReadOnlyList<Alert> Evaluate(IReadOnlyList<CveRecord> newOrChanged, IReadOnlyList<NewsItem> newNews, IReadOnlyList<WatchItem> watchlist, DateTimeOffset now)`; quiet-hours aware |
| LocalAi | `WindowsHardwareProbe : IHardwareProbe` (RAM via GlobalMemoryStatusEx, VRAM via DXGI; safe fallback off-Windows), `ModelCatalog : IModelCatalog`, `ModelStore : IModelStore`, `LlamaServerEngine : ILocalEngine` |
| Ai | `LocalSummarizer`, `ClaudeApiSummarizer`, `ClaudeCodeSummarizer` (all `: ISummarizer`), `SummarizerRouter : ISummarizerRouter`, `SummaryWorker` (`Task<int> ProcessPendingAsync(CancellationToken)`), `BriefingService` (`Task<Briefing> GenerateAsync(DateOnly date, CancellationToken)`) |
| Secrets | `WindowsCredentialStore : ISecretStore` (advapi32 CredRead/CredWrite), `MemorySecretStore : ISecretStore` |

## Building (IMPORTANT – several people build at once)
Always build/test with your own artifacts path so you don't clash on obj/bin:
```
dotnet build <project> --artifacts-path /tmp/art-<yourname>
dotnet test tests/ThreatPulse.Core.Tests --artifacts-path /tmp/art-<yourname> --filter <YourArea>
```
Network is open (NuGet, GitHub, NVD, CISA, FIRST, Hugging Face). Package versions live in
`Directory.Packages.props` (central package management): add a `<PackageVersion>` there for any new package.

## Rules
- Untrusted text (CVE descriptions, news) goes to models inside `<data>...</data>` tags; no tools; output is plain text.
- No full article text is stored – only title, link, date, feed snippet and our own summary.
- Respect NVD pacing (6 s between requests without key, 0.6 s with key) and back off on 403/429/503.
- Keep classes small and testable; inject `HttpClient`, use `TimeProvider` where time matters.
- Don't touch files outside your area except: `Directory.Packages.props` (add-only) and this brief (add-only notes).
