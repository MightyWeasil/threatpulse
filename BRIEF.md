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

## Notes from the LocalAi/Ai agent
- Models: unsloth Qwen3.5 Q4_K_M GGUFs (no official `Qwen/*-GGUF` repos exist); `ModelCatalog.Tiny` (0.8B) is a hidden test model (`ModelInfo.IsHidden`), not in `All`.
- `ModelStore(string modelsDir | AppPaths, ModelCatalog, HttpClient, AppSettings, Action<AppSettings>? persist)`; `LlamaServerEngine(AppSettings, IModelStore, AppPaths, string? serverPath = null, ...)`.
- `LocalSummarizer(ILocalEngine, HttpClient, IModelStore?)`, `ClaudeApiSummarizer(HttpClient, AppSettings, ISecretStore)`, `ClaudeCodeSummarizer(AppSettings)`, `SummarizerRouter(AppSettings, IEnumerable<ISummarizer>)` (needs a Local one), `SummaryWorker(ICveRepository, INewsRepository, ISummarizerRouter, AppSettings, Func<bool>? isOnBattery)`, `BriefingService(ICveRepository, INewsRepository, IBriefingRepository, ISummarizerRouter)`.
- `tools/fetch-engine.(sh|ps1)` fills `src/ThreatPulse.App/engine/` (llama-server.exe + CPU backends + ggml-vulkan.dll). The App csproj should copy `engine/**` to output as `engine/`.
- Live test: `THREATPULSE_LIVE=1 dotnet test ... --filter Category=Live` (needs `tools/fetch-engine.sh --linux`).

## Notes from Data/Feeds/Sync/Alerts
- `NvdClient(HttpClient, Func<string?> apiKey, ILogger<NvdClient>? = null, Func<TimeSpan,CancellationToken,Task>? delay = null)`.
- `SyncEngine(ICveListClient, INvdClient, IKevClient, IEpssClient, IRssClient, ICveRepository, INewsRepository, IKeyValueStore, Func<AppSettings>, TimeProvider? = null, ILogger<SyncEngine>? = null, IReadOnlyList<FeedSource>? = null)`; `SyncScheduler(ISyncRunner, Func<AppSettings>, TimeProvider? = null, ILogger<SyncScheduler>? = null)`; `AlertEngine(Func<AppSettings>)` or `(AppSettings)`.
- `AlertEngine.Evaluate` compares quiet hours with `now.TimeOfDay`: pass `DateTimeOffset.Now` (local).
- Live smoke tests: `THREATPULSE_LIVE=1 dotnet test ... --filter Category=Live`.

## UI notes (ThreatPulse.App)
- `Services/AppHost.cs` is the only place that knows concrete types. Default = in-memory fakes from `DesignData/`; define `REAL_SERVICES`
  (e.g. `<DefineConstants>$(DefineConstants);REAL_SERVICES</DefineConstants>`) to wire the Core classes. `Services/RealAdapters.cs`
  (`RealSyncService`, `RealBriefingGenerator`) is compiled only with REAL_SERVICES and assumes `SyncEngine.Completed`, `BriefingService.GenerateAsync`.
- App TFM: plain `net10.0`; when publishing with `-r win-x64` (or `-p:UseWindowsTfm=true`) it switches to `net10.0-windows10.0.19041.0`
  (EnableWindowsTargeting) so `WindowsToastNotifier` (Microsoft.Toolkit.Uwp.Notifications) compiles in.
- Screenshots: `dotnet test tests/ThreatPulse.App.Tests --artifacts-path /tmp/art-x` writes PNGs to `artifacts/screens/`.


## Round 2 (backlog, Dec 2026) – see BACKLOG.md for the items
New/changed contracts (already in the code): `CveRecord.RecommendedAction/RecommendedActionSource/FixedVersions`, `FixedVersion` record,
`FeedQuery.Severities`, `ICveRepository.GetTopVendorsAsync/SetRecommendedActionAsync` (default no-op bodies – Data implements them),
`AiProviderKind` cloud values (OpenAI, DeepSeek, Gemini, Mistral, OpenRouter), `LocalEngineMode`, `IFullscreenDetector`,
`EngineState.Paused`, new `AppSettings` fields (PauseAiWhileGaming, UseGpuForLocalAi, LocalEngineMode + Own*/Ollama*/External*,
CloudModels, ExploitedColumnWidths, UpdateRepoUrl, AutoCheckUpdates), `SecretNames.ProviderKey(kind)` / `ExternalLocalApiKey`.

Agreed new class names:
| Area | Classes |
| --- | --- |
| Data/Feeds | `MsrcClient` (Microsoft CVRF API → KB + fixed builds), `RecommendedActions` (static builder from CVE JSON 5 / NVD / MSRC / KEV), schema v2 migration |
| AI | `OpenAiCompatibleSummarizer(AiProviderKind, HttpClient, AppSettings, ISecretStore)`, `CloudProviderCatalog` (static: base URL, default model, key page URL, display name per kind), `OllamaClient` (`ListModelsAsync(url)`), `ExternalEngine : ILocalEngine`, `LocalEngineSwitch : ILocalEngine` (delegates per `LocalEngineMode`; this is what DI registers as ILocalEngine), `WindowsFullscreenDetector : IFullscreenDetector` (+ `NeverBusyDetector`), `GamingGuard` (polls the detector every 10 s; event `BusyChanged(bool)`; unloads the engine when busy) |
| App | `UpdateService` (Velopack `UpdateManager` + `GithubSource`), UI for all items |

## Notes from the App/UI agent (Round 2)
- Hover texts live in `Styles/Glossary.axaml` (merged in `App.axaml`; use `{DynamicResource Glossary.Xxx}`, or `Services/Glossary.Get(key)` from code). A test checks that every key used in a view exists and is at most two sentences. `ToolTip.ShowDelay` is Avalonia's default 400 ms.
- `AppController` is the UI/engine signal hub: `SetWindowVisible` (set by `MainWindow`: shown and not minimised), `SetGaming(bool)` (**integration: call it from `GamingGuard.BusyChanged`**), `AnimationsEnabled = visible && !gaming`. Spinner animations (style class `running`), the clock timer in `MainWindowViewModel` and the notification expiry timer in `NotificationCenter` only run while `AnimationsEnabled`. `CompositeNotifier(…, Func<bool> isGaming)` queues OS toasts while gaming and shows one "N alerts while you were busy" toast afterwards.
- `AiHooks` (Services/Contracts.cs) = delegates the Settings page needs from Core (`ListOllamaModels`, `TestProvider`); `RealAiHooks` in `RealAdapters.cs` calls Ollama's `/api/tags` directly until `OllamaClient` exists. `IFilePicker` is implemented by `AvaloniaShell`.
- `UpdateService` wraps Velopack (`GithubSource(UpdateRepoUrl, null, false)`); disabled when no repo URL or `IsInstalled` is false; `IUpdateEngine` seam is faked in tests.
- Exploited columns: widths are bound from `ExploitedColumns` (shared by header and rows), saved in `AppSettings.ExploitedColumnWidths`.
- Screenshots: `artifacts/screens/*.png` (feed with the severity flyout, exploited, detail with Fix, original description, settings sections, first run), light and dark.

## Round 3 (Dec 2026)
New contracts (in code): `FeedQuery.Sort` + `FeedSort` enum (Models.cs); `AppSettings.CustomFeeds` (`CustomFeed{Name,Url}`), `PlayAlertSound`,
`FeedSort`, `Email` (`EmailSettings`: Enabled, Host, Port, Security StartTls|SslOnConnect|None, Username, From, To (comma list), Kinds, RespectQuietHours);
`SecretNames.SmtpPassword`; `Alerts/AlertKindName`.
Settings UI is split into one UserControl per section under `src/ThreatPulse.App/Views/Settings/` with a section navigator; the
SettingsViewModel stays one class but new logic goes into partial-class files `ViewModels/SettingsViewModel.<Area>.cs`.
Agreed classes: `EmailNotifier` (Core/Alerts, MailKit; `SendAsync(Alert)`, `SendTestAsync()`), `FeedValidator` (Core/Feeds:
`ValidateAsync(url)` → name + item count or error), `AlertSound` (App/Services, Windows PlaySound), `ClaudeCodeInstaller` (App/Services).

## Round 4 (v0.4.0, Dec 2026) – BACKLOG.md "Next update" items 1–10
New contracts (in code): `Alert.Changes`/`Alert.Id`, `CveChange` + `CveChangeKind` (Models.cs); `CveRecord.IsHidden`, `NewsItem.IsHidden`,
`FeedQuery.IncludeHidden`; `ICveRepository.SetHiddenAsync/MarkAllReadAsync/GetChangesAsync/GetUnseenChangesAsync/MarkChangesSeenAsync`,
`INewsRepository.SetHiddenAsync/MarkAllReadAsync` (default bodies – Data implements); `AppSettings.SettingsVersion/ModelsDirectory/ShowHidden`;
`IModelStore.ChangeDirectoryAsync`.
Ownership: Agent A = Core Data/Sync/Alerts/LocalAi(ModelStore)/Settings migrations/email HTML. Agent B = App CVE detail, Live feed, Exploited,
alert-click navigation. Agent C = App Settings sections, first-run window, Report a bug (+ Core `Diagnostics/` folder).
New agreed classes: `ChangeDetector` (Core/Sync), `SettingsMigrations` (Core), `BriefingEmailRenderer` (Core/Alerts, Markdown→safe HTML),
`DiagnosticsCollector` + `Redactor` (Core/Diagnostics), `AiRoutingPanel` (App/Views/Settings).
