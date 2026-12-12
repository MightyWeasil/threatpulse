# ThreatPulse

Windows desktop app that tracks new CVEs, actively exploited vulnerabilities (CISA KEV) and security news,
with short summaries written by a **local AI model that runs on your PC** (llama.cpp + Qwen3.5).
Cloud AI (Claude, OpenAI, DeepSeek, Gemini, Mistral, OpenRouter) is optional, with your own API key.

**Download:** the latest `ThreatPulse.App-win-Setup.exe` from [Releases](../../releases). Installed apps update themselves from here.

## Data sources
CVE List V5 (CVE Program), NVD API 2.0 (NIST), CISA Known Exploited Vulnerabilities, FIRST EPSS,
Microsoft Security Update Guide, and security news RSS feeds (headlines, links and own summaries only).

## Build
- .NET 10 SDK. `dotnet build ThreatPulse.slnx`, `dotnet test tests/ThreatPulse.Core.Tests`
- Local AI engine: `tools/fetch-engine.sh` (or `.ps1`) downloads llama.cpp into `src/ThreatPulse.App/engine/`
- Installer: `tools/build-installer.sh` (Velopack)
- Release: push a tag `vX.Y.Z`; GitHub Actions builds and publishes the installer and update packages.

See `BRIEF.md` (architecture) and `BACKLOG.md` (planned work).

Third-party: llama.cpp (MIT), Qwen3.5 models (Apache 2.0), Avalonia (MIT), Velopack (MIT).
