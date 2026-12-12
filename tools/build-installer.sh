#!/usr/bin/env bash
# Builds the Windows installer with Velopack (cross-compiles from Linux or runs on Windows via Git Bash/WSL).
#
#   tools/build-installer.sh            -> artifacts/installer/ThreatPulse-win-Setup.exe (+ update packages)
#   options: --version X.Y.Z  (default: <Version> from Directory.Build.props)
#            --offline        also bundle the Basic model (Qwen3.5 2B) into an offline setup
#
# Output:
#   ThreatPulse-win-Setup.exe     one-click per-user installer (no admin), Start menu + desktop shortcuts
#   ThreatPulse-win-Portable.zip  portable copy
#   *.nupkg + releases.win.json   update feed files (host these to enable auto-update later)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's#.*<Version>\(.*\)</Version>.*#\1#p' Directory.Build.props)"
OFFLINE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift ;;
    --offline) OFFLINE=1 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}" PATH="$PATH:$HOME/.dotnet:$HOME/.dotnet/tools" DOTNET_CLI_TELEMETRY_OPTOUT=1
command -v vpk >/dev/null || dotnet tool install -g vpk

# 1. Engine (llama.cpp CPU + Vulkan) next to the app
[ -f src/ThreatPulse.App/engine/llama-server.exe ] || bash tools/fetch-engine.sh

# 2. Publish self-contained win-x64
PUB="$ROOT/artifacts/publish/win-x64"
rm -rf "$PUB"
dotnet publish src/ThreatPulse.App -c Release -r win-x64 --self-contained -p:PublishSingleFile=false \
  -p:Version="$VERSION" --artifacts-path "$ROOT/artifacts/build" -o "$PUB" -v q

# 3. Optional offline bundle: ship the Basic model inside the install folder (picked up on first run)
if [ "$OFFLINE" = 1 ]; then
  MODEL_URL="https://huggingface.co/unsloth/Qwen3.5-2B-GGUF/resolve/main/Qwen3.5-2B-Q4_K_M.gguf"
  mkdir -p "$PUB/models"
  [ -f "$ROOT/artifacts/Qwen3.5-2B-Q4_K_M.gguf" ] || curl -fL -o "$ROOT/artifacts/Qwen3.5-2B-Q4_K_M.gguf" "$MODEL_URL"
  cp "$ROOT/artifacts/Qwen3.5-2B-Q4_K_M.gguf" "$PUB/models/"
  CHANNEL=win-offline
else
  CHANNEL=win
fi

# 4. Pack
OUT="$ROOT/artifacts/installer"
mkdir -p "$OUT"
vpk "[win]" pack \
  --packId ThreatPulse.App \
  --runtime win-x64 \
  --packVersion "$VERSION" \
  --packDir "$PUB" \
  --mainExe ThreatPulse.exe \
  --packTitle "ThreatPulse" \
  --packAuthors "ThreatPulse" \
  --icon src/ThreatPulse.App/Assets/threatpulse.ico \
  --splashImage src/ThreatPulse.App/Assets/threatpulse.png \
  --shortcuts "Desktop,StartMenuRoot" \
  --channel "$CHANNEL" \
  --outputDir "$OUT"
cp "$OUT/ThreatPulse.App-win-Setup.exe" "$OUT/ThreatPulse-Setup-$VERSION.exe"
ls -la "$OUT"
