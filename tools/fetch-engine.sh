#!/usr/bin/env bash
# Fetch the llama.cpp server binaries used by ThreatPulse.
#   tools/fetch-engine.sh                 Windows x64 (CPU + Vulkan backends) -> src/ThreatPulse.App/engine/
#   tools/fetch-engine.sh --linux         Ubuntu x64 CPU build -> /tmp/llama-linux (local testing)
#   options: --tag bNNNN   pin a release tag      --out DIR   override output directory
# Recent llama.cpp releases ship ggml backends as separate dynamically loaded DLLs, and the Vulkan zip
# is a superset of the CPU zip, so we extract the CPU zip and add ggml-vulkan.dll next to it.
set -euo pipefail

REPO="ggml-org/llama.cpp"
MODE=windows; TAG=""; OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --linux) MODE=linux ;;
    --tag) TAG="$2"; shift ;;
    --out) OUT="$2"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -z "$OUT" ]; then
  if [ "$MODE" = linux ]; then OUT=/tmp/llama-linux; else OUT="$ROOT/src/ThreatPulse.App/engine"; fi
fi

if [ "$MODE" = linux ]; then ASSETS=(ubuntu-x64.tar.gz); else ASSETS=(win-cpu-x64.zip win-vulkan-x64.zip); fi
url() { echo "https://github.com/$REPO/releases/download/$1/llama-$1-bin-$2"; }
has_assets() { for a in "${ASSETS[@]}"; do curl -fsSIL -o /dev/null "$(url "$1" "$a")" || return 1; done; }

if [ -z "$TAG" ]; then
  # 1) GitHub API; 2) fall back to git tags (newest tag whose assets are already published).
  TAG="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1 || true)"
  if [ -z "$TAG" ] || ! has_assets "$TAG"; then
    TAG=""
    for t in $(git ls-remote --tags --sort=-v:refname "https://github.com/$REPO" 'refs/tags/b[0-9]*' | awk '{print $2}' | sed 's#refs/tags/##' | head -n 20); do
      if has_assets "$t"; then TAG="$t"; break; fi
    done
  fi
fi
[ -n "$TAG" ] || { echo "Could not determine a llama.cpp release tag" >&2; exit 1; }
echo "llama.cpp release: $TAG"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

# Extract matching files from a zip, flattened into a folder (like `unzip -j`). Uses unzip when present,
# otherwise Python (GitHub's Windows runners have Git Bash without unzip).
extract_flat() {
  local zip="$1" dest="$2"; shift 2
  if [ -z "${NO_UNZIP:-}" ] && command -v unzip >/dev/null 2>&1; then unzip -q -o -j "$zip" "$@" -d "$dest"; return; fi
  local py; py="$(command -v python3 || command -v python)"
  "$py" - "$zip" "$dest" "$@" <<'PY'
import fnmatch, os, sys, zipfile
zf, dest, pats = sys.argv[1], sys.argv[2], sys.argv[3:]
with zipfile.ZipFile(zf) as z:
    for info in z.infolist():
        name = os.path.basename(info.filename)
        if name and any(fnmatch.fnmatch(name, p) for p in pats):
            with z.open(info) as src, open(os.path.join(dest, name), "wb") as out:
                out.write(src.read())
PY
}

if [ "$MODE" = linux ]; then
  curl -fL --retry 3 -o "$TMP/a.tgz" "$(url "$TAG" ubuntu-x64.tar.gz)"
  rm -rf "$OUT"; mkdir -p "$OUT"
  tar xzf "$TMP/a.tgz" -C "$OUT" --strip-components=1
else
  curl -fL --retry 3 -o "$TMP/cpu.zip" "$(url "$TAG" win-cpu-x64.zip)"
  curl -fL --retry 3 -o "$TMP/vk.zip" "$(url "$TAG" win-vulkan-x64.zip)"
  find "$OUT" -mindepth 1 -delete 2>/dev/null || true
  # Server + runtime only (skip cli/bench/quantize tools).
  PATTERNS=('llama-server*' 'llama.dll' 'llama-common.dll' 'mtmd.dll' 'ggml*.dll' 'libomp.dll' 'LICENSE*')
  extract_flat "$TMP/cpu.zip" "$OUT" "${PATTERNS[@]}"
  rm -f "$OUT"/ggml-rpc-server.exe
  extract_flat "$TMP/vk.zip" "$OUT" 'ggml-vulkan.dll' 
fi
echo "$TAG" > "$OUT/VERSION.txt"
echo "Installed to $OUT"; ls "$OUT" | head -40
