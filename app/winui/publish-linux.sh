#!/usr/bin/env bash
# Offline: .NET 8 SDK, populated $build/nuget, Python 3.9+, executable merge-manifest.py.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
build=${KAT_UI_BUILD:-"$(cd ../../.. && pwd)/ui-build"}
mkdir -p "$build/home" "$build/tmp"
export HOME="$build/home" TMPDIR="$build/tmp" DOTNET_CLI_HOME="$build/home" NUGET_PACKAGES="$build/nuget"
if [[ -x "$build/dotnet/dotnet" ]]; then
    export DOTNET_ROOT="$build/dotnet" PATH="$build/dotnet:$PATH"
fi
# Only the Linux build host is missing ICU. Do not set InvariantGlobalization in the app.
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_PROCESSOR_COUNT=1 DOTNET_GCHeapHardLimit=18000000
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_NOLOGO=true
out="$build/publish/win-x64"
dotnet publish Kat.Native.csproj -c Release -r win-x64 --self-contained true \
    --artifacts-path "$build/artifacts" -o "$out" \
    -m:1 --disable-build-servers --source "$NUGET_PACKAGES" \
    -p:UseSharedCompilation=false -p:KatPortable="${KAT_PORTABLE:-false}"

# Guard against stale output from a previous SDK layout. Never patch SDK binaries
# or edit .deps.json to hide a runtime dependency.
python3 - "$out" <<'PYTHON'
import sys
from pathlib import Path

out = Path(sys.argv[1])
for path in out.rglob('*'):
    if 'webview2' in path.name.lower():
        raise SystemExit(f'Unexpected browser asset {path}; publish into a clean directory')
for name in ('Kat.Native.deps.json', 'Kat.Native.dll', 'Kat.Native.exe'):
    data = (out / name).read_bytes().lower()
    if b'webview2' in data or 'webview2'.encode('utf-16le') in data:
        raise SystemExit(f'Unexpected WebView2 reference in {name}')
PYTHON
