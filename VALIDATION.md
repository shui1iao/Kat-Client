# Validation: Kat-Client v0.2.47 (Windows Core v0.8.32)

- Client sequence: `1796009000`
- Windows Core sequence: `1796008000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (1.5 MiB accepted / >8 MiB rejected, RoutingDatabases centered buttons + auto-update cycle, architecture reachability & CSS deduplication).
2. **Windows Go Core (`core/`, v0.8.32)**:
   - `formats.go` 262144 YAML node budget, `kernel/config.go` 8 MiB load ceiling, unified 8 MiB/16 MiB diagnostics; Go regression tests passed.
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.47)**:
   - `preferences` (17/17) & `document` (9/9) unit tests passed including backward compatibility for `routing_db_update_days`.
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.32 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
