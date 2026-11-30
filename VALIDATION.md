# Validation: Kat-Client v0.2.45 (Windows Core v0.8.30)

- Client sequence: `1795989000`
- Windows Core sequence: `1795988000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (including updated `errors.ts` specific Chinese message passthrough).
2. **Windows Go Core (`core/`, v0.8.30)**:
   - Added `routing.final` and stale DNS `detour` reconciliation on subscription switch/delete, plus expanded `classifyKernelConfigError` and `section` allowlists; Go regression tests passed.
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.45)**:
   - Persisted verified update offers across restarts with local Ed25519 re-verification on startup and fresh transport acquisition on download; removed `MUI_FINISHPAGE_RUN_NOTCHECKED` so Finish Page checks Launch Kat by default.
   - `cargo test --lib` 277/277 passed (1 ignored crash-child test); `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.30.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
