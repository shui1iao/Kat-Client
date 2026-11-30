# Validation: Kat-Client v0.2.48 (Windows Core v0.8.33)

- Client sequence: `1796019000`
- Windows Core sequence: `1796018000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (Nodes layered source bar without 'all', architecture reachability & CSS 100% deduplication).
2. **Windows Go Core (`core/`, v0.8.33)**:
   - `TestLargeSubscriptionSwitchAndEditStaysSubSecond` passed: 10,000-rule subscription switch ~309 ms, edit sync ~329 ms; full subscription/overlay/YAML/IPC/resources regression tests passed.
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.48)**:
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.33 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
