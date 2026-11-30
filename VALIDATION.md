# Validation: Kat-Client v0.2.44 (Windows Core v0.8.29)

- Client sequence: `1795979000`
- Windows Core sequence: `1795978000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (architecture reachability, CSS deduplication, Mihomo/Core JSON projection).
2. **Windows Go Core (`core/`, v0.8.29)**:
   - Raised `maxDocument` to `8 MiB`, `MaxFrame` to `16 MiB`, and viewer raw cap to `4 MiB`, plus automatic externalization of legacy inactive subscription snapshots; targeted and regression unit tests passed.
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.44)**:
   - Raised `MAX_FRAME` to `16 MiB` and `document_files::LIMIT` to `8 MiB`; `cargo test --lib` 277/277 passed (1 ignored crash-child test).
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.29 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
