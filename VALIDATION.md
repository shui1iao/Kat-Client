# Validation: Kat-Client v0.2.50 (Windows Core v0.8.34)

- Client sequence: `1796039000`
- Windows Core sequence: `1796038000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - Audited zero residual native `<select>` JSX elements across `app/src/`; removed `SelectPopover.tsx` global hack;
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (architecture 100% reachability & zero zombie exports, CSS 100% deduplication & TSX wiring, single-primitive UI invariants).
2. **Windows Go Core (`core/`, v0.8.34)**:
   - `TestFetchFullRetriesTransient503AndNot404` & `TestLargeSubscriptionSwitchAndEditStaysSubSecond` (10,000 rules ~310–328 ms) & full subscription/resources/YAML/IPC regression tests passed;
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.50)**:
   - Full `cargo test --offline --lib`: 277 passed, 0 failed (1 ignored separate-child panic test);
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.34 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
