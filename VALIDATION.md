# Validation: Kat-Client v0.2.43 (Windows Core v0.8.28)

- Client sequence: `1795969000`
- Windows Core sequence: `1795968000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed, including architecture reachability gate, CSS deduplication gate, `toMihomoYAML`, and `extractCoreJSON` / `mergeCoreJSON` core-only projection tests.
2. **Windows Go Core (`core/`, v0.8.28)**:
   - `go test ./...`: all 27 packages passed, including `TestSubscriptionReadExactRawAndLegacyFallback` and `TestSubscriptionSelectGlobalModeAndOfflineEditSettings` (verbatim `source.raw`, inactive `snapshot.json` dehydration/rehydration, offline `edit_only` metadata update, global-mode switch reconciliation).
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.43)**:
   - `cargo test --lib`: 277/277 passed (1 ignored crash-child test), covering `subscription.read` public method allowlist, closed subscription reasons (`invalid_document`, `invalid_kernel`, `document_too_large`), and document wiring assertions.
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.28 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 (`kat-package-auth.json/.sig`) and Schema 2 (`kat-setup-auth.json/.sig`) signed with Ed25519 `0afa646ee76f17d8` and verified by offline Rust setup verifier across all 22 installed files before NSIS packing.
   - Online update manifests verified by product `update_manifest::verify` (blocking `<=0.2.33` on Core; `0.2.41`/`0.2.42` -> Newer, `0.2.43` -> Current; `0.8.26`/`0.8.27` -> Newer, `0.8.28` -> Current).
