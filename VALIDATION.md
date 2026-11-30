# Validation: Kat-Client v0.2.49 (Windows Core v0.8.33)

- Client sequence: `1796029000`
- Bundled Windows Core unchanged: `v0.8.33` (sequence `1796018000`, sha256 `930539e04837c389b7a876aeb5e998e0fe7219725c9049cbd30708a192b26d93`)
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (restored `.toast` frosted glass floating overlay, CoreFaultBanner restart/startup grace window, Diagnostics chip strip, architecture reachability & CSS 100% deduplication).
2. **Rust Windows Host (`app/src-tauri/`, v0.2.49)**:
   - `desktop_update.rs` 20s lock wait + 6-attempt startup warm-up retry + automatic post-finalize row/error cleanup;
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to exact published Core v0.8.33 + verified official Wintun DLL.
3. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online client update manifest verified by `update_manifest::verify`.
