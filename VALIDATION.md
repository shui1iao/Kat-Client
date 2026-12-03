# Validation: Kat-Client v0.2.54 (Windows Core v0.8.34)

- Client sequence: `1796079000`
- Bundled Windows Core unchanged: `v0.8.34` (sequence `1796038000`, sha256 `d80f3f74119dbc488b00e07eb29cd7996664f4efae650f2d21d80e960966665d`)
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed (0 errors);
   - `npm test`: 181 passed, 0 failed (including PolicyEditor sr-only `<label>` selector regression assertion).
2. **Rust Windows Host (`app/src-tauri/`, v0.2.54)**:
   - `cargo test --offline --test r1-r2-regression` passed (DISPLAY_VERSION = `0.2.54`);
   - `cargo test --offline --lib` passed (278 passed, 0 failed);
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to exact published Core v0.8.34 + verified official Wintun DLL.
3. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online client update manifest verified by `update_manifest::verify`.
