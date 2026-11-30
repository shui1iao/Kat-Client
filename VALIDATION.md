# Validation: Kat-Client v0.2.51 (Windows Core v0.8.34)

- Client sequence: `1796049000`
- Bundled Windows Core unchanged: `v0.8.34` (sequence `1796038000`, sha256 `d80f3f74119dbc488b00e07eb29cd7996664f4efae650f2d21d80e960966665d`)
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Rust Windows Host (`app/src-tauri/`, v0.2.51)**:
   - `cargo test --offline --lib`: 277 passed, 0 failed;
   - `cargo test --offline --test supervisor`: 23/23 passed (including native non-uncertain in-flight wait + strict real-timeout uncertainty gate);
   - `cargo test --offline --test tun-monitor`: passed;
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to exact published Core v0.8.34 + verified official Wintun DLL.
2. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` & 179/179 unit tests passed.
3. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online client update manifest verified by `update_manifest::verify`.
