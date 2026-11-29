# Validation: Kat-Client v0.2.42 (Windows Core v0.8.27)

- Client sequence: `1795959000`
- Windows Core sequence: `1795958000`
- Core source fingerprint: `ca6b96659f6463a716a18e6e81096b80736e84d8cd506b60e5f541204dd759bf`
- Companion Linux Server: `v0.8.4` / Kat-Manager: `v0.1.4`

## Automated Gates Passed
1. **Frontend Static & Unit Gate**:
   - `tsc --noEmit` (0 errors) and `npm run build` (Vite production bundle) succeeded;
   - `node tests-ui/run-unit.mjs`: all **177 / 177** unit, fuzz, architecture dead-export, CSS wiring and new validation/error-prompt checks (`no-resolve` guard, 22 rule placeholders, Clash `/` port lists, local validation error prompts, clean `MANIFEST_SIGNATURE` UTF-8 & 22 newly mapped error codes) passed.
2. **Windows Go Core (`core/`, v0.8.27)**:
   - Linux `go vet ./...` (0 issues), Windows amd64 `go vet -tags desktop ./...` (0 issues), and full `go test -race -count=1 ./...` across all **26** Go packages passed (`0` failed, `0` data race), including `validation_prompts_test.go` covering local `resource_stage` boundary and 39 allowlisted Chinese configuration validation mappings with zero secret/URL/path echo.
3. **Rust Host & Packaging (`app/src-tauri/`)**:
   - `RUSTFLAGS="-D warnings" cargo test --offline --locked` passed all **337** unit & integration tests (`0` failed, `0` warnings);
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.27 + verified official Wintun DLL;
   - Pinned NSIS 3.11 uninstaller capture + Ed25519 (`0afa646ee76f17d8`) offline dual-signature product verification gate (schema 1 + schema 2, 22 files) passed.
