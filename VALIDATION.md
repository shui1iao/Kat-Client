# Validation: Kat-Client v0.2.40 (Windows Core v0.8.25)

- Client sequence: `1795879000`
- Windows Core sequence: `1795878000`
- Core source fingerprint: `753daf99fbd6fbb7efd040beb9d663c750b29dfafb290b788dfad3a4e4818a79`
- Companion Linux Server: `v0.8.4` / Kat-Manager: `v0.1.4`

## Automated Gates Passed
1. **Frontend Static, Unit & Multi-Viewport Geometry Gate**:
   - `tsc --noEmit` (0 errors) and `npm run build` (Vite production bundle) succeeded;
   - `node tests-ui/run-unit.mjs`: all **166 / 166** unit, fuzz, architecture dead-export and CSS wiring checks passed;
   - Headless Chromium `geometry-gate.mjs` + pixel verification verified `Fallback · US › 🇺🇸 DataWave` symmetric 5px spacing across viewports and `5m / 1h / 12h` real time-window chart rendering with `0` overflows and `0` console errors.
2. **Windows Go Core (`core/`, v0.8.25)**:
   - Linux `go vet ./...` (0 issues), Windows amd64 `go vet -tags desktop ./...` (0 issues), and full `go test -race -count=1 ./...` across all **26** Go packages passed (`0` failed, `0` data race), including weak-pointer GC leak regression test `TestDirectDialConnDetachesFromClientLifeOnClose` and `TestSpeedHistoryNonNullJSONAndPersistence`.
3. **Rust Host & Packaging (`app/src-tauri/`)**:
   - `RUSTFLAGS="-D warnings" cargo test --offline --locked` passed all **319** unit & integration tests (`0` failed, `0` warnings);
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.25 + verified official Wintun DLL;
   - Pinned NSIS 3.11 uninstaller capture + Ed25519 (`0afa646ee76f17d8`) offline dual-signature product verification gate (schema 1 + schema 2, 22 files) passed; online update manifests verified with product `update_manifest::verify`.
