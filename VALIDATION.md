# Validation: Kat-Client v0.2.41 (Windows Core v0.8.26)

- Client sequence: `1795889000`
- Windows Core sequence: `1795888000`
- Core source fingerprint: `3fa6b71701c0384234b463b8bc4450ec93732c02fa46ac498b13fefba06881ac`
- Companion Linux Server: `v0.8.4` / Kat-Manager: `v0.1.4`

## Automated Gates Passed
1. **Frontend Static & Unit Gate**:
   - `tsc --noEmit` (0 errors) and `npm run build` (Vite production bundle) succeeded;
   - `node tests-ui/run-unit.mjs`: all **172 / 172** unit, fuzz, architecture dead-export, CSS wiring and new feature checks (flow timing, node URI export, hide-unavailable filter, hotkeys, network AllowLAN/MixedPort/TUN exclude CIDR, native tray snapshot) passed.
2. **Windows Go Core (`core/`, v0.8.26)**:
   - Linux `go vet ./...` (0 issues), Windows amd64 `go vet -tags desktop ./...` (0 issues), and full `go test -race -count=1 ./...` across all **26** Go packages passed (`0` failed, `0` data race), including `flow_timing_test.go`, `reload_rebind_test.go`, `exclude_routes_test.go`, `dns_dot_respect_rules_test.go`, `features_test.go`, and `review_fixes_test.go`.
3. **Rust Host & Packaging (`app/src-tauri/`)**:
   - `RUSTFLAGS="-D warnings" cargo test --offline --locked` passed all **337** unit & integration tests (`0` failed, `0` warnings), including native Win32 tray layout/hit-test/scroll/zero-shadow, global hotkeys, LAN address filtering, `*.local` bypass WAL restore, and TUN WAL route pruning;
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.26 + verified official Wintun DLL;
   - Pinned NSIS 3.11 uninstaller capture + Ed25519 (`0afa646ee76f17d8`) offline dual-signature product verification gate (schema 1 + schema 2, 22 files) passed.
