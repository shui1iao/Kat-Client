# Validation: Kat-Client v0.2.46 (Windows Core v0.8.31)

- Client sequence: `1795999000`
- Windows Core sequence: `1795998000`
- Companion unchanged: Linux Server `v0.8.4`, Kat-Manager `v0.1.4`

## Executed Verification Gates
1. **Frontend (`app/`)**:
   - `tsc --noEmit -p . && node build.mjs` passed with zero errors;
   - `npm test` (`tests-ui/run-unit.mjs`): 179/179 passed (architecture reachability, CSS deduplication, RoutingDatabases wiring, Rules「规则集」tab & Nodes active filter).
2. **Windows Go Core (`core/`, v0.8.31)**:
   - Workspace-level shared `databases/` storage for GeoIP/ASN, automatic migration on subscription switch, `resources.list`/`resources.refresh` shared DB support while preserving custom local/URL paths; Go regression tests passed.
   - Cross-compiled `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` PE64 executable with exact `CORE-BUILD.json` fingerprint injected into `BuildCommit`.
3. **Rust Windows Host (`app/src-tauri/`, v0.2.46)**:
   - `build-windows.sh` cross-compiled all 5 Windows x64 host binaries pinned to Core v0.8.31 + verified official Wintun DLL.
4. **Offline Packaging & Online Update Verifier**:
   - Schema 1 + Schema 2 Ed25519 (`0afa646ee76f17d8`) signatures verified across all 22 installed files before NSIS packing; online update manifests verified by `update_manifest::verify`.
