# Build: Client 0.2.49 / Windows Core 0.8.33

Client sequence `1796029000`，内置 Windows Core `0.8.33`（sequence `1796018000`，与 `windows-core-v0.8.33` 字节一致）。源归档与发布 Git index 逐成员字节/模式一致；`SOURCE-MANIFEST.json` 排除自身及 `BUILD-IDENTITY.json` 以避免循环。

解压 `Kat-Source` 与 `Kat-Build-Support.tar.gz`，按 `app/src-tauri/scripts/INSTALLER-PACKAGING.md` 的 6 步顺序构建前端 `app/dist` 与 5 个 Windows x64 宿主二进制角色、配对已发布的 Windows Core v0.8.33、捕获 `Kat-Uninstall.exe`、由授权签发者以 Ed25519 密钥（`0afa646ee76f17d8`）独立签署 schema 1 (`kat-package-auth.json`) 与 schema 2 (`kat-setup-auth.json`)，经离线产品验证器核验后打包生成 `Kat-Setup-x64.exe`。
