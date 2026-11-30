# Kat Windows Client Core v0.8.32

Windows Client Core 独立发布版（`core_sequence 1796008000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.47，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **大配置全链路预算对齐**：
  - 将 `formats.go` 的 YAML 节点解析上限从 `65536` 提升到 `262144`，并将 `kernel.Load` 配置读取上限同步从 `1 MiB` 放宽至 `8 MiB`；
  - 统一 `document.go` / `ipc.go` 超限错误提示为 `8 MiB` / `16 MiB`，避免大订阅启用后残留 1 MiB 误报。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
