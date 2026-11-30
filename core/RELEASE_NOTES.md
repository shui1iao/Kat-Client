# Kat Windows Client Core v0.8.29

Windows Client Core 独立发布版（`core_sequence 1795978000`，`gui_compatibility >=0.2.34, <0.3.0`；配套 Kat-Client v0.2.44，Linux Server 保持最新 v0.8.4）。

## 主要更新
- **彻底解决大订阅导入与切换报 `document_too_large`（1 MiB 上限）**：
  - 将主配置文档上限 `maxDocument` 从 `1 MiB` 提升至 **`8 MiB`**（与订阅下载上限一致），IPC 单帧上限 `MaxFrame` 同步提升至 **`16 MiB`**，`subscription.read` 原文查看上限提升至 **`4 MiB`**；
  - 切换或更新订阅时，自动把旧版本遗留的非激活订阅内联快照外置落盘为 `snapshot.json` 并从主配置瘦身，不再反复撑大配置文件。

## 说明
- 本次未变更 Linux Server（保持 latest `v0.8.4`）与 Kat-Manager（保持 latest `v0.1.4`）。
- 仅含 Ed25519 离线清单签名（`key_id 0afa646ee76f17d8`），不含 Authenticode 代码签名。
